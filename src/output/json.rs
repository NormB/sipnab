// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! JSON/NDJSON structured output for SIP messages, dialogs, and RTP streams.
//!
//! All JSON output includes `"schema_version": 1` for forward compatibility.
//! Message output is NDJSON (one JSON object per line) for stream processing.
//! Dialog and stream output are complete JSON objects.

use serde::Serialize;

use crate::rtp::diagnosis::MediaDiagnosis;
use crate::rtp::stream::RtpStream;
use crate::sip::SipMessage;
use crate::sip::diagnosis::SignalingDiagnosis;
use crate::sip::dialog::SipDialog;

// ── JSON schema types ───────────────────────────────────────────────

/// JSON representation of a SIP message (NDJSON line).
#[derive(Serialize)]
struct MessageJson<'a> {
    /// Always 1 under the current schema.
    schema_version: u32,
    /// Capture timestamp, RFC 3339.
    timestamp: String,
    /// Source IP address.
    src: String,
    /// Source transport port.
    src_port: u16,
    /// Destination IP address.
    dst: String,
    /// Destination transport port.
    dst_port: u16,
    /// Transport tag (`UDP`/`TCP`/...).
    transport: &'a str,
    /// `true` for a request, `false` for a response.
    is_request: bool,
    /// Request method (requests only).
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<&'a str>,
    /// Status code (responses only).
    #[serde(skip_serializing_if = "Option::is_none")]
    status_code: Option<u16>,
    /// Reason phrase (responses only).
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    /// `Call-ID` header value, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    call_id: Option<&'a str>,
    /// Full `From` header value, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<&'a str>,
    /// Full `To` header value, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<&'a str>,
    /// `Contact` header (routing-critical, cross-checked by the field digest).
    #[serde(skip_serializing_if = "Option::is_none")]
    contact: Option<&'a str>,
    /// `User-Agent` header value, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    ua: Option<&'a str>,
    /// Whether the message carries SDP, by [`SipMessage::carries_sdp`]: the
    /// rule every label that reads `(SDP)` uses, so this is `true` exactly
    /// when the message's label ends ` (SDP)`. Present on every message.
    has_sdp: bool,
    /// Raw SDP body, emitted only when `Content-Type` is `application/sdp` and
    /// the body is valid UTF-8 — so the cross-check can verify the negotiated
    /// media (connection/media/rtpmap) the dynamic-PT decode relies on.
    #[serde(skip_serializing_if = "Option::is_none")]
    sdp: Option<&'a str>,
    /// Parsed `CSeq` (number + method) on **every** message — requests included,
    /// so re-requests within a dialog stay distinguishable (SNB-0002). Omitted
    /// only when the `CSeq` header is absent or unparseable.
    #[serde(skip_serializing_if = "Option::is_none")]
    cseq: Option<CSeqJson<'a>>,
    /// Deprecated alias of `cseq` on responses ("<num> <method>"), retained for
    /// backward compatibility under schema_version 1. Prefer `cseq`.
    #[serde(skip_serializing_if = "Option::is_none")]
    response_context: Option<String>,
    /// Structural-malformation diagnostics (backlog item SNB-0003, section 5.2
    /// of its spec, which is not in this repository): present and
    /// non-empty only when the message is malformed (missing mandatory header,
    /// content-length mismatch, control bytes, …). A well-formed message omits it.
    /// [`docs/output-formats.md`, "NDJSON (`--json`)"](https://github.com/NormB/sipnab/blob/main/docs/output-formats.md#ndjson---json)
    /// documents the field for users.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    malformed: Vec<String>,
    /// Every header this projection does NOT already carry, in wire form
    /// (`"Name: value"`) and in wire order.
    ///
    /// The fields above are a closed list, and every vendor-, carrier- and
    /// SBC-specific fact lives outside it: `X-Asterisk-*`, `Reason`,
    /// `Diversion`, `P-Asserted-Identity`, `Remote-Party-ID`, `Require`,
    /// `RSeq`. The parser has always retained them — an unrecognized header
    /// name round-trips unchanged — so this was a projection gap, not a
    /// parsing one, and the only route to one of these values was re-reading
    /// the original capture a frame at a time.
    ///
    /// **One string per header, not a name/value pair.** For an extension
    /// header the NAME is sender-authored text too, and the wire form keeps
    /// it inside the same value the untrusted-text fencing wraps rather than
    /// beside it in a field that would need its own rule.
    ///
    /// **Duplicates and order are preserved.** `Via` is a stack whose order
    /// is the route the request took; collapsing or reordering it destroys
    /// the only record of the path.
    ///
    /// No new ceiling: the parser already refuses a message with more than
    /// [`crate::sip::parser::DEFAULT_MAX_HEADERS_PER_MESSAGE`] headers or a
    /// line longer than [`crate::sip::parser::DEFAULT_MAX_HEADER_LINE_LEN`],
    /// so what reaches here is already bounded by the operator's own limits.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    extension_headers: Vec<String>,
    /// Pointer to the frame this message was parsed from, as
    /// `<source>#<ordinal>@<digest>` — feed it to `sipnab --show-frame` to
    /// retrieve the exact bytes, which either returns the frame or refuses
    /// because the capture changed. The per-message analogue of
    /// `DialogJson.frame` and the same value MCP surfaces as a finding's
    /// `frame_ref`. Omitted, never null, when the message has no frame (a live
    /// capture stamps none), so an absent key means unknown and a present one
    /// is always a real pointer.
    #[serde(skip_serializing_if = "Option::is_none")]
    frame: Option<String>,
    /// The DSCP the frame carrying this message was marked with
    /// ([RFC 2474](https://www.rfc-editor.org/rfc/rfc2474.html)), 0 to 63 — the
    /// queue the network was asked to put this signaling in.
    ///
    /// Omitted, never null, when no IP header was observed: a HEP-fed message
    /// arrives with addressing its sender asserted and no marking at all. An
    /// absent key therefore means "not observed" and `0` means "observed, and
    /// it is best effort" — the distinction the whole field exists for, since
    /// unmarked signaling is itself the common fault.
    #[serde(skip_serializing_if = "Option::is_none")]
    dscp: Option<u8>,
    /// Which capture source delivered this message — `wire`, `hep` or
    /// `uprobe`.
    ///
    /// The per-message analogue of `DialogJson.input_origin`, and the field
    /// that keeps `frame` honest. A uprobe read carries a pointer of exactly
    /// the same shape as a capture offset — `uprobe:opensips/954#3` beside
    /// `capture.pcap#4212` — and only one of them can ever be followed to
    /// bytes. Without this the reader has to know sipnab's pointer grammar to
    /// tell them apart; with it, the line says so.
    ///
    /// One spelling, from
    /// [`InputOrigin::as_str`](crate::capture::parse::InputOrigin::as_str),
    /// shared with the dialog and stream summaries. Omitted, never null, when
    /// the message came from no captured packet: "sipnab saw this on a wire"
    /// is a claim a synthesized message must not make.
    #[serde(skip_serializing_if = "Option::is_none")]
    input_origin: Option<&'static str>,
}

/// JSON representation of a parsed `CSeq` header.
#[derive(Serialize)]
struct CSeqJson<'a> {
    /// CSeq sequence number.
    number: u32,
    /// CSeq method name.
    method: &'a str,
}

/// JSON representation of dialog timing.
#[derive(Serialize)]
struct TimingJson {
    /// Post-dial delay (INVITE → first 180/183), milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pdd_ms: Option<i64>,
    /// Call setup time (INVITE → 200 OK), milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_ms: Option<i64>,
    /// Ringing duration (180 → 200 OK), milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    ring_ms: Option<i64>,
    /// Delay from INVITE to 100 Trying, milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    trying_delay_ms: Option<i64>,
    /// Teardown time (BYE → its 200 OK), milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    teardown_ms: Option<i64>,
    /// Total retransmissions observed in the dialog.
    retransmits: u32,
}

/// JSON representation of an SDP exchange.
#[derive(Serialize)]
struct SdpExchangeJson {
    /// Time the SDP was seen, RFC 3339.
    timestamp: String,
    /// `"offer"` or `"answer"`.
    direction: String,
    /// Codec names advertised in the media description.
    codecs: Vec<String>,
    /// Connection (`c=`) address, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    media_addr: Option<String>,
    /// Media (`m=`) port, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    media_port: Option<u16>,
    /// Media direction mode (e.g. `sendrecv`, `sendonly`).
    mode: String,
    /// Detected timeline event (Debug-formatted), e.g. hold/resume.
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<String>,
}

/// JSON representation of a media diagnosis.
#[derive(Serialize)]
struct DiagnosisJson {
    /// RTP flows in only one direction.
    one_way_audio: bool,
    /// SDP media address differs from the observed RTP address.
    nat_mismatch: bool,
    /// No RTP observed for an answered call.
    no_media: bool,
    /// SDP advertised a private media address to a public peer. A warning
    /// rather than a fault: correct on one LAN, and correct behind something
    /// that rewrites the SDP downstream.
    private_media_address: bool,
    /// The STUN evidence behind `private_media_address`, when the run held
    /// any. Absent from the object entirely on a capture with no STUN in it,
    /// so a consumer written before this existed sees no change.
    #[serde(skip_serializing_if = "Option::is_none")]
    stun_sdp_mismatch: Option<crate::rtp::diagnosis::StunSdpMismatch>,
    /// The TURN relay this call's media crossed, when it crossed one. Absent
    /// from the object entirely on a capture with no relay in it, so a
    /// consumer written before this existed sees no change.
    #[serde(skip_serializing_if = "Option::is_none")]
    media_relay: Option<crate::stun::RelayPath>,
    /// What the decoded audio DID, when the run kept any (`--retain-audio`).
    ///
    /// Absent means NOT MEASURED and never "clean": on a run that kept no
    /// samples there is nothing to look at, and a consumer that reads absence
    /// as a pass signs off a silent call. Every threshold behind the two
    /// findings travels inside the object, so a reader can disagree with the
    /// threshold rather than taking the finding on faith.
    #[serde(skip_serializing_if = "Option::is_none")]
    amplitude: Option<crate::rtp::amplitude::AmplitudeFindings>,
    /// Human-readable findings.
    hints: Vec<String>,
}

/// JSON representation of an RTP stream (embedded in dialog or standalone).
#[derive(Serialize)]
struct StreamJson {
    /// Always 1 under the current schema.
    schema_version: u32,
    /// SSRC as `0x`-prefixed 8-digit hex.
    ssrc: String,
    /// Codec name from SDP or heuristics, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    codec: Option<String>,
    /// RTP payload type number.
    payload_type: u8,
    /// Source `ip:port`.
    src: String,
    /// Destination `ip:port`.
    dst: String,
    /// RTP packets received.
    packets: u64,
    /// Payload octets received.
    octets: u64,
    /// Interarrival jitter, milliseconds.
    jitter_ms: f64,
    /// Packet loss percentage (0-100).
    loss_pct: f64,
    /// The stream's MOS. Read `mos_grounded` before quoting it: on a codec
    /// with no published or declared impairment value this is a placeholder
    /// meaning "unknown". The same figure `GET /v1/streams` carries, from the
    /// same projection ([`crate::output::model::StreamSummary`]).
    mos: f64,
    /// The R-factor `mos` was converted from.
    r_factor: f64,
    /// Whether `mos` rests on a real impairment value.
    mos_grounded: bool,
    /// What `mos` rests on: `published`, `operator_declared` or `unpublished`.
    mos_grounding: String,
    /// Why a placeholder or declared MOS needs care, when it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    mos_note: Option<String>,
    /// AMR-WB only: `MOS_CQEW` on the ITU-T G.107.1 wideband scale.
    #[serde(skip_serializing_if = "Option::is_none")]
    mos_wideband: Option<f64>,
    /// The listening context the wideband score was read in.
    #[serde(skip_serializing_if = "Option::is_none")]
    mos_wideband_context: Option<String>,
    /// Why an AMR-WB stream has no wideband score.
    #[serde(skip_serializing_if = "Option::is_none")]
    mos_wideband_unavailable: Option<String>,
    /// Round trip in milliseconds that an endpoint reported or sipnab derived
    /// from RTCP; absent, never null or 0, when nothing measured one.
    #[serde(skip_serializing_if = "Option::is_none")]
    round_trip_ms: Option<f64>,
    /// Where `round_trip_ms` came from: `xr_voip_metrics` or
    /// `sender_report_echo`.
    #[serde(skip_serializing_if = "Option::is_none")]
    round_trip_source: Option<String>,
    /// True when no SIP dialog explains this stream.
    orphaned: bool,
    /// Call-ID of the owning dialog, when linked.
    #[serde(skip_serializing_if = "Option::is_none")]
    associated_dialog: Option<String>,
    /// First packet timestamp, RFC 3339.
    first_seen: String,
    /// Most recent packet timestamp, RFC 3339.
    last_seen: String,
    /// Per-interval quality history.
    quality_intervals: Vec<QualityIntervalJson>,
    /// Burst/gap loss-pattern analysis, when computable.
    #[serde(skip_serializing_if = "Option::is_none")]
    burst_gap: Option<crate::rtp::quality::BurstGapAnalysis>,
    /// What a relay did not pass on, as a PBX does during a hold: the packets,
    /// and when. Not part of `loss_pct`. Absent when there was none.
    #[serde(skip_serializing_if = "Option::is_none")]
    not_forwarded: Option<crate::rtp::stream::NotForwarded>,
    /// Pointer to the frame this stream's first packet arrived in, as
    /// `<source>#<ordinal>@<digest>` — feed it to `sipnab --show-frame` to
    /// retrieve the exact bytes, which either returns the frame or refuses
    /// because the capture changed.
    ///
    /// The media analogue of `MessageJson.frame` and `DialogJson.frame`, and
    /// the field that lets an ORPHANED stream be checked at all: it has no
    /// `Call-ID` to look a dialog up by, so before this the SSRC and the
    /// 5-tuple were the whole of what a reader could verify.
    ///
    /// Omitted, never null, when the stream has no frame (a live capture
    /// stamps none), so an absent key means unknown and a present one is
    /// always a real pointer.
    #[serde(skip_serializing_if = "Option::is_none")]
    frame: Option<String>,
    /// DSCP of this stream's FIRST packet
    /// ([RFC 2474](https://www.rfc-editor.org/rfc/rfc2474.html)), 0 to 63.
    ///
    /// Voice is conventionally marked `EF` (46) and video `AF41` (34); 0 means
    /// the media is competing with bulk traffic, which is the single most
    /// common cause of jitter that no amount of bandwidth fixes.
    ///
    /// Omitted, never null, when no IP header was observed (a HEP-fed stream).
    #[serde(skip_serializing_if = "Option::is_none")]
    dscp: Option<u8>,
    /// Which capture source this stream's MEDIA arrived over — `wire`, `hep`
    /// or `uprobe`.
    ///
    /// Omitted when the stream came from no captured packet.
    #[serde(skip_serializing_if = "Option::is_none")]
    input_origin: Option<&'static str>,
    /// Which source delivered the SDP that named this stream's dialog, emitted
    /// **only when it differs** from `input_origin`.
    ///
    /// The same rule as `dscp_last`, and one predicate decides it everywhere
    /// (`RtpStream::dialog_bound_across_sources`), so a reader cannot meet a
    /// cross-source binding on one surface and a silent one on another.
    ///
    /// Its presence is the honest limit this stream's attribution carries: the
    /// SDP came from what the proxy said it did and the media from what the
    /// NIC saw, and the two can disagree. Absent means either a same-source
    /// binding or one whose sources nobody recorded — never "they agree",
    /// which is a claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    dialog_origin: Option<&'static str>,
    /// WHO asserted the SDP media endpoint that named this stream's dialog:
    /// `signaled` (a negotiating party describing its own address) or
    /// `media-relay` (an rtpengine relay describing a port it allocated).
    ///
    /// A different question from [`dialog_origin`](Self::dialog_origin), which
    /// says which capture SOURCE delivered the assertion. Both can be
    /// surprising on their own and they are surprising in different ways: a
    /// cross-source binding means two halves of the evidence came from places
    /// that can disagree, while a relay assertion means the address is
    /// authoritative -- the relay cannot be wrong about which port it opened --
    /// but names the leg's MIDPOINT rather than either party's endpoint.
    ///
    /// An operator reading `signaled` and an operator reading `media-relay` are
    /// looking at different pictures of where the media went, and until this
    /// key existed neither could tell which they had.
    ///
    /// Emitted whenever it is known, INCLUDING `signaled`, which is the common
    /// case. Omitting the common case would make absence mean two things --
    /// "a party said so" and "nobody recorded who said so" -- and the whole
    /// reason to record this is to keep a relay's claim apart from a party's.
    /// Absent therefore means only "nobody said".
    #[serde(skip_serializing_if = "Option::is_none")]
    dialog_assertion: Option<&'static str>,
    /// DSCP of this stream's MOST RECENT packet, when it differs from
    /// [`dscp`](Self::dscp).
    ///
    /// Present only on a stream that was re-marked in flight — an SBC or a
    /// policy boundary rewriting the codepoint partway through — because a
    /// steady stream repeating one number on every row is noise. Its presence
    /// IS the finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    dscp_last: Option<u8>,
}

/// JSON representation of a quality interval.
///
/// The three scored fields are the answer to "how good was the call at
/// 14:02:35", which the stream-level MOS cannot give: a mean over a six-minute
/// call hides the burst that caused the complaint. They are scored on the
/// interval's own jitter and loss and on the STREAM's resolved path delay, so
/// a reader comparing an interval against the headline is comparing two
/// figures on one basis.
#[derive(Serialize)]
struct QualityIntervalJson {
    /// Interval start, RFC 3339.
    timestamp: String,
    /// Jitter during the interval, milliseconds.
    jitter_ms: f64,
    /// Loss percentage during the interval.
    loss_pct: f64,
    /// Packets received during the interval.
    packets: u64,
    /// MOS for this interval alone. Read `verdict` before comparing it: on a
    /// codec with no impairment value this is a placeholder meaning "unknown",
    /// byte-identical to a grounded score.
    mos: f64,
    /// The R-factor `mos` was converted from, on the same inputs.
    r_factor: f64,
    /// `acceptable`, `degraded`, or `not_scorable` — never a color on the
    /// first two when the codec cannot be scored.
    verdict: &'static str,
    /// Whether `mos` and `r_factor` rest on a real impairment value.
    mos_grounded: bool,
}

/// What ICMP said about this capture's media, as it appears on a dialog.
///
/// # Why a dialog carries capture-wide counters
///
/// A media flow is not a dialog. Most of these findings belong to no call at
/// all — on one real corpus, 205 of 514 errors matched nothing the capture
/// held and one more quoted too little to be keyed on a flow — so `findings`
/// here can only ever be the subset whose attribution NAMED this dialog. The
/// `capture` block travels with it so that a consumer reading one call can
/// still tell that further evidence exists: without it, a `--call-report`
/// showing no findings would be indistinguishable from a capture that drew no
/// ICMP at all, and "looks clean because the surface cannot show it" is the
/// defect this field was added to remove. The complete ledger, findings and
/// all, is rendered capture-wide by `--report`.
#[derive(Serialize)]
struct IcmpMediaJson {
    /// Run-wide outcome counters. Present whenever the capture drew any ICMP
    /// error quoting non-SIP traffic.
    capture: IcmpMediaCaptureJson,
    /// The findings whose attribution named this dialog, busiest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    findings: Vec<IcmpMediaFindingJson>,
}

/// Run-wide media ICMP counters.
///
/// Three separate outcomes, never collapsed: `attributed + unattributed ==
/// errors`, and `sum(finding.errors) + unkeyed + untracked_flows == errors`. An
/// `unkeyed` error is one whose quote stopped before the ports, so it has no
/// flow to match — a THIRD state, not "matched nothing", and folding it into
/// `unattributed` alone would lose which of the two a reader is looking at.
#[derive(Serialize)]
struct IcmpMediaCaptureJson {
    /// ICMP errors quoting a datagram that was not a SIP request.
    errors: u64,
    /// How many of those were tied to media: the quote was RTP or RTCP, or the
    /// flow matched a tracked stream, or both.
    media: u64,
    /// How many reached a tracked stream or an SDP-advertised endpoint.
    attributed: u64,
    /// How many matched nothing this capture holds. The evidence is real; only
    /// the stream is unknown.
    unattributed: u64,
    /// How many quoted too little to name a flow at all.
    unkeyed: u64,
    /// How many reached no flow entry because the flow cap was full.
    untracked_flows: u64,
    /// How many were not tallied against an endpoint because the endpoint cap
    /// was full.
    untallied_endpoints: u64,
    /// Distinct quoted flows retained across the capture.
    flows: usize,
}

/// One quoted flow the network reported as undeliverable.
#[derive(Serialize)]
struct IcmpMediaFindingJson {
    /// Which rule tied this flow to tracked media: `flow`, `ssrc`, `endpoint`,
    /// `sdp_endpoint` or `none`.
    ///
    /// Never omitted and never defaulted. The five are not equally strong
    /// claims — `flow` is an exact directed 5-tuple match, `none` is no match
    /// at all — and a consumer that cannot tell them apart would present a
    /// guess with the confidence of a measurement.
    attribution: &'static str,
    /// `address:port` that sent the datagram that failed.
    source: String,
    /// `address:port` of the socket that did not answer. The thing to look at.
    unreachable_endpoint: String,
    /// Address of the device that reported the failure. Not the fault.
    reported_by: String,
    /// Transport the failed datagram used.
    transport: &'static str,
    /// The network's own words, e.g. `port unreachable`.
    description: String,
    /// Raw ICMP type byte.
    icmp_type: u8,
    /// Raw ICMP code byte.
    icmp_code: u8,
    /// How many errors named this flow. Exact, not the retained-sample count.
    errors: u64,
    /// What the quoted payload was: `rtp`, `rtcp`, `unread` or `not_media`.
    /// Distinct from `attribution` — what the router quoted, versus what
    /// sipnab could tie it to.
    payload: &'static str,
    /// RTP payload type, when the quote reached an RTP header.
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_type: Option<u8>,
    /// RTCP packet type, when the quote reached an RTCP header.
    #[serde(skip_serializing_if = "Option::is_none")]
    rtcp_packet_type: Option<u8>,
    /// SSRC read out of the quote, `0x`-prefixed, when it carried one.
    #[serde(skip_serializing_if = "Option::is_none")]
    ssrc: Option<String>,
    /// How many tracked streams the attribution rule matched. Zero for an
    /// SDP-only match, which by definition has no stream behind it.
    streams: usize,
    /// `Call-ID`s of the affected dialogs, when the match named any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    call_ids: Vec<String>,
    /// Plain-language rendering, identical to the one stderr prints.
    hint: String,
}

/// JSON representation of a complete dialog.
#[derive(Serialize)]
struct DialogJson {
    /// Always 1 under the current schema.
    schema_version: u32,
    /// Call-ID identifying the dialog. A later call that uses a Call-ID again
    /// has its place added, `<Call-ID>;call=2`.
    call_id: String,
    /// The Call-ID the messages carry. Omitted when `call_id` is that value.
    #[serde(skip_serializing_if = "Option::is_none")]
    sip_call_id: Option<String>,
    /// User portion of the From URI, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    /// User portion of the To URI, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<String>,
    /// From display name, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    from_display: Option<String>,
    /// To display name, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    to_display: Option<String>,
    /// Current dialog state (Display form, e.g. "InCall").
    state: String,
    /// The final response code that decided the outcome behind `state` — 200
    /// for an answered call, the 4xx/5xx/6xx for a failed one, 487 for a
    /// canceled one. `None` while the call is still in progress.
    ///
    /// Auth challenges are excluded: a call challenged then answered reports
    /// 200, not the 401. The challenge is the outcome only for a call that drew
    /// one and never authenticated.
    #[serde(skip_serializing_if = "Option::is_none")]
    final_status_code: Option<u16>,
    /// The reason phrase carried beside `final_status_code`, verbatim from the
    /// wire. Free text per [RFC 3261 section 7.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.2) — a sender may write anything, so
    /// `500 Service Unavailable` is legal and common. Match on the code, not
    /// this. `None` when there is no final response.
    #[serde(skip_serializing_if = "Option::is_none")]
    final_status_reason: Option<String>,
    /// SIP method that initiated the dialog.
    method: String,
    /// The `To` tags of the other forks that answered the opening request
    /// `2xx`, in the order they answered
    /// ([`crate::sip::dialog::SipDialog::forked_answers`]). Omitted, never
    /// empty, on a call one leg answered.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    forked_answers: Vec<String>,
    /// Number of SIP messages in the dialog.
    msg_count: usize,
    /// Wall-clock span from the first message to the newest one, seconds (0
    /// for single-message dialogs).
    duration_sec: f64,
    /// User-defined classification tags; omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    /// Transaction timing metrics.
    timing: TimingJson,
    /// Chronological SDP offer/answer exchanges.
    sdp_timeline: Vec<SdpExchangeJson>,
    /// Media diagnosis findings.
    diagnosis: DiagnosisJson,
    /// Signaling diagnosis findings, omitted entirely when nothing was
    /// detected — the spec's rule, and what keeps a clean dialog's JSON the size
    /// it was before this existed.
    ///
    /// `SignalingDiagnosis` is serialized directly rather than projected into a
    /// `*Json` twin like the media diagnosis above. The projection exists there
    /// because `MediaDiagnosis` carries fields the wire format does not want;
    /// this type was designed as the wire shape, so a second copy would be two
    /// definitions of one thing waiting to disagree.
    #[serde(skip_serializing_if = "Option::is_none")]
    signaling_diagnosis: Option<SignalingDiagnosis>,
    /// Why the call ended, when anything on the wire said so.
    ///
    /// Not a diagnosis and deliberately not inside `signaling_diagnosis`: a
    /// `BYE` carrying `Reason: Q.850;cause=16` is a healthy call clearing
    /// normally, and putting the cause among the fault detections would make
    /// every completed call render as a finding — the mistake AS4 fixed for
    /// keepalives.
    ///
    /// Serialized directly rather than projected into a `*Json` twin, for the
    /// reason `signaling_diagnosis` above is.
    ///
    /// Omitted, never null, on a call that never named a cause.
    #[serde(skip_serializing_if = "Option::is_none")]
    termination: Option<crate::sip::termination::Termination>,
    /// Recording metadata, when this call carried SIPREC (RFC 7866).
    ///
    /// Serialized directly rather than projected into a `*Json` twin, for the
    /// reason `signaling_diagnosis` above is: the parsed type was already the
    /// shape a reader wants, and a second copy is two definitions of one thing
    /// waiting to disagree.
    ///
    /// The load-bearing field is each stream's `label`. SIPREC describes what
    /// was recorded, and the label is what ties one recorded stream to an `m=`
    /// line in the offer -- so on a call with audio and video, it is the only
    /// route from a stream back to both its media description and the
    /// participant who owns it. Nothing else in the dialog carries that.
    ///
    /// Omitted, never null, on a call that is not recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    siprec: Option<crate::sip::siprec::SirecMetadata>,
    /// What ICMP said about this capture's MEDIA, when it said anything.
    ///
    /// Distinct from `signaling_diagnosis.icmp_unreachable`, which is keyed by
    /// `Call-ID` off a quoted SIP request. These are keyed by the quoted
    /// datagram's own 5-tuple, because a media datagram carries no `Call-ID` —
    /// so the two answer different questions ("why did this call fail to set
    /// up" versus "why could nobody hear anything") and are never merged.
    ///
    /// Omitted entirely when the capture drew no ICMP quoting non-SIP traffic,
    /// which keeps a clean capture's JSON the size it was before this existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    icmp_media: Option<IcmpMediaJson>,
    /// Pointer to the frame this dialog opened in, `<source>#<ordinal>@<digest>`.
    ///
    /// The same value `DialogSummary.frame` carries on REST and MCP. It is
    /// repeated here rather than shared because this type is a different wire
    /// shape (`from`/`to`, `diagnosis`, `sdp_timeline`), and `--json-dialogs`
    /// renders through this one — a fact worth stating, since assuming the two
    /// shapes were one is exactly how this field first shipped reaching REST
    /// and MCP but not `--json-dialogs`.
    ///
    /// Omitted, never null, when the dialog has no frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    frame: Option<String>,
    /// Which capture source delivered the message that OPENED this dialog —
    /// `wire`, `hep` or `uprobe`.
    ///
    /// First, never latest, matching `frame` above: in a composite run with no
    /// BPF filter excluding the mirrored signaling ports, the same message
    /// arrives from both sources, and a field reassigned per message would
    /// report whichever spoke last.
    ///
    /// Omitted, never null, when the opening message carried no origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    input_origin: Option<&'static str>,
    /// How many of the dialog's messages each source delivered, by origin
    /// name, when more than one source delivered any (DEDUP-1).
    ///
    /// A message the wire and a HEP feed both delivered is counted once in
    /// `msg_count` and once under each source here, so a source that missed
    /// a message shows as the smaller count. Omitted when one source, or
    /// none, delivered every message.
    #[serde(skip_serializing_if = "Option::is_none")]
    seen_by: Option<std::collections::BTreeMap<&'static str, usize>>,
    /// Associated RTP streams.
    streams: Vec<StreamJson>,
}

/// How many of `messages` each source delivered, by origin name, or `None`
/// when fewer than two sources delivered any. A message stored once with
/// copies merged into it counts under each source that delivered it.
fn seen_by(
    messages: &[crate::sip::SipMessage],
) -> Option<std::collections::BTreeMap<&'static str, usize>> {
    use crate::capture::parse::InputOrigin;
    let mut counts = std::collections::BTreeMap::new();
    for origin in InputOrigin::ALL {
        let bit = crate::sip::message::origin_bit(origin);
        let n = messages.iter().filter(|m| m.sources() & bit != 0).count();
        if n > 0 {
            counts.insert(origin.as_str(), n);
        }
    }
    (counts.len() > 1).then_some(counts)
}

// ── Public API ──────────────────────────────────────────────────────

/// Header names [`MessageJson`] already carries as their own fields.
///
/// The one place the exclusion is written down. Matched case-insensitively,
/// because [RFC 3261 section 7.3.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.1) makes header names case-insensitive and a sender
/// that writes `call-id` must not get a second copy of it.
///
/// Compact forms are not listed: the parser expands every registered one to
/// its long name before the header reaches here, so `f:` is already `From`.
const PROJECTED_HEADERS: &[&str] = &["Call-ID", "From", "To", "Contact", "User-Agent", "CSeq"];

/// Build the borrowed `MessageJson` projection of a SIP message — the
/// single source of truth for the NDJSON, writer, and `Value` variants.
fn build_message_json(msg: &SipMessage) -> MessageJson<'_> {
    let cseq = msg
        .cseq()
        .map(|(number, method)| CSeqJson { number, method });
    let response_context = if !msg.is_request {
        msg.cseq().map(|(seq, method)| format!("{seq} {method}"))
    } else {
        None
    };

    // Emit the raw SDP body only for application/sdp + valid UTF-8 (a non-UTF-8
    // body is left to the malformed path, not surfaced as a comparable sdp).
    let sdp = if msg
        .content_type()
        .is_some_and(crate::sip::message::is_sdp_media_type)
    {
        std::str::from_utf8(&msg.body).ok()
    } else {
        None
    };

    MessageJson {
        schema_version: 1,
        timestamp: msg.timestamp.to_rfc3339(),
        src: msg.src_addr.to_string(),
        src_port: msg.src_port,
        dst: msg.dst_addr.to_string(),
        dst_port: msg.dst_port,
        transport: msg.transport.as_str(),
        is_request: msg.is_request,
        method: msg.method.as_ref().map(|m| m.as_str()),
        status_code: msg.status_code,
        reason: msg.reason.as_deref(),
        call_id: msg.call_id(),
        from: msg.from_header(),
        to: msg.to_header(),
        contact: msg.contact(),
        ua: msg.user_agent(),
        has_sdp: msg.carries_sdp(),
        sdp,
        cseq,
        response_context,
        malformed: msg.malformations(),
        extension_headers: msg
            .headers
            .iter()
            .filter(|h| {
                !PROJECTED_HEADERS
                    .iter()
                    .any(|p| h.name.eq_ignore_ascii_case(p))
            })
            .map(|h| format!("{}: {}", h.name, h.value))
            .collect(),
        frame: msg.frame.as_ref().map(ToString::to_string),
        dscp: msg.dscp,
        input_origin: msg
            .input_origin
            .map(crate::capture::parse::InputOrigin::as_str),
    }
}

/// Serialize a SIP message as NDJSON (one JSON object per line).
///
/// Returns a single JSON line with a trailing newline, suitable for
/// piping to `jq` or other stream processors.
pub fn message_to_json(msg: &SipMessage) -> String {
    let mut buf = Vec::with_capacity(512);
    // The Vec writer cannot fail; write_message_json handles serializer
    // errors internally, so the buffer always holds a complete line.
    let _ = write_message_json(msg, &mut buf);
    // build_message_json emits only valid UTF-8 (strings are checked or
    // escaped by serde_json).
    String::from_utf8(buf).unwrap_or_default()
}

/// Serialize a SIP message as one NDJSON line (trailing newline included)
/// directly into `w` — the batch `-N --json` hot path, which avoids the
/// per-message intermediate `String` of `message_to_json`.
///
/// Output is byte-identical to `message_to_json`.
///
/// # Errors
///
/// Propagates only I/O errors from the writer; a pure serialization error
/// is converted into an `{"error": ...}` line instead.
pub fn write_message_json<W: std::io::Write>(msg: &SipMessage, w: &mut W) -> std::io::Result<()> {
    let json = build_message_json(msg);
    // serde_json::to_writer should not fail on these well-typed fields; an
    // I/O error propagates, a pure serialization error falls back to the
    // same error object message_to_json historically produced.
    match serde_json::to_writer(&mut *w, &json) {
        Ok(()) => {}
        Err(e) if e.is_io() => return Err(e.into()),
        Err(e) => write!(w, "{{\"error\":\"serialization failed: {e}\"}}")?,
    }
    w.write_all(b"\n")
}

/// Serialize a SIP message directly to a `serde_json::Value` — for
/// callers that need a structured object (MCP tool responses). Equal to
/// parsing the `message_to_json` line, without the print→re-parse
/// round-trip. Falls back to an `{"error": ...}` object on serialization
/// failure.
pub fn message_to_json_value(msg: &SipMessage) -> serde_json::Value {
    serde_json::to_value(build_message_json(msg))
        .unwrap_or_else(|e| serde_json::json!({"error": format!("serialization failed: {e}")}))
}

/// Pretty-printed variant of `message_to_json` for `--json-pretty`:
/// multi-line, human-readable objects instead of NDJSON. Still a valid
/// concatenated-JSON stream for tolerant parsers. Falls back to the
/// compact line if the pretty round-trip fails; always
/// newline-terminated.
pub fn message_to_json_pretty(msg: &SipMessage) -> String {
    let compact = message_to_json(msg);
    let mut pretty = serde_json::from_str::<serde_json::Value>(compact.trim_end())
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or(compact);
    if !pretty.ends_with('\n') {
        pretty.push('\n');
    }
    pretty
}

/// Serialize a dialog as one compact NDJSON line, newline-terminated.
///
/// The per-message stream has had a compact form since the beginning
/// ([`message_to_json`]); the per-dialog document has only ever existed
/// pretty-printed, over REST and MCP. That left the CLI with no way to ask
/// "one record per call" — the shape an operator actually wants when
/// triaging — so the documented answer was `--json` plus `jq` gymnastics
/// against a per-message stream, joining `status_code` back to `call_id`
/// by hand.
///
/// Same object as [`dialog_to_json`], one line instead of many, so a
/// pipeline can read it with `jq -c` or split on newlines.
///
/// # Arguments
///
/// * `dialog` — The dialog to serialize.
/// * `streams` — RTP streams associated with the dialog.
/// * `diagnosis` — Pre-computed media diagnosis to embed.
/// * `delay` — the one-way path delay evidence every MOS on this record is
///   scored with, including the per-interval ones.
///
/// # Returns
///
/// One compact JSON object followed by `\n`; an `{"error": ...}` line on
/// serialization failure, matching [`dialog_to_json`]'s behavior.
#[must_use]
pub fn dialog_to_ndjson(
    dialog: &SipDialog,
    streams: &[&RtpStream],
    diagnosis: &MediaDiagnosis,
    delay: crate::rtp::quality::MosDelay<'_>,
) -> String {
    let pretty = dialog_to_json(dialog, streams, diagnosis, delay);
    let mut line = serde_json::from_str::<serde_json::Value>(&pretty)
        .and_then(|v| serde_json::to_string(&v))
        .unwrap_or(pretty);
    line.push('\n');
    line
}

/// Serialize a dialog with associated streams and diagnosis as JSON.
///
/// Produces a complete JSON object with timing, SDP timeline, diagnosis,
/// and linked RTP stream details.
///
/// # Arguments
///
/// * `dialog` — The dialog to serialize.
/// * `streams` — RTP streams associated with the dialog.
/// * `diagnosis` — Pre-computed media diagnosis to embed.
/// * `delay` — the one-way path delay evidence every MOS on this record is
///   scored with, including the per-interval ones.
///
/// # Returns
///
/// A pretty-printed JSON object string (an `{"error": ...}` object on
/// serialization failure).
pub fn dialog_to_json(
    dialog: &SipDialog,
    streams: &[&RtpStream],
    diagnosis: &MediaDiagnosis,
    delay: crate::rtp::quality::MosDelay<'_>,
) -> String {
    let duration_sec = if dialog.messages.len() >= 2 {
        dialog.duration().num_milliseconds() as f64 / 1000.0
    } else {
        0.0
    };

    let timing = TimingJson {
        pdd_ms: dialog.timing.pdd_ms(),
        setup_ms: dialog.timing.setup_ms(),
        ring_ms: dialog.timing.ring_ms(),
        trying_delay_ms: dialog.timing.trying_delay_ms(),
        teardown_ms: dialog.timing.teardown_ms(),
        retransmits: dialog.timing.total_retransmits(),
    };

    let sdp_timeline: Vec<SdpExchangeJson> = dialog
        .sdp_timeline
        .iter()
        .map(|ex| {
            let direction = match ex.direction {
                crate::sip::sdp_timeline::OfferAnswer::Offer => "offer",
                crate::sip::sdp_timeline::OfferAnswer::Answer => "answer",
            };
            let event = ex.event.as_ref().map(|e| format!("{e:?}"));
            SdpExchangeJson {
                timestamp: ex.timestamp.to_rfc3339(),
                direction: direction.to_string(),
                codecs: ex.codecs.clone(),
                media_addr: ex.media_addr.clone(),
                media_port: ex.media_port,
                mode: ex.mode.clone(),
                event,
            }
        })
        .collect();

    let diag = DiagnosisJson {
        one_way_audio: diagnosis.one_way_audio,
        nat_mismatch: diagnosis.nat_mismatch,
        no_media: diagnosis.no_media,
        private_media_address: diagnosis.private_media_address,
        stun_sdp_mismatch: diagnosis.stun_sdp_mismatch.clone(),
        media_relay: diagnosis.media_relay.clone(),
        amplitude: diagnosis.amplitude.clone(),
        hints: diagnosis.hints.clone(),
    };

    let stream_jsons: Vec<StreamJson> = streams
        .iter()
        .map(|s| build_stream_json(s, delay))
        .collect();

    let json = DialogJson {
        schema_version: 1,
        call_id: dialog.call_id.clone(),
        sip_call_id: (dialog.occurrence > 1).then(|| dialog.sip_call_id().to_owned()),
        from: dialog.from_user.clone(),
        to: dialog.to_user.clone(),
        from_display: dialog.from_display.clone(),
        to_display: dialog.to_display.clone(),
        state: dialog.state().to_string(),
        final_status_code: dialog.final_status_code(),
        final_status_reason: dialog.final_status_code().and_then(|code| {
            dialog
                .messages
                .iter()
                .rev()
                .find(|m| m.status_code == Some(code))
                .and_then(|m| m.reason.clone())
        }),
        method: dialog.method.to_string(),
        forked_answers: dialog.forked_answers().to_vec(),
        msg_count: dialog.messages.len(),
        duration_sec,
        tags: dialog.tags.clone(),
        timing,
        sdp_timeline,
        diagnosis: diag,
        // Computed here rather than taken as a parameter: it is a property of the
        // dialog, which every caller already passes, so threading it through four
        // call sites would only create a way for one of them to forget.
        siprec: dialog.siprec_metadata.clone(),
        signaling_diagnosis: Some(crate::sip::diagnosis::diagnose_signaling(&dialog.messages))
            .filter(|d| !d.is_empty()),
        // Computed here for the reason `signaling_diagnosis` is: it is a
        // property of the messages every caller already passes.
        termination: crate::sip::termination::detect_termination(&dialog.messages),
        // Read from the run's resolved set for the same reason
        // `signaling_diagnosis` is computed here rather than passed in: it is a
        // property of the capture this dialog came from, and threading it
        // through every caller of this function would leave the most diagnostic
        // packet in a capture unread by whichever caller forgot.
        icmp_media: build_icmp_media_json(&crate::pipeline::icmp_media_findings(), &dialog.call_id),
        // The dialog's own record of where it opened, not `messages.first()`,
        // which compaction can replace with a later message.
        frame: dialog.first_frame.as_ref().map(ToString::to_string),
        // From the same message `frame` came from, so the two cannot name
        // different packets.
        input_origin: dialog.input_origin.map(|o| o.as_str()),
        seen_by: seen_by(&dialog.messages),
        streams: stream_jsons,
    };

    serde_json::to_string_pretty(&json)
        .unwrap_or_else(|e| format!("{{\"error\":\"serialization failed: {e}\"}}"))
}

/// Serialize an RTP stream as JSON.
///
/// Produces a complete pretty-printed JSON object with stream metadata,
/// quality metrics, and quality interval history (an `{"error": ...}`
/// object on serialization failure).
pub fn stream_to_json(stream: &RtpStream, delay: crate::rtp::quality::MosDelay<'_>) -> String {
    let json = build_stream_json(stream, delay);
    serde_json::to_string_pretty(&json)
        .unwrap_or_else(|e| format!("{{\"error\":\"serialization failed: {e}\"}}"))
}

/// Project one resolved media finding onto the wire.
///
/// The tier is written unconditionally. There is deliberately no code path
/// here that can emit a finding without one — an untiered finding reads as an
/// exact match to anything that does not know the difference, which is worse
/// than not emitting it.
fn build_icmp_media_finding_json(
    finding: &crate::pipeline::MediaIcmpFinding,
) -> IcmpMediaFindingJson {
    use crate::pipeline::QuotedMediaKind;
    let (payload_type, rtcp_packet_type) = match finding.payload {
        QuotedMediaKind::Rtp { payload_type, .. } => (Some(payload_type), None),
        QuotedMediaKind::Rtcp { packet_type, .. } => (None, Some(packet_type)),
        QuotedMediaKind::Unread | QuotedMediaKind::NotMedia => (None, None),
    };
    IcmpMediaFindingJson {
        attribution: finding.attribution_tier(),
        source: finding.source.clone(),
        unreachable_endpoint: finding.unreachable_endpoint.clone(),
        reported_by: finding.reported_by.clone(),
        transport: finding.transport,
        description: finding.description.clone(),
        icmp_type: finding.icmp_type,
        icmp_code: finding.icmp_code,
        errors: finding.errors,
        payload: finding.payload_kind(),
        payload_type,
        rtcp_packet_type,
        ssrc: finding.payload.ssrc().map(|s| format!("0x{s:08x}")),
        streams: finding.streams,
        call_ids: finding.call_ids.clone(),
        hint: finding.hint.clone(),
    }
}

/// The media ICMP block for one dialog, or `None` when the capture drew none.
///
/// `None` and "an empty findings list" are different answers and only the
/// first is representable: a capture that recorded media ICMP always emits the
/// `capture` counters even for a dialog no finding named, because the point of
/// the block is that a reader of one call can see the evidence exists.
///
/// Takes the resolved set rather than reading the process-global one so the
/// projection can be tested against a known set of findings.
fn build_icmp_media_json(
    resolved: &crate::pipeline::ResolvedIcmpMedia,
    call_id: &str,
) -> Option<IcmpMediaJson> {
    let report = resolved.report();
    if report.errors == 0 {
        return None;
    }
    Some(IcmpMediaJson {
        capture: IcmpMediaCaptureJson {
            errors: report.errors,
            media: report.media,
            attributed: report.attributed,
            unattributed: report.unattributed,
            unkeyed: report.unkeyed,
            untracked_flows: report.untracked_flows,
            untallied_endpoints: report.untallied_endpoints,
            flows: report.flows.len(),
        },
        findings: resolved
            .findings_for(call_id)
            .into_iter()
            .map(build_icmp_media_finding_json)
            .collect(),
    })
}

/// Build the internal `StreamJson` struct from an `RtpStream`, deriving
/// loss percentage and mapping quality intervals.
fn build_stream_json(stream: &RtpStream, delay: crate::rtp::quality::MosDelay<'_>) -> StreamJson {
    let total = stream.packet_count + stream.lost_packets;
    let loss_pct = if total > 0 {
        (stream.lost_packets as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    let intervals: Vec<QualityIntervalJson> = stream
        .quality_intervals
        .iter()
        .map(|qi| {
            // Scored through the same evidence the stream-level MOS is scored
            // through. A second scoring path here would resolve the path delay
            // differently and publish a trend that disagrees with the headline
            // it sits under — which is the defect `MosDelay` was extracted to
            // close on six other surfaces.
            let scored = delay.interval_score(stream, qi);
            QualityIntervalJson {
                timestamp: qi.timestamp.to_rfc3339(),
                jitter_ms: qi.jitter_ms,
                loss_pct: qi.loss_pct,
                packets: qi.packets,
                mos: scored.mos,
                r_factor: scored.r_factor,
                verdict: scored.verdict.as_str(),
                mos_grounded: scored.grounding.is_grounded(),
            }
        })
        .collect();

    let summary = crate::output::model::StreamSummary::of(stream, delay);
    StreamJson {
        mos: summary.mos,
        r_factor: summary.r_factor,
        mos_grounded: summary.mos_grounded,
        mos_grounding: summary.mos_grounding,
        mos_note: summary.mos_note,
        mos_wideband: summary.mos_wideband,
        mos_wideband_context: summary.mos_wideband_context,
        mos_wideband_unavailable: summary.mos_wideband_unavailable,
        round_trip_ms: summary.round_trip_ms,
        round_trip_source: summary.round_trip_source,
        schema_version: 1,
        ssrc: format!("0x{:08x}", stream.key.ssrc),
        codec: stream.codec.clone(),
        payload_type: stream.payload_type,
        src: stream.key.src.to_string(),
        dst: stream.key.dst.to_string(),
        packets: stream.packet_count,
        octets: stream.octet_count,
        jitter_ms: stream.jitter,
        loss_pct,
        orphaned: stream.orphaned(),
        associated_dialog: stream.associated_dialog.clone(),
        first_seen: stream.first_seen.to_rfc3339(),
        last_seen: stream.last_seen.to_rfc3339(),
        quality_intervals: intervals,
        burst_gap: stream.burst_gap_analysis(),
        not_forwarded: (stream.not_forwarded.packets > 0).then(|| stream.not_forwarded.clone()),
        // The stream's own record of where it began, stamped at creation --
        // nothing downstream retains the packets it could be re-derived from.
        frame: stream.first_frame.as_ref().map(ToString::to_string),
        dscp: stream.dscp_first,
        // Emitted only when it actually differs. `dscp_remarked()` is the one
        // predicate that decides this, here and everywhere else, so a reader
        // cannot meet a `dscp_last` that agrees with `dscp` on one surface and
        // not on another.
        dscp_last: stream.dscp_remarked().then_some(stream.dscp_last).flatten(),
        input_origin: stream.input_origin.map(|o| o.as_str()),
        // Emitted only when the binding crossed sources, decided by the one
        // predicate that decides it everywhere.
        dialog_origin: stream
            .dialog_bound_across_sources()
            .then(|| stream.dialog_origin.map(|o| o.as_str()))
            .flatten(),
        // NOT gated on anything, unlike `dialog_origin` above. That one is
        // emitted only when the binding crossed sources because agreement is
        // the uninteresting case and its absence is well defined. Here the
        // common case is `signaled`, and suppressing it would leave absence
        // meaning both "a party said so" and "nobody said" -- which is exactly
        // the distinction this field exists to preserve.
        dialog_assertion: stream.dialog_assertion.map(|a| a.as_str()),
    }
}

/// What this capture could NOT do, in one shape for every door.
///
/// Lives here rather than beside either server for the reason
/// `tests/surface_parity_test.rs` records about this exact file: both surfaces
/// delegate to it, so both surface scans include it, and a projection put
/// anywhere else would be invisible to the gate that keeps the two in step.
///
/// The contents are counts of things sipnab declined, could not read, or was
/// never given what it needed for. They are load-bearing in a way an ordinary
/// metric is not, because **their absence is not neutral**: a response that
/// omits them does not read as incomplete, it reads as clean.
// Deliberately NOT `Serialize`. `to_json` below is the wire shape, and a derive
// beside it would be a second one -- with different key names, since the field
// names here are Rust's -- that nothing stops a caller reaching for. One type,
// one spelling on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureCaveats {
    /// Media-creating relay commands seen and deliberately not attributed.
    ///
    /// `subscribe`, `publish` and `start recording` create media that belongs
    /// to a call without being one of its two legs. sipnab counts them rather
    /// than decoding them, and that is a decision rather than a gap: counted as
    /// an ordinary leg, a two-party call reports three streams, and the media
    /// analysis that judges one-way audio and asymmetry then answers a question
    /// nobody asked.
    ///
    /// Which makes the COUNT the disclosure. A run that saw `start recording`
    /// and said nothing is the failure `src/rtpengine/mod.rs` names in its own
    /// comment above the tally -- "a forensics tool that cannot say what it did
    /// not attribute" -- and until this projection existed, only the CLI's
    /// `--report` said it.
    pub media_creating_commands: u64,
    /// TLS decryption state for this run, or `None` when no decryptor was ever
    /// installed.
    ///
    /// `None` and a report of zeroes are opposite findings and must not be
    /// flattened together. Nothing supplied to decrypt WITH is not a decryption
    /// failure; keys supplied that opened nothing is the sharpest failure this
    /// tool can report, because the capture then holds ciphertext it can say
    /// nothing about while a dialog listing looks exactly like a quiet network.
    pub tls: Option<crate::capture::TlsDecryptReport>,
}

impl CaptureCaveats {
    /// Read the process-global tallies.
    ///
    /// Cheap and lock-free, the same shape as
    /// [`CaptureQuality::current`](crate::output::prometheus::CaptureQuality::current),
    /// so a server can call it while holding nothing.
    #[must_use]
    pub fn current() -> Self {
        Self {
            media_creating_commands: crate::relay::media_creating_commands_seen(),
            tls: crate::capture::published_tls_decrypt(),
        }
    }

    /// The block both servers embed, always present and always complete.
    ///
    /// Emitted at ZERO rather than omitted, unlike the optional keys on a
    /// stream. A key that appears only when something went wrong is a key no
    /// client learns exists, and this is the one class of number where a
    /// consumer has to be able to tell "nothing to report" from "this build
    /// does not report it".
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "media_creating_commands": self.media_creating_commands,
        });
        // The one block here that is legitimately absent, and the doc on the
        // field says why: no decryptor at all is not a decryption result. Every
        // other key in this object is present at zero.
        if let Some(tls) = self.tls
            && let Some(obj) = v.as_object_mut()
        {
            obj.insert(
                "tls".into(),
                serde_json::json!({
                    "keylog_entries": tls.keylog_entries,
                    "sessions_with_keys": tls.sessions_with_keys,
                    "app_data_records": tls.app_data_records,
                    "decrypted_records": tls.decrypted_records,
                    "undecrypted_records": tls.undecrypted_records(),
                    // Those of them that hold application data: the rest are
                    // handshake messages, which carry none.
                    "unread_records": tls.unread_records(),
                    "late_recovered": tls.late_recovered,
                    "late_evicted": tls.late_evicted,
                    // The finding, decided by ONE predicate rather than by each
                    // reader re-deriving it from the two counts above and
                    // getting the edge case wrong. A handshake carries records
                    // sipnab never loads keys for, so `app_data_records >
                    // decrypted_records` alone is not a failure.
                    "read_nothing": tls.read_nothing(),
                }),
            );
        }
        v
    }
}

#[cfg(test)]
mod caveat_tests {
    use super::CaptureCaveats;

    /// No decryptor at all is ABSENT, not a report of zeroes.
    ///
    /// The two are opposite findings with opposite remedies and they render
    /// identically if flattened: "nothing was supplied to decrypt with" is not
    /// a decryption failure, while "keys were supplied and opened nothing" is
    /// the sharpest failure this tool can report -- the capture is holding
    /// ciphertext it can say nothing about, and a dialog listing built from it
    /// looks exactly like a quiet network.
    ///
    /// This asserts the ABSENT arm only. The present arm needs a real decryptor
    /// and lives beside one, in `capture::decrypt`.
    #[test]
    fn no_decryptor_omits_the_block_rather_than_reporting_zeroes() {
        let caveats = CaptureCaveats {
            media_creating_commands: 0,
            tls: None,
        };
        let v = caveats.to_json();

        assert!(
            v.get("tls").is_none(),
            "a run with no decryptor must not publish a decryption result: {v}"
        );
        // Everything else stays present at zero. A key that appears only once
        // something has happened is a key no client learns exists.
        assert_eq!(
            v["media_creating_commands"], 0,
            "the counters that are always knowable stay present: {v}"
        );
    }

    /// With a decryptor, every count is published AND the verdict is computed
    /// once rather than left to each reader.
    ///
    /// `read_nothing` is the field that earns its place. A TLS handshake
    /// carries records sipnab never loads keys for, so `app_data_records >
    /// decrypted_records` is NOT by itself a failure -- a reader deriving the
    /// verdict from the two counts gets that edge case wrong, and gets it wrong
    /// in the direction of reporting a working capture as broken.
    #[test]
    fn a_decryptor_that_opened_nothing_says_so_in_one_field() {
        let opened_nothing = CaptureCaveats {
            media_creating_commands: 0,
            tls: Some(crate::capture::TlsDecryptReport {
                keylog_entries: 4,
                sessions_with_keys: 1,
                app_data_records: 900,
                decrypted_records: 0,
                late_recovered: 0,
                late_evicted: 0,
                late_still_held: 0,
                ..Default::default()
            }),
        };
        let v = opened_nothing.to_json();
        assert_eq!(v["tls"]["app_data_records"], 900);
        assert_eq!(v["tls"]["decrypted_records"], 0);
        assert_eq!(v["tls"]["undecrypted_records"], 900);
        assert_eq!(
            v["tls"]["read_nothing"], true,
            "900 records offered and none opened is the unambiguous failure: {v}"
        );

        // The edge case a hand-derived verdict gets wrong: a handshake leaves
        // some records permanently shut on a capture that is working fine.
        let mostly_working = CaptureCaveats {
            media_creating_commands: 0,
            tls: Some(crate::capture::TlsDecryptReport {
                keylog_entries: 4,
                sessions_with_keys: 1,
                app_data_records: 900,
                decrypted_records: 895,
                late_recovered: 0,
                late_evicted: 0,
                late_still_held: 0,
                ..Default::default()
            }),
        };
        let v = mostly_working.to_json();
        assert_eq!(
            v["tls"]["undecrypted_records"], 5,
            "the gap is reported rather than hidden: {v}"
        );
        assert_eq!(
            v["tls"]["read_nothing"], false,
            "a capture that opened 895 of 900 records is not a failed \
             decryption, and reporting it as one would send an operator after \
             keys that are already working: {v}"
        );
    }
}

// ── Tests ────────────────────────────────────────────────────────────

/// Tests for the NDJSON message projection (CSeq/SDP/malformed handling),
/// the writer/Value equivalence guarantees, and dialog/stream JSON shape.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::parse::TransportProto;
    use crate::rtp::parser::RtpHeader;
    use crate::rtp::stream::{RtpStream, StreamKey};
    use crate::sip::parser::parse_sip;
    use chrono::{DateTime, Utc};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The loopback IPv4 address used for all synthetic messages.
    fn localhost() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// Fixed timestamp (2024-06-15 12:00:00 UTC) for determinism.
    fn ts() -> Result<DateTime<Utc>, TestError> {
        Ok(
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("the timestamp is a single valid UTC instant")?,
        )
    }

    use crate::test_utils::build_sip_message as build_sip;

    /// Parse a minimal bodyless INVITE with a User-Agent header.
    fn make_invite() -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@example.com>",
                "Call-ID: json-test@example.com",
                "CSeq: 1 INVITE",
                "User-Agent: TestUA/1.0",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?)
    }

    /// A 200 OK to the `make_invite` transaction, so a dialog has an outcome.
    fn make_ok() -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@example.com>;tag=t2",
                "Call-ID: json-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?)
    }

    /// Build a fresh single-packet PCMU RTP stream with SSRC 0x12345678.
    /// The amplitude finding reaches the wire.
    ///
    /// Two halves of one fact: `MediaDiagnosis` carries the measurement and
    /// `DiagnosisJson` is what a REST or MCP reader actually gets. They are
    /// separate structs, and a field added to one and not the other is a
    /// finding that exists and reaches nobody. So this test reads the
    /// serialized form and not the measurement.
    #[test]
    fn a_dead_air_finding_reaches_the_serialized_dialog() -> Result<(), TestError> {
        let msg = make_invite()?;
        let dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?;
        let mut stream = make_stream()?;
        // Thirty seconds of mu-law 0xFF, which decodes to 0. Full-rate frames
        // of digital silence: every packet present, in sequence, at the right
        // rate, and the call is silent.
        for i in 0..1500u16 {
            stream
                .payload_buffer
                .push_back(crate::rtp::stream::RetainedFrame::new(
                    u32::from(i) * 160,
                    i,
                    vec![0xFFu8; 160],
                ));
        }
        let streams: Vec<&RtpStream> = vec![&stream];

        let diagnosis = crate::rtp::diagnosis::diagnose_media(
            &streams,
            &crate::rtp::diagnosis::MediaContext::default(),
        );
        let amplitude = diagnosis
            .amplitude
            .as_ref()
            .ok_or("audio was retained, so it must have been measured")?;
        assert!(amplitude.dead_air, "thirty seconds of zeros read as audio");

        let v: serde_json::Value = serde_json::from_str(&dialog_to_json(
            &dialog,
            &streams,
            &diagnosis,
            crate::rtp::quality::MosDelay::unknown(),
        ))
        .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(
            v["diagnosis"]["amplitude"]["dead_air"],
            serde_json::Value::Bool(true),
            "the finding did not reach the wire: {}",
            v["diagnosis"]
        );
        // The threshold travels with it, or the reader cannot argue with it.
        assert_eq!(
            v["diagnosis"]["amplitude"]["streams"][0]["report"]["floor_dbfs"],
            serde_json::json!(crate::rtp::amplitude::DEAD_AIR_FLOOR_DBFS),
            "the floor that produced the finding is not in the payload"
        );
        Ok(())
    }

    /// A run that kept no audio publishes NO amplitude object.
    ///
    /// The paired half. `dead_air: false` on a call nobody decoded reads as
    /// "checked, and fine", so absence is the only honest answer -- and a
    /// consumer written before this existed sees no change.
    #[test]
    fn a_run_without_retained_audio_publishes_no_amplitude_object() -> Result<(), TestError> {
        let msg = make_invite()?;
        let dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?;
        let stream = make_stream()?;
        assert!(
            stream.payload_buffer.is_empty(),
            "the fixture must have kept no audio"
        );
        let streams: Vec<&RtpStream> = vec![&stream];
        let diagnosis = crate::rtp::diagnosis::diagnose_media(
            &streams,
            &crate::rtp::diagnosis::MediaContext::default(),
        );
        assert!(diagnosis.amplitude.is_none());

        let v: serde_json::Value = serde_json::from_str(&dialog_to_json(
            &dialog,
            &streams,
            &diagnosis,
            crate::rtp::quality::MosDelay::unknown(),
        ))
        .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert!(
            v["diagnosis"].get("amplitude").is_none(),
            "an unmeasured call published an amplitude object: {}",
            v["diagnosis"]
        );
        Ok(())
    }

    fn make_stream() -> Result<RtpStream, TestError> {
        let key = StreamKey {
            ssrc: 0x12345678,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let hdr = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 100,
            timestamp: 0,
            ssrc: 0x12345678,
            payload_offset: 12,
        };
        Ok(RtpStream::new(key, &hdr, ts()?))
    }

    // Perf path (batch `-N --json`): the writer variant must produce bytes
    // identical to `message_to_json` — same NDJSON line, same trailing
    // newline — so switching the batch loop to it cannot change output.
    /// The writer variant is byte-identical to `message_to_json` for
    /// plain, SDP-carrying, and malformed messages.
    #[test]
    fn write_message_json_matches_message_to_json() -> Result<(), TestError> {
        let body = b"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 6000 RTP/AVP 8\r\na=label:a\\b\"c\r\n";
        let cl = format!("Content-Length: {}", body.len());
        let with_sdp = parse_sip(
            &build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                    "To: <sip:1002@example.com>",
                    "Call-ID: writer-eq@example.com",
                    "CSeq: 1 INVITE",
                    "Content-Type: application/sdp",
                    &cl,
                ],
                body,
            ),
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        // A malformed message (missing mandatory headers) exercises the
        // `malformed` array path.
        let malformed = req_with_headers(&["CSeq: 1 REGISTER", "Content-Length: 0"])?;
        for msg in [make_invite()?, with_sdp, malformed] {
            let mut buf = Vec::new();
            write_message_json(&msg, &mut buf)
                .map_err(|e| format!("write should succeed: {e:?}"))?;
            assert_eq!(
                String::from_utf8(buf).map_err(|e| format!("utf8: {e:?}"))?,
                message_to_json(&msg),
                "writer variant must be byte-identical"
            );
        }
        Ok(())
    }

    /// A message with a header the projection does not carry.
    fn make_message_with(extra: &[&str]) -> Result<SipMessage, TestError> {
        let mut headers = vec![
            "Via: SIP/2.0/UDP 198.51.100.1:5060;branch=z9hG4bKone",
            "From: \"Alice\" <sip:1001@example.com>;tag=t1",
            "To: <sip:1002@example.com>",
            "Call-ID: ext-hdr-test@example.com",
            "CSeq: 1 INVITE",
            "User-Agent: TestUA/1.0",
            "Contact: <sip:1001@198.51.100.1>",
            "Content-Length: 0",
        ];
        headers.extend_from_slice(extra);
        let raw = build_sip("INVITE sip:bob@example.com SIP/2.0", &headers, b"");
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?)
    }

    fn extension_headers_of(msg: &SipMessage) -> Vec<String> {
        message_to_json_value(msg)
            .get("extension_headers")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    }

    /// Every vendor-, carrier- and SBC-specific fact lives outside the closed
    /// field list, and until this there was no route to one of them short of
    /// re-reading the original capture a frame at a time.
    #[test]
    fn a_message_carries_the_headers_the_projection_leaves_out() -> Result<(), TestError> {
        let msg = make_message_with(&[
            "P-Asserted-Identity: <sip:+15551234567@carrier.example>",
            "Diversion: <sip:1003@example.com>;reason=user-busy",
            "X-Asterisk-HangupCauseCode: 17",
        ])?;
        let got = extension_headers_of(&msg);
        for expected in [
            "P-Asserted-Identity: <sip:+15551234567@carrier.example>",
            "Diversion: <sip:1003@example.com>;reason=user-busy",
            "X-Asterisk-HangupCauseCode: 17",
        ] {
            assert!(
                got.iter().any(|h| h == expected),
                "expected {expected:?} among {got:?}"
            );
        }
        Ok(())
    }

    /// Nothing the projection already carries is repeated here.
    ///
    /// Driven from ONE fixture in both directions, because the two halves fail
    /// differently and only together say the list is right: a header the
    /// projection gained without an exclusion appears twice, and an exclusion
    /// for a header the projection does not carry makes the value vanish from
    /// the answer entirely.
    #[test]
    fn no_projected_header_is_repeated_in_the_extension_list() -> Result<(), TestError> {
        let msg = make_message_with(&[])?;
        let value = message_to_json_value(&msg);
        let extensions = extension_headers_of(&msg);
        for (header, field) in [
            ("Call-ID", "call_id"),
            ("From", "from"),
            ("To", "to"),
            ("Contact", "contact"),
            ("User-Agent", "ua"),
            ("CSeq", "cseq"),
        ] {
            assert!(
                value.get(field).is_some(),
                "{field} is a projected field and must be present"
            );
            let prefix = format!("{header}: ");
            assert!(
                !extensions.iter().any(|h| h.starts_with(&prefix)),
                "{header} is already projected as `{field}` and must not be \
                 repeated; got {extensions:?}"
            );
        }
        Ok(())
    }

    /// Duplicates and order are preserved. `Via` is a stack: the order is the
    /// route the request took, and collapsing three lines into one entry (or
    /// reordering them) destroys the only record of the path.
    #[test]
    fn duplicate_headers_keep_their_order_and_multiplicity() -> Result<(), TestError> {
        let msg = make_message_with(&[
            "Via: SIP/2.0/UDP 198.51.100.2:5060;branch=z9hG4bKtwo",
            "Via: SIP/2.0/UDP 198.51.100.3:5060;branch=z9hG4bKthree",
        ])?;
        let vias: Vec<String> = extension_headers_of(&msg)
            .into_iter()
            .filter(|h| h.starts_with("Via: "))
            .collect();
        assert_eq!(vias.len(), 3, "three Via lines, three entries: {vias:?}");
        assert!(vias[0].contains("z9hG4bKone"), "{vias:?}");
        assert!(vias[1].contains("z9hG4bKtwo"), "{vias:?}");
        assert!(vias[2].contains("z9hG4bKthree"), "{vias:?}");
        Ok(())
    }

    /// A message whose every header is projected omits the key entirely,
    /// rather than carrying an empty array — the rule every optional field on
    /// this shape follows.
    #[test]
    fn a_message_with_nothing_left_over_omits_the_extension_list() -> Result<(), TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@example.com>",
                "Call-ID: nothing-left@example.com",
                "CSeq: 1 INVITE",
            ],
            b"",
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert!(
            message_to_json_value(&msg)
                .get("extension_headers")
                .is_none(),
            "expected the key to be absent, got {:?}",
            message_to_json_value(&msg).get("extension_headers")
        );
        Ok(())
    }

    /// The per-message half of packet provenance: a message carrying a
    /// `FrameRef` surfaces it in `--json` as the resolvable
    /// `<source>#<ordinal>@<digest>` string, and a message with none omits the
    /// key entirely (absent, never null). `DialogJson` already carried the
    /// dialog's opening frame; until this, `--json`'s message lines dropped the
    /// pointer `SipMessage.frame` was holding, so a per-message answer could
    /// not be traced to its bytes.
    #[test]
    fn message_json_surfaces_the_frame_pointer_when_present() -> Result<(), TestError> {
        use crate::capture::packet::{FrameOrigin, FrameRef};

        let mut msg = make_invite()?;
        assert!(
            message_to_json_value(&msg).get("frame").is_none(),
            "a message with no frame must omit the key, not emit null"
        );

        msg.frame = Some(FrameRef {
            // Whole frame.
            bytes: None,
            source: std::sync::Arc::from("capture.pcap"),
            origin: FrameOrigin {
                verifiable: false,
                ordinal: 4212,
                digest: Some(0x0123_4567_89ab_cdef),
            },
            kind: crate::capture::packet::FrameSource::Wire,
        });
        assert_eq!(
            message_to_json_value(&msg)
                .get("frame")
                .and_then(|f| f.as_str()),
            Some("capture.pcap#4212@0123456789abcdef"),
            "the frame pointer must be the resolvable <source>#<ordinal>@<digest> \
             string that --show-frame accepts"
        );
        Ok(())
    }

    /// The per-message half of capture-source provenance.
    ///
    /// `SipMessage` has carried `input_origin` since scanner-kill needed to
    /// decide whether an address was observed or asserted, and it died at the
    /// output boundary: the dialog summary names its origin, the message did
    /// not. That is the gap `TK7` exists for. A message whose bytes were
    /// lifted out of a process's TLS library carries a `frame` pointer that
    /// LOOKS exactly like a capture offset — `uprobe:opensips/954#3` beside
    /// `capture.pcap#4212` — so without this field a reader has no way to tell
    /// that one of them can never be followed to a frame.
    ///
    /// One spelling, from `InputOrigin::as_str`, which is the same function the
    /// dialog and stream summaries use. Absent, never null, when the message
    /// came from no captured packet, because "sipnab saw this on a wire" is a
    /// claim a synthesized message must not make.
    #[test]
    fn message_json_names_the_capture_source_that_delivered_it() -> Result<(), TestError> {
        use crate::capture::parse::InputOrigin;

        let mut msg = make_invite()?;
        msg.input_origin = None;
        assert!(
            message_to_json_value(&msg).get("input_origin").is_none(),
            "a message from no captured packet must omit the key, not claim it \
             came off a wire"
        );

        for origin in InputOrigin::ALL {
            msg.input_origin = Some(origin);
            assert_eq!(
                message_to_json_value(&msg)
                    .get("input_origin")
                    .and_then(serde_json::Value::as_str),
                Some(origin.as_str()),
                "the message line must name the source that delivered it, in \
                 the one spelling InputOrigin::as_str decides"
            );
        }
        Ok(())
    }

    // Perf path (MCP get_dialog/get_message): the Value variant must equal
    // parse(message_to_json) so replacing the to_string→from_str round-trip
    // cannot change any MCP response.
    /// The `Value` variant equals the parsed NDJSON line for request and
    /// response messages.
    #[test]
    fn message_to_json_value_matches_parsed_string() -> Result<(), TestError> {
        let resp = parse_sip(
            &build_sip(
                "SIP/2.0 200 OK",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=t2",
                    "Call-ID: value-eq@example.com",
                    "CSeq: 7 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            ),
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        for msg in [make_invite()?, resp] {
            let via_string: serde_json::Value =
                serde_json::from_str(message_to_json(&msg).trim_end())
                    .map_err(|e| format!("valid JSON: {e:?}"))?;
            assert_eq!(
                message_to_json_value(&msg),
                via_string,
                "Value variant must match the parsed NDJSON line"
            );
        }
        Ok(())
    }

    /// An INVITE serializes to valid JSON with schema, method, call_id,
    /// and UA fields.
    #[test]
    fn message_to_json_valid() -> Result<(), TestError> {
        let msg = make_invite()?;
        let json_str = message_to_json(&msg);

        // Must be valid JSON
        let parsed: serde_json::Value = serde_json::from_str(json_str.trim())
            .map_err(|e| format!("should be valid JSON: {e:?}"))?;

        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["method"], "INVITE");
        assert_eq!(parsed["call_id"], "json-test@example.com");
        assert_eq!(parsed["is_request"], true);
        assert!(parsed["timestamp"].is_string());
        assert!(parsed["ua"].is_string());
        Ok(())
    }

    /// A 200 OK serializes with status_code, is_request=false, and
    /// response_context.
    #[test]
    fn message_to_json_response() -> Result<(), TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                "Call-ID: json-resp@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        let json_str = message_to_json(&msg);
        let parsed: serde_json::Value = serde_json::from_str(json_str.trim())
            .map_err(|e| format!("should be valid JSON: {e:?}"))?;

        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["status_code"], 200);
        assert_eq!(parsed["is_request"], false);
        assert!(parsed["response_context"].is_string());
        Ok(())
    }

    /// Contact and the raw SDP body (incl. rtpmap lines) are emitted for
    /// cross-checking.
    #[test]
    fn message_to_json_includes_contact_and_sdp() -> Result<(), TestError> {
        // Field-digest cross-check (item 1): sipnab must EMIT Contact + the SDP
        // body so the comparator can verify them against tshark — without these
        // a dropped/mangled rtpmap or a corrupt Contact is invisible.
        let body = b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 6000 RTP/AVP 8 96\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:96 telephone-event/8000\r\n";
        let cl = format!("Content-Length: {}", body.len());
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@example.com>",
                "Contact: <sip:1001@127.0.0.1:5062>",
                "Call-ID: sdp-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Type: application/sdp",
                &cl,
            ],
            body,
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        let parsed = parsed_json(&msg)?;
        assert_eq!(parsed["contact"], "<sip:1001@127.0.0.1:5062>");
        let sdp = parsed["sdp"].as_str().ok_or("sdp body present")?;
        assert!(
            sdp.contains("m=audio 6000 RTP/AVP 8 96"),
            "sdp body emitted: {sdp}"
        );
        assert!(
            sdp.contains("a=rtpmap:96 telephone-event/8000"),
            "rtpmap present: {sdp}"
        );
        Ok(())
    }

    /// Without a Contact header or SDP body, both keys are omitted.
    #[test]
    fn message_to_json_omits_contact_and_sdp_when_absent() -> Result<(), TestError> {
        let parsed = parsed_json(&make_invite()?)?; // no Contact, empty body
        assert!(parsed.get("contact").is_none(), "no Contact header => omit");
        assert!(parsed.get("sdp").is_none(), "no SDP body => omit");
        Ok(())
    }

    /// A text/plain body is not surfaced as `sdp`.
    #[test]
    fn message_to_json_sdp_omitted_for_non_sdp_body() -> Result<(), TestError> {
        let body = b"plain text body";
        let cl = format!("Content-Length: {}", body.len());
        let raw = build_sip(
            "MESSAGE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:a@h>;tag=t1",
                "To: <sip:b@h>",
                "Call-ID: txt@h",
                "CSeq: 1 MESSAGE",
                "Content-Type: text/plain",
                &cl,
            ],
            body,
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert!(
            parsed_json(&msg)?.get("sdp").is_none(),
            "a non-application/sdp body must not be emitted as sdp"
        );
        Ok(())
    }

    /// Backslash and embedded quote in the SDP survive JSON escaping.
    #[test]
    fn message_to_json_sdp_preserves_adversarial_bytes() -> Result<(), TestError> {
        // backslash + embedded quote in the SDP must round-trip through JSON
        // string escaping intact (not corrupt the line or get dropped).
        let body = b"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 6000 RTP/AVP 8\r\na=label:a\\b\"c\r\n";
        let cl = format!("Content-Length: {}", body.len());
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:a@h>;tag=t1",
                "To: <sip:b@h>",
                "Call-ID: adv@h",
                "CSeq: 1 INVITE",
                "Content-Type: application/sdp",
                &cl,
            ],
            body,
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        let parsed = parsed_json(&msg)?; // must still be valid JSON
        let sdp = parsed["sdp"].as_str().ok_or("sdp present")?;
        assert!(
            sdp.contains("a=label:a\\b\"c"),
            "adversarial bytes preserved: {sdp:?}"
        );
        Ok(())
    }

    // ── SDP-LABEL3: `has_sdp` on every message object ──────────────────

    const HAS_SDP_BODY: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\n\
                                  t=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

    /// Parse one message: `start` line, an optional `Content-Type`, `body`.
    fn msg_with_body(
        start: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<SipMessage, TestError> {
        let ct = content_type.map(|ct| format!("Content-Type: {ct}"));
        let cl = format!("Content-Length: {}", body.len());
        let mut headers = vec![
            "From: <sip:a@example.com>;tag=t1",
            "To: <sip:b@example.com>",
            "Call-ID: has-sdp@example.com",
            "CSeq: 1 INVITE",
        ];
        if let Some(ct) = ct.as_deref() {
            headers.push(ct);
        }
        headers.push(&cl);
        let raw = build_sip(start, &headers, body);
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?)
    }

    /// A multipart body: a metadata part, then a part of `second_type`
    /// holding the SDP.
    fn has_sdp_multipart(second_type: &str) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"--B\r\nContent-Type: application/rs-metadata+xml\r\n\r\n<x/>\r\n");
        b.extend_from_slice(format!("--B\r\nContent-Type: {second_type}\r\n\r\n").as_bytes());
        b.extend_from_slice(HAS_SDP_BODY);
        b.extend_from_slice(b"\r\n--B--\r\n");
        b
    }

    /// The `has_sdp` value of `msg`'s NDJSON line, failing when it is absent
    /// or not a boolean.
    fn has_sdp_of(msg: &SipMessage) -> Result<bool, TestError> {
        Ok(parsed_json(msg)?
            .get("has_sdp")
            .ok_or("has_sdp is present on every message")?
            .as_bool()
            .ok_or("has_sdp is a boolean")?)
    }

    const INVITE_LINE: &str = "INVITE sip:b@example.com SIP/2.0";

    #[test]
    fn has_sdp_is_true_for_an_application_sdp_invite() -> Result<(), TestError> {
        let msg = msg_with_body(INVITE_LINE, Some("application/sdp"), HAS_SDP_BODY)?;
        assert!(has_sdp_of(&msg)?);
        assert!(
            parsed_json(&msg)?["sdp"].is_string(),
            "the body rides beside it"
        );
        Ok(())
    }

    /// A response with an answer is flagged the same way as the offer.
    #[test]
    fn has_sdp_is_true_for_a_200_ok_with_sdp() -> Result<(), TestError> {
        let msg = msg_with_body("SIP/2.0 200 OK", Some("application/sdp"), HAS_SDP_BODY)?;
        assert!(has_sdp_of(&msg)?);
        Ok(())
    }

    /// The field is present and `false`, never omitted: an absent key would
    /// leave a consumer unable to tell "no SDP" from "an older sipnab".
    #[test]
    fn has_sdp_is_false_and_present_without_a_body() -> Result<(), TestError> {
        assert!(!has_sdp_of(&make_invite()?)?);
        assert!(!has_sdp_of(&msg_with_body(
            "SIP/2.0 180 Ringing",
            None,
            b""
        )?)?);
        Ok(())
    }

    #[test]
    fn has_sdp_is_false_for_a_text_plain_body() -> Result<(), TestError> {
        let msg = msg_with_body(
            "MESSAGE sip:b@example.com SIP/2.0",
            Some("text/plain"),
            b"plain text body",
        )?;
        assert!(!has_sdp_of(&msg)?);
        Ok(())
    }

    /// A body declared as another type is that type, even when it starts `v=`.
    #[test]
    fn has_sdp_is_false_for_sdp_bytes_declared_as_another_type() -> Result<(), TestError> {
        let msg = msg_with_body(INVITE_LINE, Some("text/plain"), HAS_SDP_BODY)?;
        assert!(!has_sdp_of(&msg)?);
        Ok(())
    }

    /// The media type is case-insensitive ([RFC 2045 section 5.1](https://www.rfc-editor.org/rfc/rfc2045.html#section-5.1)).
    #[test]
    fn has_sdp_is_true_for_an_upper_case_content_type() -> Result<(), TestError> {
        let msg = msg_with_body(INVITE_LINE, Some("Application/SDP"), HAS_SDP_BODY)?;
        assert!(has_sdp_of(&msg)?);
        Ok(())
    }

    /// A SIPREC or SIP-I body is flagged when one of its parts is SDP.
    #[test]
    fn has_sdp_is_true_for_a_multipart_body_with_an_sdp_part() -> Result<(), TestError> {
        let ct = Some("multipart/mixed;boundary=B");
        let with = msg_with_body(INVITE_LINE, ct, &has_sdp_multipart("application/sdp"))?;
        assert!(has_sdp_of(&with)?);
        let without = msg_with_body(INVITE_LINE, ct, &has_sdp_multipart("application/isup"))?;
        assert!(!has_sdp_of(&without)?, "no SDP part, no SDP");
        Ok(())
    }

    /// A body with no `Content-Type` that starts `v=` is SDP: [RFC 3261 section 20.15](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.15)
    /// requires the header, and a peer that omits it is still read.
    #[test]
    fn has_sdp_is_true_for_an_undeclared_body_that_starts_like_sdp() -> Result<(), TestError> {
        let msg = msg_with_body(INVITE_LINE, None, HAS_SDP_BODY)?;
        assert!(has_sdp_of(&msg)?);
        Ok(())
    }

    /// The JSON says `has_sdp` exactly when the human label says `(SDP)`, on
    /// every case above: one rule, two renderings.
    #[test]
    fn has_sdp_agrees_with_the_label_on_every_message() -> Result<(), TestError> {
        let ct_multi = Some("multipart/mixed;boundary=B");
        let cases = [
            make_invite()?,
            msg_with_body(INVITE_LINE, Some("application/sdp"), HAS_SDP_BODY)?,
            msg_with_body("SIP/2.0 200 OK", Some("application/sdp"), HAS_SDP_BODY)?,
            msg_with_body("SIP/2.0 180 Ringing", None, b"")?,
            msg_with_body(INVITE_LINE, Some("text/plain"), HAS_SDP_BODY)?,
            msg_with_body(INVITE_LINE, Some("Application/SDP"), HAS_SDP_BODY)?,
            msg_with_body(INVITE_LINE, ct_multi, &has_sdp_multipart("application/sdp"))?,
            msg_with_body(
                INVITE_LINE,
                ct_multi,
                &has_sdp_multipart("application/isup"),
            )?,
            msg_with_body(INVITE_LINE, None, HAS_SDP_BODY)?,
        ];
        let mut flagged = 0;
        for msg in &cases {
            let label = msg.label();
            let has = has_sdp_of(msg)?;
            assert_eq!(has, label.ends_with(" (SDP)"), "label {label:?}");
            flagged += usize::from(has);
        }
        assert_eq!(flagged, 5, "the case list covers both answers");
        Ok(())
    }

    /// The `Value` and pretty projections carry the same flag as the line.
    #[test]
    fn has_sdp_is_the_same_in_every_projection() -> Result<(), TestError> {
        let msg = msg_with_body(INVITE_LINE, Some("application/sdp"), HAS_SDP_BODY)?;
        assert_eq!(message_to_json_value(&msg)["has_sdp"], true);
        let pretty: serde_json::Value = serde_json::from_str(&message_to_json_pretty(&msg))?;
        assert_eq!(pretty["has_sdp"], true);
        let none = make_invite()?;
        assert_eq!(message_to_json_value(&none)["has_sdp"], false);
        Ok(())
    }

    /// Parse a REGISTER request carrying exactly `headers`.
    fn req_with_headers(headers: &[&str]) -> Result<SipMessage, TestError> {
        let raw = build_sip("REGISTER sip:example.com SIP/2.0", headers, b"");
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?)
    }

    /// Serialize `msg` via `message_to_json` and parse it back to a Value.
    fn parsed_json(msg: &SipMessage) -> Result<serde_json::Value, TestError> {
        Ok(serde_json::from_str(message_to_json(msg).trim())
            .map_err(|e| format!("valid JSON: {e:?}"))?)
    }

    /// Requests carry the structured `cseq` object (SNB-0002).
    #[test]
    fn message_to_json_request_includes_cseq() -> Result<(), TestError> {
        // SNB-0002: requests MUST carry CSeq so re-requests within a dialog are
        // distinguishable — previously only responses got it (response_context).
        let parsed = parsed_json(&make_invite()?)?; // CSeq: 1 INVITE
        assert_eq!(parsed["is_request"], true);
        assert_eq!(parsed["cseq"]["number"], 1);
        assert_eq!(parsed["cseq"]["method"], "INVITE");
        Ok(())
    }

    /// Responses carry both `cseq` and the legacy `response_context`.
    #[test]
    fn message_to_json_response_includes_cseq() -> Result<(), TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "Call-ID: resp-cseq@example.com",
                "CSeq: 7 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        let parsed = parsed_json(&msg)?;
        assert_eq!(parsed["is_request"], false);
        assert_eq!(parsed["cseq"]["number"], 7);
        assert_eq!(parsed["cseq"]["method"], "INVITE");
        // response_context retained for backward compatibility (schema_version 1).
        assert_eq!(parsed["response_context"], "7 INVITE");
        Ok(())
    }

    /// Two REGISTERs differing only by CSeq number stay distinguishable.
    #[test]
    fn message_to_json_re_requests_are_distinguishable() -> Result<(), TestError> {
        // The exact SNB-0002 regression: two REGISTERs in one dialog differ only
        // by CSeq number; their JSON must reflect that, not collapse.
        let mk = |cseq: &str| {
            req_with_headers(&[
                &format!("CSeq: {cseq}"),
                "Call-ID: same-dialog@example.com",
                "Content-Length: 0",
            ])
        };
        let a = parsed_json(&mk("1 REGISTER")?)?;
        let b = parsed_json(&mk("2 REGISTER")?)?;
        assert_ne!(a["cseq"], b["cseq"], "distinct CSeq must not collapse");
        assert_eq!(a["cseq"]["number"], 1);
        assert_eq!(b["cseq"]["number"], 2);
        assert_eq!(a["cseq"]["method"], "REGISTER");
        Ok(())
    }

    /// `cseq` is omitted entirely when the CSeq header is absent.
    #[test]
    fn message_to_json_cseq_absent_when_header_missing() -> Result<(), TestError> {
        let msg = req_with_headers(&["Call-ID: no-cseq@example.com", "Content-Length: 0"])?;
        let parsed = parsed_json(&msg)?;
        assert!(
            parsed.get("cseq").is_none(),
            "cseq omitted when CSeq header absent, got {:?}",
            parsed.get("cseq")
        );
        Ok(())
    }

    /// Malformed/boundary CSeq values (garbage, missing method, empty,
    /// overflow) omit `cseq` instead of emitting garbage.
    #[test]
    fn message_to_json_cseq_omitted_when_malformed_or_boundary() -> Result<(), TestError> {
        // Adversarial / boundary: non-numeric seq, number-without-method, empty,
        // whitespace-only, and a u32-overflowing sequence are all unparseable per
        // RFC 3261 — the field is omitted entirely, never emitted garbled.
        for bad in [
            "CSeq: garbage INVITE",    // non-numeric sequence
            "CSeq: 5",                 // sequence with no method
            "CSeq: ",                  // empty value
            "CSeq: \t",                // whitespace-only value
            "CSeq: 4294967296 INVITE", // u32::MAX + 1 → overflow
        ] {
            let msg = req_with_headers(&[bad, "Call-ID: bad@example.com", "Content-Length: 0"])?;
            let parsed = parsed_json(&msg)?;
            assert!(
                parsed.get("cseq").is_none(),
                "cseq must be omitted for malformed {bad:?}, got {:?}",
                parsed.get("cseq")
            );
        }
        Ok(())
    }

    /// A `u32::MAX` CSeq sequence round-trips intact.
    #[test]
    fn message_to_json_cseq_max_u32_boundary() -> Result<(), TestError> {
        // u32::MAX is a valid CSeq sequence and must round-trip.
        let msg = req_with_headers(&[
            "CSeq: 4294967295 OPTIONS",
            "Call-ID: max-cseq@example.com",
            "Content-Length: 0",
        ])?;
        let parsed = parsed_json(&msg)?;
        assert_eq!(parsed["cseq"]["number"], 4294967295u32);
        assert_eq!(parsed["cseq"]["method"], "OPTIONS");
        Ok(())
    }

    /// A message missing Call-ID carries a `malformed` array naming it
    /// (SNB-0003).
    #[test]
    fn message_to_json_flags_malformed() -> Result<(), TestError> {
        // SNB-0003: a malformed message (missing mandatory Call-ID) carries a
        // `malformed` diagnostic array naming the defect.
        let msg = req_with_headers(&[
            "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1",
            "From: <sip:a@x>;tag=1",
            "To: <sip:b@x>",
            "CSeq: 1 REGISTER",
            "Content-Length: 0",
        ])?;
        let parsed = parsed_json(&msg)?;
        let m = parsed["malformed"]
            .as_array()
            .ok_or("malformed should be an array")?;
        assert!(
            m.iter()
                .any(|r| r.as_str().unwrap_or("").contains("Call-ID")),
            "expected a Call-ID reason, got {m:?}"
        );
        Ok(())
    }

    /// A well-formed message omits the `malformed` key.
    #[test]
    fn message_to_json_well_formed_omits_malformed() -> Result<(), TestError> {
        let msg = req_with_headers(&[
            "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1",
            "From: <sip:a@x>;tag=1",
            "To: <sip:b@x>",
            "Call-ID: clean@x",
            "CSeq: 1 REGISTER",
            "Content-Length: 0",
        ])?;
        let parsed = parsed_json(&msg)?;
        assert!(
            parsed.get("malformed").is_none(),
            "well-formed message must omit `malformed`, got {:?}",
            parsed.get("malformed")
        );
        Ok(())
    }

    /// `dialog` rendered by [`dialog_to_json`] with no streams, parsed.
    fn dialog_json_of(
        dialog: &crate::sip::dialog::SipDialog,
    ) -> Result<serde_json::Value, TestError> {
        let json_str = dialog_to_json(
            dialog,
            &[],
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        );
        Ok(serde_json::from_str(&json_str).map_err(|e| format!("should be valid JSON: {e:?}"))?)
    }

    /// A call answered by more than one fork names the other forks' tags.
    #[test]
    fn dialog_json_names_the_forked_answers() -> Result<(), TestError> {
        let mut dialog =
            crate::sip::dialog::SipDialog::new(&make_invite()?).ok_or("should create dialog")?;
        dialog.forked_answers = vec!["fork-c".to_string(), "fork-b".to_string()];
        let parsed = dialog_json_of(&dialog)?;
        assert_eq!(
            parsed["forked_answers"],
            serde_json::json!(["fork-c", "fork-b"]),
            "every other fork's tag, in arrival order"
        );
        Ok(())
    }

    /// A call one leg answered carries no `forked_answers` key, not an
    /// empty array, so its JSON is the size it was.
    #[test]
    fn dialog_json_omits_forked_answers_when_one_leg_answered() -> Result<(), TestError> {
        let dialog =
            crate::sip::dialog::SipDialog::new(&make_invite()?).ok_or("should create dialog")?;
        let parsed = dialog_json_of(&dialog)?;
        assert!(
            parsed.get("forked_answers").is_none(),
            "absent, got {parsed}"
        );
        Ok(())
    }

    /// The key carries the tags as the wire wrote them, one array element
    /// each, even a tag that holds JSON's own quote and backslash.
    #[test]
    fn dialog_json_keeps_a_forked_tag_verbatim() -> Result<(), TestError> {
        let mut dialog =
            crate::sip::dialog::SipDialog::new(&make_invite()?).ok_or("should create dialog")?;
        dialog.forked_answers = vec!["a\"b\\c".to_string()];
        let parsed = dialog_json_of(&dialog)?;
        assert_eq!(parsed["forked_answers"][0], "a\"b\\c", "verbatim");
        assert_eq!(
            parsed["forked_answers"].as_array().map(Vec::len),
            Some(1),
            "one element"
        );
        Ok(())
    }

    /// Dialog JSON carries schema, timing, sdp_timeline, diagnosis,
    /// streams, call_id, and state.
    #[test]
    fn dialog_to_json_contains_required_fields() -> Result<(), TestError> {
        let msg = make_invite()?;
        let dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("should create dialog")?;
        let stream = make_stream()?;
        let streams: Vec<&RtpStream> = vec![&stream];
        let diagnosis = MediaDiagnosis::default();

        let json_str = dialog_to_json(
            &dialog,
            &streams,
            &diagnosis,
            crate::rtp::quality::MosDelay::unknown(),
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).map_err(|e| format!("should be valid JSON: {e:?}"))?;

        assert_eq!(parsed["schema_version"], 1);
        assert!(parsed["timing"].is_object(), "should have timing object");
        assert!(
            parsed["sdp_timeline"].is_array(),
            "should have sdp_timeline array"
        );
        assert!(
            parsed["diagnosis"].is_object(),
            "should have diagnosis object"
        );
        assert!(parsed["streams"].is_array(), "should have streams array");
        assert!(parsed["call_id"].is_string());
        assert!(parsed["state"].is_string());
        // A single-INVITE dialog has nothing wrong with it, and the spec says the
        // object is omitted entirely rather than emitted empty.
        assert!(
            parsed.get("signaling_diagnosis").is_none(),
            "a clean dialog must omit signaling_diagnosis, got {:?}",
            parsed.get("signaling_diagnosis")
        );
        Ok(())
    }

    /// A recorded call carries its SIPREC metadata to the JSON surface.
    ///
    /// sipnab has parsed RFC 7866 `application/rs-metadata+xml` since long
    /// before this test, and stored the result on the dialog, where no surface
    /// read it: not the JSON output, not the REST API, not MCP, not the TUI.
    /// A parser with no reader is indistinguishable from an absent feature to
    /// everyone outside this repository.
    ///
    /// What it must carry is the part an operator cannot reconstruct from the
    /// SIP headers: which participant owns which stream. The `label` ties a
    /// stream to an `m=` line in the same offer, so a recorded call with two
    /// media descriptions -- the audio and video case -- can say which
    /// participant each belongs to.
    #[test]
    fn dialog_json_carries_siprec_metadata_when_the_call_is_recorded() -> Result<(), TestError> {
        let msg = make_invite()?;
        let mut dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("should create dialog")?;
        dialog.siprec_metadata = Some(crate::sip::siprec::SirecMetadata {
            session_id: Some("rs-1".to_string()),
            mode: Some("complete".to_string()),
            participants: vec![crate::sip::siprec::SirecParticipant {
                participant_id: Some("p1".to_string()),
                aor: Some("sip:alice@example.invalid".to_string()),
                name: Some("Alice".to_string()),
            }],
            streams: vec![crate::sip::siprec::SirecStream {
                stream_id: Some("s1".to_string()),
                label: Some("1".to_string()),
                participant_id: Some("p1".to_string()),
            }],
        });
        let stream = make_stream()?;
        let streams: Vec<&RtpStream> = vec![&stream];
        let diagnosis = MediaDiagnosis::default();

        let parsed: serde_json::Value = serde_json::from_str(&dialog_to_json(
            &dialog,
            &streams,
            &diagnosis,
            crate::rtp::quality::MosDelay::unknown(),
        ))
        .map_err(|e| format!("should be valid JSON: {e:?}"))?;

        let sr = &parsed["siprec"];
        assert_eq!(sr["session_id"], "rs-1");
        assert_eq!(sr["mode"], "complete");
        assert_eq!(
            sr["participants"][0]["aor"], "sip:alice@example.invalid",
            "the participant's AOR is what names who was recorded"
        );
        assert_eq!(
            sr["streams"][0]["label"], "1",
            "the label ties the stream to an m= line, which is the only route \
             from a recorded stream back to its media description"
        );
        assert_eq!(
            sr["streams"][0]["participant_id"], "p1",
            "and the participant it belongs to"
        );
        Ok(())
    }

    /// A call that is not recorded omits the key rather than emitting an empty
    /// object, matching every other optional block on this surface.
    #[test]
    fn dialog_json_omits_siprec_when_the_call_is_not_recorded() -> Result<(), TestError> {
        let msg = make_invite()?;
        let dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("should create dialog")?;
        let stream = make_stream()?;
        let streams: Vec<&RtpStream> = vec![&stream];
        let diagnosis = MediaDiagnosis::default();

        let parsed: serde_json::Value = serde_json::from_str(&dialog_to_json(
            &dialog,
            &streams,
            &diagnosis,
            crate::rtp::quality::MosDelay::unknown(),
        ))
        .map_err(|e| format!("should be valid JSON: {e:?}"))?;

        assert!(
            parsed.get("siprec").is_none(),
            "an ordinary call must omit siprec entirely, got {:?}",
            parsed.get("siprec")
        );
        Ok(())
    }

    /// A normally-cleared call carries its termination cause.
    ///
    /// The wiring test for `sip::termination`. The module's own tests cover
    /// the parsing; this proves the block reaches the report at all — which is
    /// the half that was missing, because `Reason` was already parsed and was
    /// read in exactly one place that a `BYE` never reaches.
    #[test]
    fn dialog_json_carries_the_termination_cause_from_a_bye() -> Result<(), TestError> {
        let msg = make_invite()?;
        let mut dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("should create dialog")?;
        let raw = "BYE sip:b@example.com SIP/2.0\r\n\
                   Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK9\r\n\
                   From: <sip:a@example.com>;tag=1\r\n\
                   To: <sip:b@example.com>;tag=2\r\n\
                   Call-ID: test-call-id@example.com\r\n\
                   CSeq: 2 BYE\r\n\
                   Reason: Q.850;cause=38;text=\"Network out of order\"\r\n\
                   Content-Length: 0\r\n\r\n";
        let bye = crate::sip::parser::parse_sip(
            raw.as_bytes(),
            msg.timestamp,
            msg.src_addr,
            msg.dst_addr,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("fixture parses: {e:?}"))?;
        dialog.messages.push(bye);

        let stream = make_stream()?;
        let streams: Vec<&RtpStream> = vec![&stream];
        let json_str = dialog_to_json(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).map_err(|e| format!("should be valid JSON: {e:?}"))?;

        let t = &parsed["termination"];
        assert!(t.is_object(), "expected termination, got {json_str}");
        assert_eq!(t["cause_code"], 38);
        assert_eq!(t["cause_text"], "Network out of order");
        assert_eq!(t["protocol"], "Q.850");
        assert_eq!(t["source_header"], "Reason");
        // frame_ref points into dialog.messages: the BYE is index 1.
        assert_eq!(t["frame_ref"], 1);
        Ok(())
    }

    /// A call that never said why it ended omits the block entirely, rather
    /// than carrying a null a reader has to interpret. Same rule as `siprec`
    /// and `icmp_media` above, and it keeps a clean dialog's JSON the size it
    /// was before this existed.
    #[test]
    fn dialog_json_omits_termination_when_nothing_named_a_cause() -> Result<(), TestError> {
        let msg = make_invite()?;
        let dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("should create dialog")?;
        let stream = make_stream()?;
        let streams: Vec<&RtpStream> = vec![&stream];
        let json_str = dialog_to_json(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).map_err(|e| format!("should be valid JSON: {e:?}"))?;
        assert!(
            parsed.get("termination").is_none(),
            "a call with no stated cause must omit termination, got {:?}",
            parsed.get("termination")
        );
        Ok(())
    }

    /// A failed dialog carries `signaling_diagnosis` with its evidence indices.
    ///
    /// This is the wiring test, not a detection test — `sip::diagnosis` covers the
    /// detections. What it proves is that the diagnosis reaches the surface at
    /// all, which a module with passing unit tests and no caller would not.
    #[test]
    fn dialog_json_carries_signaling_diagnosis_when_the_call_failed() -> Result<(), TestError> {
        let msg = make_invite()?;
        let mut dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("should create dialog")?;

        // A 503 on the same dialog: detection 1.
        let raw = "SIP/2.0 503 Service Unavailable\r\n\
                   Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
                   From: <sip:a@example.com>;tag=1\r\n\
                   To: <sip:b@example.com>;tag=2\r\n\
                   Call-ID: test-call-id@example.com\r\n\
                   CSeq: 1 INVITE\r\n\
                   Reason: Q.850;cause=34\r\n\
                   Content-Length: 0\r\n\r\n";
        let resp = crate::sip::parser::parse_sip(
            raw.as_bytes(),
            msg.timestamp,
            msg.dst_addr,
            msg.src_addr,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("fixture parses: {e:?}"))?;
        dialog.messages.push(resp);

        let stream = make_stream()?;
        let streams: Vec<&RtpStream> = vec![&stream];
        let json_str = dialog_to_json(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).map_err(|e| format!("should be valid JSON: {e:?}"))?;

        let sd = &parsed["signaling_diagnosis"];
        assert!(
            sd.is_object(),
            "expected signaling_diagnosis, got {json_str}"
        );
        assert_eq!(sd["final_failure"]["code"], 503);
        assert_eq!(sd["final_failure"]["reason_header"], "Q.850;cause=34");
        // Evidence points into dialog.messages: the response is index 1.
        assert_eq!(sd["final_failure"]["evidence"][0], 1);
        assert!(
            sd["hints"][0].as_str().is_some_and(|h| h.contains("503")),
            "hint should name the code, got {:?}",
            sd["hints"]
        );
        Ok(())
    }

    /// Stream JSON carries schema, hex SSRC, and numeric quality fields.
    /// `dialog_to_ndjson` is one compact line carrying the same object.
    ///
    /// The per-message stream has had a compact form from the start; the
    /// per-dialog document only existed pretty-printed, over REST and MCP, so
    /// the CLI had no way to ask for one record per call. The documented answer
    /// was `--json` plus jq, joining `status_code` back to `call_id` by hand
    /// across a per-message stream that also carries every provisional response.
    #[test]
    fn dialog_ndjson_is_one_compact_line() -> Result<(), TestError> {
        let msg = make_invite()?;
        let mut dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?;
        dialog.messages.push(make_ok()?);
        let stream = make_stream()?;
        let streams: Vec<&RtpStream> = vec![&stream];
        let line = dialog_to_ndjson(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        );

        assert!(line.ends_with('\n'), "must be newline-terminated");
        assert_eq!(
            line.trim_end().lines().count(),
            1,
            "one dialog is one line, or a reader cannot split on newlines"
        );
        let compact: serde_json::Value =
            serde_json::from_str(line.trim_end()).map_err(|e| format!("valid JSON: {e:?}"))?;
        let pretty: serde_json::Value = serde_json::from_str(&dialog_to_json(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        ))
        .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(compact, pretty, "same document, different whitespace");
        Ok(())
    }

    /// Media ICMP findings published by another test do not reach this one.
    ///
    /// `dialog_to_json` reads the resolved media findings, and the capture-wide
    /// `icmp_media` block is emitted for every dialog once any finding exists,
    /// whatever its Call-ID. When the set was one process-global, a test that
    /// published findings changed the document every concurrently running
    /// test rendered: `dialog_ndjson_is_one_compact_line` failed with an
    /// `icmp_media` block in its compact line and none in its pretty render.
    /// The other thread here publishes strictly between the two renders, so
    /// the overlap that was left to chance in the full suite happens on every
    /// run.
    #[test]
    #[serial_test::serial(icmp_evidence)]
    fn another_threads_published_media_findings_do_not_reach_this_render() -> Result<(), TestError>
    {
        let msg = make_invite()?;
        let dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?;
        let render = || {
            dialog_to_json(
                &dialog,
                &[],
                &MediaDiagnosis::default(),
                crate::rtp::quality::MosDelay::unknown(),
            )
        };

        let before = render();

        let published = std::sync::Arc::new(std::sync::Barrier::new(2));
        let rendered = std::sync::Arc::new(std::sync::Barrier::new(2));
        let other = {
            let published = std::sync::Arc::clone(&published);
            let rendered = std::sync::Arc::clone(&rendered);
            std::thread::spawn(move || {
                // A Call-ID this dialog does not have: the capture-wide block
                // is emitted for every dialog, not only the ones named.
                crate::pipeline::publish_icmp_media_for_test(resolved_one_per_tier(
                    "unrelated@example.com",
                ));
                published.wait();
                // Hold the findings until the second render is done, then
                // clear them the way every publishing test does.
                rendered.wait();
                crate::pipeline::reset_icmp_evidence();
            })
        };

        published.wait();
        let after = render();
        rendered.wait();
        other.join().map_err(|_| "the publishing thread panicked")?;

        assert_eq!(
            before, after,
            "another thread's published media ICMP findings changed this thread's render"
        );
        Ok(())
    }

    /// The dialog document carries the code that decided the outcome.
    ///
    /// Without it, `state` says `Failed` and the reader still has to go back to
    /// the message stream to learn whether that was a 486, a 503 or a 404 —
    /// which is the whole reason the per-message workaround existed.
    #[test]
    fn dialog_json_carries_the_final_status() -> Result<(), TestError> {
        let msg = make_invite()?;
        let mut dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?;
        dialog.messages.push(make_ok()?);
        let stream = make_stream()?;
        let streams: Vec<&RtpStream> = vec![&stream];
        let v: serde_json::Value = serde_json::from_str(&dialog_to_json(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        ))
        .map_err(|e| format!("valid JSON: {e:?}"))?;
        // The fixture answers with a 200, so the outcome is 200 and the reason
        // is whatever the fixture's response carried.
        assert_eq!(
            v.get("final_status_code")
                .and_then(serde_json::Value::as_u64),
            Some(200),
            "an answered dialog reports its 200"
        );
        assert!(
            v.get("final_status_reason").is_some(),
            "a code with no reason phrase beside it makes a ticket harder to read"
        );
        Ok(())
    }

    #[test]
    fn stream_to_json_contains_required_fields() -> Result<(), TestError> {
        let stream = make_stream()?;
        let json_str = stream_to_json(&stream, crate::rtp::quality::MosDelay::unknown());
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).map_err(|e| format!("should be valid JSON: {e:?}"))?;

        assert_eq!(parsed["schema_version"], 1);
        assert!(parsed["ssrc"].is_string());
        assert!(parsed["jitter_ms"].is_number());
        assert!(parsed["loss_pct"].is_number());
        assert!(parsed["packets"].is_number());
        assert_eq!(parsed["ssrc"], "0x12345678");
        Ok(())
    }

    /// The stream object carries the headline MOS figures `GET /v1/streams`
    /// carries, from the same projection, so `--json-dialogs`, a single-stream
    /// REST read, the exec hooks and MCP cannot disagree with the list.
    #[test]
    fn the_stream_object_carries_the_headline_mos_figures() -> Result<(), TestError> {
        let mut stream = make_stream()?;
        stream.codec = Some("PCMU".to_string());
        let delay = crate::rtp::quality::MosDelay::unknown();
        let summary = crate::output::model::StreamSummary::of(&stream, delay);
        let v: serde_json::Value = serde_json::from_str(&stream_to_json(&stream, delay))
            .map_err(|e| format!("JSON: {e:?}"))?;
        assert_eq!(v["mos"].as_f64(), Some(summary.mos), "{v}");
        assert_eq!(v["r_factor"].as_f64(), Some(summary.r_factor), "{v}");
        assert_eq!(v["mos_grounded"], true, "{v}");
        assert_eq!(v["mos_grounding"], summary.mos_grounding, "{v}");
        assert!(v.get("mos_wideband").is_none(), "narrowband: {v}");
        Ok(())
    }

    /// A store holding one PCMU stream from 10.0.0.1:29000 to 10.0.0.2:39000,
    /// SSRC `0x77777777`, and, when `echo` is set, a receiver report about it
    /// whose sender-report echo puts the round trip at 120 ms.
    fn store_with_one_stream(
        echo: bool,
    ) -> Result<crate::rtp::stream_store::StreamStore, TestError> {
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport, RtcpPacket};
        let mut ss = crate::rtp::stream_store::StreamStore::new(4);
        let at = chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("ts")?;
        let parsed = crate::capture::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: at,
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 29000,
            dst_port: 39000,
            transport: crate::capture::parse::TransportProto::Udp,
            payload: vec![0u8; 12 + 160].into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        };
        let rtp = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 160,
            ssrc: 0x7777_7777,
            payload_offset: 12,
        };
        ss.process_rtp(&parsed, &rtp, at);
        if echo {
            let seen_at = chrono::DateTime::from_timestamp(1_700_000_100, 0).ok_or("ts")?;
            ss.process_rtcp(
                &[RtcpPacket::ReceiverReport(ReceiverReport {
                    ssrc: 0x9999,
                    reports: vec![ReceptionReport {
                        ssrc: 0x7777_7777,
                        fraction_lost: 0,
                        cumulative_lost: 0,
                        highest_seq: 10,
                        jitter: 5,
                        last_sr: crate::rtp::rtcp::compact_ntp_for_test(
                            seen_at - chrono::TimeDelta::milliseconds(120),
                        ),
                        delay_since_sr: 0,
                    }],
                })],
                seen_at,
                None,
            );
        }
        Ok(ss)
    }

    /// The stream object every JSON door prints (`--json-dialogs`, a
    /// single-stream REST read, the exec hooks) carries a round trip the store
    /// derived from an SR echo, labeled as such, from the one projection.
    #[test]
    fn the_stream_object_carries_a_derived_round_trip_with_its_source() -> Result<(), TestError> {
        let ss = store_with_one_stream(true)?;
        let stream = ss.iter().next().ok_or("one stream")?;
        let delay = crate::rtp::quality::MosDelay::from_capture(&ss);
        let v: serde_json::Value = serde_json::from_str(&stream_to_json(stream, delay))
            .map_err(|e| format!("JSON: {e:?}"))?;
        let ms = v["round_trip_ms"]
            .as_f64()
            .ok_or_else(|| format!("the stream object must carry the round trip: {v}"))?;
        assert!(
            (ms - 120.0).abs() < 2.0,
            "about 120 ms from the SR echo, got {ms}"
        );
        assert_eq!(v["round_trip_source"], "sender_report_echo", "{v}");
        let summary = crate::output::model::StreamSummary::of(stream, delay);
        assert_eq!(
            summary.round_trip_ms,
            v["round_trip_ms"].as_f64(),
            "the summary every other surface serializes carries the same figure"
        );
        Ok(())
    }

    /// With no RTCP in the store, the stream object omits both keys.
    #[test]
    fn the_stream_object_omits_a_round_trip_nobody_measured() -> Result<(), TestError> {
        let ss = store_with_one_stream(false)?;
        let stream = ss.iter().next().ok_or("one stream")?;
        let v: serde_json::Value = serde_json::from_str(&stream_to_json(
            stream,
            crate::rtp::quality::MosDelay::from_capture(&ss),
        ))
        .map_err(|e| format!("JSON: {e:?}"))?;
        assert!(
            v.get("round_trip_ms").is_none() && v.get("round_trip_source").is_none(),
            "absent, never null or 0: {v}"
        );
        Ok(())
    }

    /// An AMR-WB stream's object carries the wideband score too.
    #[test]
    #[serial_test::serial(listening_context)]
    fn an_amr_wb_stream_object_carries_its_wideband_score() -> Result<(), TestError> {
        let mut stream = make_stream()?;
        stream.codec = Some("AMR-WB".to_string());
        stream.amr_frame_types_seen = 1u16 << 2;
        let delay = crate::rtp::quality::MosDelay::unknown();
        let summary = crate::output::model::StreamSummary::of(&stream, delay);
        let v: serde_json::Value = serde_json::from_str(&stream_to_json(&stream, delay))
            .map_err(|e| format!("JSON: {e:?}"))?;
        assert_eq!(v["mos_wideband"].as_f64(), summary.mos_wideband, "{v}");
        assert_eq!(v["mos_wideband_context"], "monotic", "{v}");
        assert_eq!(v["mos_grounded"], false, "{v}");
        assert!(v["mos_note"].is_string(), "the placeholder says so: {v}");
        Ok(())
    }

    // ── ICMP media on the per-dialog document ──────────────────────────

    /// One finding at `matched`, naming `call_ids`.
    fn media_finding(
        matched: crate::pipeline::MediaMatch,
        call_ids: &[&str],
    ) -> crate::pipeline::MediaIcmpFinding {
        crate::pipeline::MediaIcmpFinding {
            source: "192.0.2.1:40000".to_string(),
            unreachable_endpoint: "192.0.2.2:20000".to_string(),
            reported_by: "192.0.2.9".to_string(),
            transport: "UDP",
            description: "port unreachable".to_string(),
            icmp_type: 3,
            icmp_code: 3,
            errors: 4,
            payload: crate::pipeline::QuotedMediaKind::Rtp {
                ssrc: 0x0BAD_F00D,
                payload_type: 0,
            },
            matched,
            streams: 1,
            call_ids: call_ids.iter().map(|s| (*s).to_string()).collect(),
            hint: "audio sent that way is discarded".to_string(),
        }
    }

    /// A resolved set holding one finding per tier, all naming `call_id`,
    /// with counters that exercise all three outcomes.
    fn resolved_one_per_tier(call_id: &str) -> crate::pipeline::ResolvedIcmpMedia {
        use crate::pipeline::MediaMatch;
        let flows: Vec<_> = [
            MediaMatch::Flow,
            MediaMatch::Ssrc,
            MediaMatch::Endpoint,
            MediaMatch::SdpEndpoint,
        ]
        .into_iter()
        .map(|m| media_finding(m, &[call_id]))
        .chain(std::iter::once(media_finding(MediaMatch::None, &[])))
        .collect();
        crate::pipeline::ResolvedIcmpMedia::new(crate::pipeline::IcmpMediaReport {
            // 5 flows x 4 errors, plus 3 that never reached a flow at all.
            errors: 23,
            media: 20,
            attributed: 16,
            unattributed: 7,
            unkeyed: 3,
            untracked_flows: 0,
            untallied_endpoints: 0,
            flows,
            endpoints: Vec::new(),
        })
    }

    /// Every emitted finding names its attribution tier.
    ///
    /// This is the whole point of the field. A consumer that cannot tell a
    /// `none`-tier guess from a `flow`-tier exact 5-tuple match will present
    /// both with the same confidence, which is worse than emitting neither —
    /// so a finding without `attribution` must never be representable.
    #[test]
    fn every_emitted_media_finding_names_its_attribution_tier() -> Result<(), TestError> {
        let resolved = resolved_one_per_tier("call-1@example.com");
        let block = build_icmp_media_json(&resolved, "call-1@example.com")
            .ok_or("a capture with errors must emit the block")?;
        let v = serde_json::to_value(&block).map_err(|e| format!("serializes: {e:?}"))?;

        let findings = v["findings"].as_array().ok_or("findings array")?;
        assert_eq!(findings.len(), 4, "four tiers named this call");
        let mut tiers: Vec<&str> = Vec::new();
        for (i, f) in findings.iter().enumerate() {
            let tier = f
                .get("attribution")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    format!("finding {i} reached a consumer with no attribution tier: {f}")
                })?;
            assert!(
                ["flow", "ssrc", "endpoint", "sdp_endpoint", "none"].contains(&tier),
                "finding {i} names an unknown tier {tier:?}"
            );
            tiers.push(tier);
        }
        tiers.sort_unstable();
        assert_eq!(tiers, ["endpoint", "flow", "sdp_endpoint", "ssrc"]);
        Ok(())
    }

    /// The three outcomes stay three: `unkeyed` is not folded into anything.
    ///
    /// A quote that stopped before the ports has no flow to match — a THIRD
    /// state, not "matched nothing" — and #98's invariants
    /// (`attributed + unattributed == errors`, and
    /// `sum(flow errors) + unkeyed + untracked == errors`) are only checkable
    /// while the counters stay apart.
    #[test]
    fn the_capture_block_keeps_unkeyed_as_its_own_outcome() -> Result<(), TestError> {
        let resolved = resolved_one_per_tier("call-1@example.com");
        let block = build_icmp_media_json(&resolved, "call-1@example.com").ok_or("block")?;
        let v = serde_json::to_value(&block).map_err(|e| format!("serializes: {e:?}"))?;
        let c = &v["capture"];

        let n = |k: &str| {
            c.get(k)
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| format!("capture block dropped `{k}`: {c}"))
        };
        assert_eq!(n("unkeyed")?, 3, "unkeyed must survive as its own count");
        assert_eq!(
            n("attributed")? + n("unattributed")?,
            n("errors")?,
            "every error is attributed or unattributed, never neither nor both"
        );
        let per_flow: u64 = resolved.report().flows.iter().map(|f| f.errors).sum();
        assert_eq!(
            per_flow + n("unkeyed")? + n("untracked_flows")?,
            n("errors")?,
            "every error reaches a flow, or is counted as unkeyed or untracked"
        );
        Ok(())
    }

    /// A dialog no finding named still learns that evidence exists.
    ///
    /// Without the capture counters, a report showing nothing would be
    /// indistinguishable from a capture that drew no ICMP at all — "looks
    /// clean because the surface cannot show it" is the defect being removed.
    #[test]
    fn a_dialog_no_finding_named_still_carries_the_capture_counters() -> Result<(), TestError> {
        let resolved = resolved_one_per_tier("call-1@example.com");
        let block = build_icmp_media_json(&resolved, "someone-else@example.com")
            .ok_or("the capture drew errors, so the block is emitted")?;
        let v = serde_json::to_value(&block).map_err(|e| format!("serializes: {e:?}"))?;

        assert_eq!(v["capture"]["errors"], 23);
        assert!(
            v.get("findings").is_none(),
            "no finding named this dialog, so none may be attached: {v}"
        );
        Ok(())
    }

    /// A capture that drew no media ICMP emits no block at all.
    ///
    /// Silence when there is nothing to say keeps a clean capture's JSON the
    /// size it was before this existed.
    #[test]
    fn a_capture_with_no_media_icmp_emits_no_block() {
        let empty = crate::pipeline::ResolvedIcmpMedia::default();
        assert!(build_icmp_media_json(&empty, "call-1@example.com").is_none());
    }

    /// The payload kind travels beside the tier, not instead of it.
    #[test]
    fn a_finding_reports_the_quoted_payload_beside_its_tier() -> Result<(), TestError> {
        let resolved = resolved_one_per_tier("call-1@example.com");
        let block = build_icmp_media_json(&resolved, "call-1@example.com").ok_or("block")?;
        let v = serde_json::to_value(&block).map_err(|e| format!("serializes: {e:?}"))?;
        let f = &v["findings"][0];

        assert_eq!(f["payload"], "rtp", "the quote was an RTP header: {f}");
        assert_eq!(f["payload_type"], 0);
        assert_eq!(f["ssrc"], "0x0badf00d");
        assert!(
            f.get("rtcp_packet_type").is_none(),
            "an RTP quote has no RTCP packet type: {f}"
        );
        Ok(())
    }

    /// The whole dialog document carries the block, not just the projection.
    ///
    /// The projection can be right while nothing wires it into the document a
    /// consumer actually reads, which was the state this task started from.
    #[test]
    #[serial_test::serial(icmp_evidence)]
    fn the_dialog_document_carries_the_media_block() -> Result<(), TestError> {
        let msg = make_invite()?;
        let dialog = crate::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?;

        crate::pipeline::reset_icmp_evidence();
        let before: serde_json::Value = serde_json::from_str(&dialog_to_json(
            &dialog,
            &[],
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        ))
        .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert!(
            before.get("icmp_media").is_none(),
            "a capture with no media ICMP must not grow a block: {before}"
        );

        crate::pipeline::publish_icmp_media_for_test(resolved_one_per_tier(&dialog.call_id));
        let after: serde_json::Value = serde_json::from_str(&dialog_to_json(
            &dialog,
            &[],
            &MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        ))
        .map_err(|e| format!("valid JSON: {e:?}"))?;
        crate::pipeline::reset_icmp_evidence();

        let block = after
            .get("icmp_media")
            .ok_or_else(|| format!("the dialog document dropped the media block: {after}"))?;
        assert_eq!(block["capture"]["errors"], 23);
        assert_eq!(
            block["findings"].as_array().ok_or("findings array")?.len(),
            4
        );
        Ok(())
    }
}
