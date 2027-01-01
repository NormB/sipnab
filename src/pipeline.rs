// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Per-packet protocol routing: the testable core of the capture
//! pipeline.
//!
//! Extracted from main.rs so the routing logic (SIP vs RTCP vs RTP vs
//! heuristic, WebSocket unwrapping, port-range gating) is exercisable
//! as a library API instead of only through the binary.

use std::sync::Arc;

use parking_lot::RwLock;

use crate::capture::parse::{ParsedPacket, TransportProto};
use crate::capture::websocket;
use crate::rtp;
use crate::rtp::stream_store::StreamStore;
use crate::sip;
use crate::sip::dialog_store::DialogStore;

/// Check whether a source or destination port falls within the configured range.
pub fn port_in_range(src_port: u16, dst_port: u16, range: (u16, u16)) -> bool {
    let (lo, hi) = range;
    (src_port >= lo && src_port <= hi) || (dst_port >= lo && dst_port <= hi)
}

// ── What `--portrange` threw away ────────────────────────────────────
//
// The default range is `5060-5061`, and SIP on other ports is ordinary —
// carriers and SBCs use 5070, 5080 and 8090 routinely. Measured over a corpus
// of real captures, the default skips 46,421 of the 148,944 SIP messages
// sipnab can otherwise analyze (31.2%); `tshark` independently puts 49,576 of
// 152,865 SIP frames outside the range (32.4%). In `tg.pcap0` it also costs
// 1,401 of 3,712 dialogs (37.7%). The run then printed its reduced totals as
// if they were complete.
//
// Three ways to fix that were available, and only one of them is honest about
// what it costs:
//
//   * **Widen the default.** Measured on this corpus: `5060-5090` recovers
//     26,033 of the 49,576 lost messages and still loses 23,543 — 15.4% of all
//     the SIP there is, silently. Reaching 99.4% takes `5060-8090`, a
//     3,031-port default that is still arbitrary and still leaves 297 behind,
//     because the loss is spread over 1,198 distinct service ports. Widening
//     trades a silent 32% loss for a silent 15% one, which is worse than
//     leaving it alone: it looks fixed.
//   * **Sniff SIP by content on any port.** Recovers all of it, and the sniff
//     is strict enough to do it safely: unlike the payload-only RTP check that
//     invented four phantom streams from DNS, `starts_sip_message` needs a
//     literal ` SIP/2.0` version token terminating the first line, and the RTP
//     stream count is unchanged whether the gate is on or off (648 in
//     `tg.pcap0` both ways). But it makes `--portrange` a no-op for signaling,
//     which is a different promise from the one the flag documents, and the
//     gate's behavior is pinned by tests outside this file.
//   * **Report what was skipped.** Keeps `--portrange` meaning what it says
//     and turns the silent loss into a prompt.
//
// The third is what is implemented here, and the reason is that the first two
// are the same mistake in opposite directions: both decide on the operator's
// behalf what their capture contains. Counting the loss instead lets sipnab
// say "there is SIP on 8090 that you are not seeing" — which is the fact the
// operator was missing, and which neither a wider default nor a silent
// recovery would have told them.
//
// The accounting is exact and O(1): the key is a `u16`, so the tally is a flat
// 64 K-entry table (512 KiB) allocated lazily on the first skip and never
// otherwise. An eviction policy would have been the alternative, and getting
// it wrong would under-report exactly the busiest ports the report exists to
// name.

/// One port's share of the SIP that the `--portrange` gate discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkippedPort {
    /// The service port: the destination of a request, the source of a
    /// response. Not the ephemeral client port, which would name a different
    /// number on every dialog and tell the operator nothing.
    pub port: u16,
    /// SIP messages skipped on that port.
    pub messages: u64,
}

/// What the `--portrange` gate discarded during this run.
///
/// Empty when nothing was skipped, which is the case for live capture (where
/// `PipelineOptions::sip_portrange` is `None` because BPF already filtered) and
/// for any capture whose SIP all falls inside the range.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortrangeSkipReport {
    /// Total SIP messages seen and skipped because both ports were outside
    /// the range. These appear in no count, no dialog, and no output format.
    pub messages: u64,
    /// Per-port breakdown, busiest first.
    pub ports: Vec<SkippedPort>,
}

/// Per-port tally of skipped SIP, plus the warning escalation state.
struct PortrangeSkips {
    /// Total skipped messages.
    messages: u64,
    /// Messages per service port, indexed by port. `None` until the first
    /// skip — a capture whose SIP is all in range never allocates it.
    per_port: Option<Box<[u64]>>,
    /// Skip count at which the next warning fires (1, then ×10 each time).
    next_warn: u64,
}

impl PortrangeSkips {
    /// Empty tally with the first warning armed.
    const fn new() -> Self {
        Self {
            messages: 0,
            per_port: None,
            next_warn: 1,
        }
    }
}

/// Process-global skip tally.
///
/// Global because the two places it could otherwise live are both closed:
/// `PipelineOptions` is built by exhaustive struct literals in three modules,
/// and `PacketAction` is matched exhaustively in two, so neither can gain a
/// field or a variant without editing files this change does not own. A
/// `Mutex` is affordable here precisely because it is only taken when SIP is
/// actually being discarded — never on the RTP hot path.
static PORTRANGE_SKIPS: parking_lot::Mutex<PortrangeSkips> =
    parking_lot::Mutex::new(PortrangeSkips::new());

/// Record one SIP message discarded by the `--portrange` gate.
///
/// # Arguments
///
/// * `src_port` / `dst_port` — the packet's ports, both outside the range.
/// * `payload` — the SIP bytes, read only to tell a request from a response.
/// * `range` — the configured range, quoted back in the warning.
///
/// # Side effects
///
/// Bumps the process-global tally and may emit a `WARN`. Warnings fire on the
/// 1st skip and then at each power of ten, so a capture losing millions of
/// messages costs a handful of lines and one losing three still says so.
fn record_portrange_skip(src_port: u16, dst_port: u16, payload: &[u8], range: (u16, u16)) {
    // A request's service port is its destination; a response's is its source.
    // Keying on the ephemeral side instead would scatter one proxy's traffic
    // across hundreds of ports and bury the number worth widening to.
    let service_port = if payload.starts_with(b"SIP/2.0 ") {
        src_port
    } else {
        dst_port
    };

    let warn = {
        let mut st = PORTRANGE_SKIPS.lock();
        st.messages += 1;
        let table = st
            .per_port
            .get_or_insert_with(|| vec![0u64; usize::from(u16::MAX) + 1].into_boxed_slice());
        table[usize::from(service_port)] += 1;

        if st.messages < st.next_warn {
            None
        } else {
            st.next_warn = st.messages.saturating_mul(10);
            let busiest = busiest_ports(&st, 3);
            Some((st.messages, busiest))
        }
    };

    if let Some((messages, busiest)) = warn {
        let ports = busiest
            .iter()
            .map(|p| format!("{} ({})", p.port, p.messages))
            .collect::<Vec<_>>()
            .join(", ");
        let (lo, hi) = range;
        tracing::warn!(
            "SIP outside --portrange {lo}-{hi} is being skipped: {messages} \
             message(s) so far, in no count, no dialog, and no output. \
             Busiest port(s): {ports}. Re-run with a range that covers them \
             (e.g. --portrange 1-65535) to analyze them."
        );
    }
}

/// The `n` busiest ports in `st`, busiest first.
fn busiest_ports(st: &PortrangeSkips, n: usize) -> Vec<SkippedPort> {
    let Some(ref table) = st.per_port else {
        return Vec::new();
    };
    let mut ports: Vec<SkippedPort> = table
        .iter()
        .enumerate()
        .filter(|&(_, &messages)| messages > 0)
        .map(|(port, &messages)| SkippedPort {
            // The table is indexed by `u16`, so every index fits.
            port: port as u16,
            messages,
        })
        .collect();
    // Busiest first; ties by port number so the report is deterministic.
    ports.sort_unstable_by(|a, b| b.messages.cmp(&a.messages).then(a.port.cmp(&b.port)));
    ports.truncate(n);
    ports
}

/// The SIP this run discarded because both ports fell outside `--portrange`.
///
/// The totals sipnab prints count what it analyzed. This is what it saw, knew
/// was SIP, and did not analyze — the difference an operator otherwise has no
/// way to learn. Report it beside any message or dialog count that a
/// `--portrange` was applied to.
///
/// # Returns
///
/// A [`PortrangeSkipReport`] with the running total and every port that
/// carried skipped SIP, busiest first. All zeroes when nothing was skipped.
pub fn portrange_skip_report() -> PortrangeSkipReport {
    let st = PORTRANGE_SKIPS.lock();
    PortrangeSkipReport {
        messages: st.messages,
        ports: busiest_ports(&st, usize::MAX),
    }
}

/// Clear the skip tally and re-arm the warning escalation.
///
/// The tally is process-global, so a process that analyzes several captures in
/// sequence (and a test that asserts on the counts) needs a way back to zero.
///
/// # Side effects
///
/// Resets the global counters and frees the per-port table.
pub fn reset_portrange_skips() {
    *PORTRANGE_SKIPS.lock() = PortrangeSkips::new();
}

// ── What the WebSocket port set threw away ───────────────────────────
//
// The same defect as `--portrange` above, one layer down and worse, because
// `--portrange` at least SAYS what it skipped. The SIP-over-WebSocket unwrap
// only ever ran on 80, 443, 8080 and 8443 — the browser's view of the web —
// and any deployment terminating WSS elsewhere (Kamailio, OpenSIPS and Janus
// each default outside that set, and a reverse proxy forwards to whatever port
// it likes) had its entire WebRTC signaling leg vanish. Not skipped loudly:
// the frames were never recognized as SIP at all, so they reached no count, no
// dialog and no output, and no line of the report hinted they existed.
//
// The tally below closes that. The unwrap is now ATTEMPTED regardless of port
// — the frame test is two bytes, so the cost falls on TCP payloads whose first
// byte already looks like a WebSocket data frame — and a successful unwrap
// carrying real SIP is either analyzed (the port is in the set) or counted
// here (it is not). The silence was as much the bug as the ports were.

/// What the WebSocket port set discarded during this run.
///
/// Empty when nothing was skipped, which is the case for any capture whose
/// SIP-over-WebSocket all lands on the configured ports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsPortSkipReport {
    /// Total SIP-over-WebSocket messages sipnab recognized, unwrapped far
    /// enough to confirm they were SIP, and then declined because neither port
    /// was in the configured set. These appear in no count, no dialog, and no
    /// output format.
    pub messages: u64,
    /// Per-port breakdown, busiest first.
    pub ports: Vec<SkippedPort>,
}

/// Per-port tally of skipped SIP-over-WebSocket, plus the escalation state.
struct WsPortSkips {
    /// Total skipped messages.
    messages: u64,
    /// Messages per service port, indexed by port. `None` until the first skip.
    per_port: Option<Box<[u64]>>,
    /// Skip count at which the next warning fires (1, then ×10 each time).
    next_warn: u64,
}

impl WsPortSkips {
    /// Empty tally with the first warning armed.
    const fn new() -> Self {
        Self {
            messages: 0,
            per_port: None,
            next_warn: 1,
        }
    }
}

/// Process-global skip tally, global for the reason `PORTRANGE_SKIPS` is.
static WS_PORT_SKIPS: parking_lot::Mutex<WsPortSkips> = parking_lot::Mutex::new(WsPortSkips::new());

/// Record one SIP-over-WebSocket message the port set declined to unwrap.
///
/// # Arguments
///
/// * `src_port` / `dst_port` — the packet's ports, neither in the set.
/// * `payload` — the UNWRAPPED SIP bytes, read only to tell a request from a
///   response so the service port can be named.
///
/// # Side effects
///
/// Bumps the process-global tally and may emit a `WARN`, on the same 1-then-
/// powers-of-ten escalation the portrange tally uses.
fn record_ws_port_skip(src_port: u16, dst_port: u16, payload: &[u8]) {
    // A request's service port is its destination; a response's is its source
    // — the same rule, and the same reason, as `record_portrange_skip`.
    let service_port = if payload.starts_with(b"SIP/2.0 ") {
        src_port
    } else {
        dst_port
    };

    let warn = {
        let mut st = WS_PORT_SKIPS.lock();
        st.messages += 1;
        let table = st
            .per_port
            .get_or_insert_with(|| vec![0u64; usize::from(u16::MAX) + 1].into_boxed_slice());
        table[usize::from(service_port)] += 1;

        if st.messages < st.next_warn {
            None
        } else {
            st.next_warn = st.messages.saturating_mul(10);
            let busiest = busiest_ws_ports(&st, 3);
            Some((st.messages, busiest))
        }
    };

    if let Some((messages, busiest)) = warn {
        let ports = busiest
            .iter()
            .map(|p| format!("{} ({})", p.port, p.messages))
            .collect::<Vec<_>>()
            .join(", ");
        let configured = crate::capture::websocket::ws_ports_description();
        tracing::warn!(
            "SIP-over-WebSocket outside the WebSocket port set ({configured}) is \
             being skipped: {messages} message(s) so far, in no count, no dialog, \
             and no output. Busiest port(s): {ports}. Re-run with --ws-portrange \
             covering them (e.g. --ws-portrange 1-65535) to analyze them."
        );
    }
}

/// The `n` busiest ports in `st`, busiest first.
fn busiest_ws_ports(st: &WsPortSkips, n: usize) -> Vec<SkippedPort> {
    let Some(ref table) = st.per_port else {
        return Vec::new();
    };
    let mut ports: Vec<SkippedPort> = table
        .iter()
        .enumerate()
        .filter(|&(_, &messages)| messages > 0)
        .map(|(port, &messages)| SkippedPort {
            // The table is indexed by `u16`, so every index fits.
            port: port as u16,
            messages,
        })
        .collect();
    ports.sort_unstable_by(|a, b| b.messages.cmp(&a.messages).then(a.port.cmp(&b.port)));
    ports.truncate(n);
    ports
}

/// The SIP-over-WebSocket this run recognized and did not analyze because
/// neither port was in the configured WebSocket set.
///
/// The counterpart of [`portrange_skip_report`] for RFC 7118 traffic, and the
/// report that did not exist at all before: a deployment terminating WSS on
/// 8081 was told nothing whatsoever. Report it beside any message or dialog
/// count taken from a capture that could carry WebSocket signaling.
///
/// # Returns
///
/// A [`WsPortSkipReport`] with the running total and every port that carried
/// skipped SIP-over-WebSocket, busiest first. All zeroes when nothing was
/// skipped.
#[must_use]
pub fn ws_port_skip_report() -> WsPortSkipReport {
    let st = WS_PORT_SKIPS.lock();
    WsPortSkipReport {
        messages: st.messages,
        ports: busiest_ws_ports(&st, usize::MAX),
    }
}

/// Clear the WebSocket skip tally and re-arm the warning escalation.
///
/// # Side effects
///
/// Resets the global counters and frees the per-port table.
pub fn reset_ws_port_skips() {
    *WS_PORT_SKIPS.lock() = WsPortSkips::new();
}

// ── What ICMP said ───────────────────────────────────────────────────
//
// An ICMP error quoting a SIP request is the one packet in a capture that
// states a cause rather than implying one. sipnab dropped all of them: across
// five files of one real corpus, 3,232 SIP requests were quoted inside ICMP
// errors and appeared in no output at all, while the calls they belonged to
// were reported as "unanswered" with no explanation.
//
// This is where those quotes become evidence about a dialog. Three rules shape
// it, and each exists because the obvious alternative is wrong:
//
//   * **A quote is not a message.** It is a prefix — RFC 792 guarantees only
//     the original IP header plus 8 bytes — so it is never parsed as SIP,
//     never counted, and never appended to a dialog's `messages`. The message
//     totals sipnab prints are unchanged by this feature, which is what makes
//     the `analyzed + skipped` reconciliation still mean what it says.
//   * **Unattributable evidence is reported, not dropped.** A quote that stops
//     before the `Call-ID` header cannot name a dialog. Discarding it would
//     hide the fact that the network answered; it is counted as unattributed
//     and its unreachable endpoint is still named.
//   * **The store is global.** Two closed doors and one open one: `--cores`
//     shards packets by outer host pair, and an ICMP error's host pair is
//     (router, sender) — a different pair from the dialog it describes, so
//     per-worker state would file the evidence under the wrong worker. A
//     process-global store keyed by `Call-ID` is indifferent to which thread
//     saw the packet. It is the same reasoning, and the same `Mutex`-only-
//     when-it-fires cost, as the portrange tally above.

pub use crate::capture::parse::{DialogIcmpEvidence, IcmpEvidence};

/// One endpoint that ICMP said was unreachable, with how often.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreachableEndpoint {
    /// The endpoint that did not answer.
    pub addr: std::net::IpAddr,
    /// Its port, when any quote reached the transport header.
    pub port: Option<u16>,
    /// How many ICMP errors named it.
    pub errors: u64,
    /// The most recent error's description.
    pub description: &'static str,
}

/// What ICMP reported about this run's SIP traffic.
///
/// Empty when no ICMP error quoting SIP was seen, which is the common case for
/// a healthy capture. Report it beside dialog counts: an unanswered call with
/// an ICMP error against its destination is not an unanswered call, it is a
/// closed port, and only this report knows the difference.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IcmpEvidenceReport {
    /// ICMP errors quoting a SIP request.
    pub errors: u64,
    /// How many named a `Call-ID` and were attributed to a dialog.
    pub attributed: u64,
    /// How many quoted too little to name a `Call-ID`. The evidence is real;
    /// only the dialog is unknown.
    ///
    /// `attributed + unattributed == errors`, always.
    pub unattributed: u64,
    /// Errors whose `Call-ID` was never tracked, because the store already
    /// held [`MAX_ICMP_CALL_IDS`] distinct dialogs. These reach no dialog's
    /// diagnosis; a non-zero value here means some calls carry an ICMP cause
    /// that is not shown against them.
    pub untracked_dialogs: u64,
    /// Errors whose unreachable endpoint was not tallied, because the store
    /// already held [`MAX_ICMP_ENDPOINTS`] distinct endpoints. These are
    /// missing from `endpoints`.
    ///
    /// `endpoints.map(errors).sum() + untallied_endpoints == errors`, always.
    pub untallied_endpoints: u64,
    /// Endpoints ICMP named unreachable, busiest first.
    pub endpoints: Vec<UnreachableEndpoint>,
}

/// Retained ICMP evidence, plus the counters that stay exact past the caps.
struct IcmpEvidenceStore {
    /// Evidence that named a `Call-ID`, keyed by it.
    by_call_id: std::collections::HashMap<String, DialogIcmpEvidence>,
    /// Per-endpoint tally, so an unattributable quote still names the host
    /// that failed.
    endpoints: std::collections::HashMap<(std::net::IpAddr, Option<u16>), UnreachableEndpoint>,
    /// Exact totals, unaffected by the retention caps below.
    errors: u64,
    /// Errors that named a `Call-ID`.
    attributed: u64,
    /// Errors whose quote stopped before the `Call-ID` header.
    unattributed: u64,
    /// Errors whose `Call-ID` was never tracked (dialog cap).
    untracked_dialogs: u64,
    /// Errors whose endpoint was never tallied (endpoint cap).
    untallied_endpoints: u64,
}

/// Distinct `Call-ID`s the store retains evidence for.
///
/// A capture can hold millions of ICMP errors; the totals stay exact past
/// this, and `IcmpEvidenceReport::untracked_dialogs` says how many dialogs
/// were not tracked at all. 10,000 dialogs of evidence is roughly a megabyte
/// and covers any capture a human reads.
pub const MAX_ICMP_CALL_IDS: usize = 10_000;

/// Errors retained per `Call-ID`. Past this the per-dialog COUNT still rises —
/// only the retained detail stops, because the ninth quote against one dialog
/// shows nothing the first eight did not.
pub const MAX_ICMP_PER_CALL_ID: usize = 8;

/// Distinct endpoints retained in the report.
pub const MAX_ICMP_ENDPOINTS: usize = 4_096;

impl IcmpEvidenceStore {
    /// Empty store.
    fn new() -> Self {
        Self {
            by_call_id: std::collections::HashMap::new(),
            endpoints: std::collections::HashMap::new(),
            errors: 0,
            attributed: 0,
            unattributed: 0,
            untracked_dialogs: 0,
            untallied_endpoints: 0,
        }
    }
}

thread_local! {
    /// Set while this thread parses packets the run already parsed.
    static READING_AGAIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f`, which parses packets this run already parsed, without recording
/// the ICMP errors among them a second time.
#[cfg(feature = "native")]
pub(crate) fn reading_again<T>(f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            READING_AGAIN.set(false);
        }
    }
    READING_AGAIN.set(true);
    let _reset = Reset;
    f()
}

/// Process-global ICMP evidence. See the note above for why it is global.
static ICMP_EVIDENCE: parking_lot::Mutex<Option<Box<IcmpEvidenceStore>>> =
    parking_lot::Mutex::new(None);

/// Whether any ICMP evidence has been recorded, readable without the lock.
///
/// Every dialog diagnosis consults the store, and the overwhelming majority of
/// captures hold no ICMP at all — so the common path must not take a mutex per
/// dialog per render. One relaxed load answers it.
static ICMP_EVIDENCE_SEEN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// A SIP request start line and the headers an ICMP quote reached.
///
/// Deliberately not a [`sip::message::SipMessage`]: the input is a prefix that
/// usually stops mid-message, and producing a `SipMessage` from it would
/// create something that could be counted, matched, or appended to a dialog.
/// This type cannot be mistaken for a message because it is not one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotedSipPrefix {
    /// The request method from the start line.
    pub method: String,
    /// `Call-ID`, when the quote reached that header. `None` is the RFC 792
    /// case, not a parse failure.
    pub call_id: Option<String>,
    /// `CSeq` header value, when quoted.
    pub cseq: Option<String>,
}

/// Read what a truncated ICMP quote reveals about the SIP request it holds.
///
/// The quote is a prefix, so this reads what is there and stops: a start line
/// that has not been terminated yet is still enough to know the method, and a
/// `Call-ID` that has been terminated is safe to use even though the message
/// itself never completes.
///
/// # Returns
///
/// `None` when `prefix` does not begin with a SIP request start line — an ICMP
/// error about an RTP packet, a DNS query, or a SIP *response* (a response is
/// not something an endpoint failed to receive on our behalf; the request it
/// answers is what the capture already holds).
///
/// # Examples
///
/// ```
/// use sipnab::pipeline::quoted_sip_prefix;
///
/// // RFC 1812-sized quote: the request line and some headers survived.
/// let q = b"OPTIONS sip:peer@example.net SIP/2.0\r\n\
///           Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
///           Call-ID: keepalive-7@192.0.2.1\r\n\
///           CSeq: 4 OPTI";
/// let p = quoted_sip_prefix(q).expect("a SIP request prefix");
/// assert_eq!(p.method, "OPTIONS");
/// assert_eq!(p.call_id.as_deref(), Some("keepalive-7@192.0.2.1"));
/// // The CSeq line was cut before its terminator, so it is not claimed.
/// assert_eq!(p.cseq, None);
///
/// // RFC 792 minimum: nothing of the message was quoted at all.
/// assert!(quoted_sip_prefix(b"").is_none());
/// ```
pub fn quoted_sip_prefix(prefix: &[u8]) -> Option<QuotedSipPrefix> {
    // The start line, terminated or not. A method is a token followed by a
    // space and a URI; requiring the ` SIP/2.0` version token as
    // `starts_sip_message` does would reject exactly the short quotes this
    // exists to read.
    let line_end = prefix
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(prefix.len());
    let start_line = prefix.get(..line_end)?;
    let mut parts = start_line.splitn(3, |&b| b == b' ');
    let method = parts.next()?;
    let uri = parts.next().unwrap_or(b"");

    // A method token is uppercase ASCII letters (RFC 3261 §7.1 permits an
    // extension-method, which is still a token), and the request URI of a SIP
    // request is a `sip:`, `sips:` or `tel:` URI. Both together are strict
    // enough that RTP, DNS and TLS records do not qualify.
    if method.is_empty()
        || !method.iter().all(|b| b.is_ascii_uppercase())
        || !(uri.starts_with(b"sip:") || uri.starts_with(b"sips:") || uri.starts_with(b"tel:"))
    {
        return None;
    }

    Some(QuotedSipPrefix {
        method: String::from_utf8_lossy(method).into_owned(),
        call_id: quoted_header(prefix, b"call-id", Some(b'i')),
        cseq: quoted_header(prefix, b"cseq", None),
    })
}

/// Read one header out of a truncated SIP prefix, or `None` if the quote ended
/// before the header's own terminator.
///
/// The terminator matters: a `Call-ID` whose line was cut mid-value would
/// otherwise be filed as a shorter, different `Call-ID` and attributed to no
/// dialog — or worse, to the wrong one.
fn quoted_header(prefix: &[u8], name: &[u8], compact: Option<u8>) -> Option<String> {
    let mut at = 0usize;
    while at < prefix.len() {
        let rest = &prefix[at..];
        let line_len = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .or_else(|| rest.iter().position(|&b| b == b'\n'))?;
        let line = &rest[..line_len];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let field = line[..colon].trim_ascii();
            let matches_long = field.len() == name.len()
                && field
                    .iter()
                    .zip(name)
                    .all(|(a, b)| a.to_ascii_lowercase() == *b);
            let matches_compact =
                compact.is_some_and(|c| field.len() == 1 && field[0].to_ascii_lowercase() == c);
            if matches_long || matches_compact {
                let value = line[colon + 1..].trim_ascii();
                if value.is_empty() {
                    return None;
                }
                return Some(String::from_utf8_lossy(value).into_owned());
            }
        }
        // Past the line and its CRLF. An empty line ends the headers.
        if line.is_empty() {
            return None;
        }
        at += line_len
            + if rest.get(line_len) == Some(&b'\r') {
                2
            } else {
                1
            };
    }
    None
}

/// Record one ICMP error as evidence about a SIP request.
///
/// Called from the ICMP arm of the packet parser, which is the only place
/// every capture path passes through. Errors whose quote is not a SIP request
/// — media, DNS, anything else — are not SIP evidence and go to the media
/// store instead (see [`icmp_media_report`]), so that nothing parsed is
/// dropped.
///
/// # Returns
///
/// `true` when the error was recorded as SIP evidence.
///
/// # Side effects
///
/// Takes the process-global evidence lock, which is only ever contended by
/// other ICMP errors.
pub fn record_icmp_error(quote: &crate::capture::parse::IcmpQuote) -> bool {
    if READING_AGAIN.get() {
        return false;
    }
    let Some(sip) = quoted_sip_prefix(&quote.quoted_payload) else {
        record_media_icmp_error(quote);
        return false;
    };

    let evidence = IcmpEvidence {
        timestamp: quote.timestamp,
        // The quoted datagram's DESTINATION, never the ICMP source: the former
        // did not answer, the latter is the device that noticed.
        unreachable_addr: quote.quoted_dst,
        unreachable_port: quote.quoted_dst_port,
        reported_by: quote.reporter,
        icmp_type: quote.icmp_type,
        icmp_code: quote.icmp_code,
        description: quote.description(),
        call_id: sip.call_id.clone(),
        method: Some(sip.method),
        cseq: sip.cseq,
        truncated: quote.quoted_truncated,
        quoted_bytes: quote.quoted_payload.len(),
    };

    let mut guard = ICMP_EVIDENCE.lock();
    let store = guard.get_or_insert_with(|| Box::new(IcmpEvidenceStore::new()));
    store.errors += 1;

    let endpoint_key = (evidence.unreachable_addr, evidence.unreachable_port);
    let endpoints_full = store.endpoints.len() >= MAX_ICMP_ENDPOINTS;
    if let Some(e) = store.endpoints.get_mut(&endpoint_key) {
        e.errors += 1;
        e.description = evidence.description;
    } else if endpoints_full {
        store.untallied_endpoints += 1;
    } else {
        store.endpoints.insert(
            endpoint_key,
            UnreachableEndpoint {
                addr: evidence.unreachable_addr,
                port: evidence.unreachable_port,
                errors: 1,
                description: evidence.description,
            },
        );
    }

    match &evidence.call_id {
        Some(call_id) => {
            store.attributed += 1;
            let call_ids_full = store.by_call_id.len() >= MAX_ICMP_CALL_IDS;
            if let Some(d) = store.by_call_id.get_mut(call_id) {
                // The count is exact whatever the sample cap does — a dialog
                // hit thirty times must not be reported as hit eight.
                d.errors += 1;
                if d.samples.len() < MAX_ICMP_PER_CALL_ID {
                    d.samples.push(evidence);
                }
            } else if call_ids_full {
                store.untracked_dialogs += 1;
            } else {
                store.by_call_id.insert(
                    call_id.clone(),
                    DialogIcmpEvidence {
                        errors: 1,
                        samples: vec![evidence],
                    },
                );
            }
        }
        // The quote stopped before the Call-ID header. The endpoint tally
        // above already holds what this error proves; only the dialog is
        // unknown, and the report says so rather than the error vanishing.
        None => store.unattributed += 1,
    }

    ICMP_EVIDENCE_SEEN.store(true, std::sync::atomic::Ordering::Release);
    true
}

/// Every ICMP error recorded against one `Call-ID`.
///
/// All-zero when the dialog drew no ICMP error, which is the answer for almost
/// every dialog — so this costs one relaxed atomic load and no lock until a
/// capture actually contains ICMP.
pub fn icmp_evidence_for(call_id: &str) -> DialogIcmpEvidence {
    if !ICMP_EVIDENCE_SEEN.load(std::sync::atomic::Ordering::Acquire) {
        return DialogIcmpEvidence::default();
    }
    let guard = ICMP_EVIDENCE.lock();
    guard
        .as_ref()
        .and_then(|s| s.by_call_id.get(call_id))
        .cloned()
        .unwrap_or_default()
}

/// What ICMP reported about this run's SIP traffic.
///
/// # Returns
///
/// An [`IcmpEvidenceReport`] with exact totals and every unreachable endpoint,
/// busiest first. All zeroes when no ICMP error quoted a SIP request.
pub fn icmp_evidence_report() -> IcmpEvidenceReport {
    let guard = ICMP_EVIDENCE.lock();
    let Some(store) = guard.as_ref() else {
        return IcmpEvidenceReport::default();
    };
    let mut endpoints: Vec<UnreachableEndpoint> = store.endpoints.values().cloned().collect();
    // Busiest first; ties by address then port so the report is deterministic.
    endpoints.sort_unstable_by(|a, b| {
        b.errors
            .cmp(&a.errors)
            .then(a.addr.cmp(&b.addr))
            .then(a.port.cmp(&b.port))
    });
    IcmpEvidenceReport {
        errors: store.errors,
        attributed: store.attributed,
        unattributed: store.unattributed,
        untracked_dialogs: store.untracked_dialogs,
        untallied_endpoints: store.untallied_endpoints,
        endpoints,
    }
}

/// Discard all recorded ICMP evidence.
///
/// The store is process-global, so a process analyzing several captures in
/// sequence — and a test asserting on the counts — needs a way back to zero.
///
/// # Side effects
///
/// Frees the store and re-arms the no-evidence fast path. The RESOLVED media
/// findings go with it: they are an answer about the store that is being
/// discarded, and leaving them behind would let the next capture's surfaces
/// report the previous capture's flows.
pub fn reset_icmp_evidence() {
    *ICMP_EVIDENCE.lock() = None;
    ICMP_EVIDENCE_SEEN.store(false, std::sync::atomic::Ordering::Release);
    with_media_store(|m| *m.lock() = None);
    with_resolved_media(ResolvedSlot::clear);
}

// ── What ICMP said about media ───────────────────────────────────────
//
// The section above reads ICMP errors that quote a SIP request. This one reads
// the rest of them, and the rest of them are not noise: across one real corpus
// of fifteen captures, 544 of 3,776 ICMP errors quoted a non-SIP port, and
// `tshark` places the exact quoted 5-tuple of 543 of those in traffic the same
// corpus contains. Every one was parsed and thrown away. "Your audio is being
// sent to a host that is not listening" is one of the commonest questions this
// tool exists to answer, and the packet that answers it was in the file.
//
// The association key is the hard part and it is NOT the signaling one. A
// media datagram carries no `Call-ID`, so a quote of one has nothing to key on
// but the failed datagram's own 5-tuple and — when the router quoted past RFC
// 792's 8-byte minimum — an RTP or RTCP header. Matching those needs the
// stream store, which does not exist at parse time and, under `--cores`, is
// per-worker while this store is process-global. So recording and attribution
// are deliberately separate: the quote is filed by flow as it is parsed, and
// [`icmp_media_report`] resolves it against a `StreamStore` at the end of the
// run. That is the same split the signaling side uses (record by `Call-ID`,
// resolve at diagnosis time), for the same reason.
//
// Three rules, each because the obvious alternative is wrong:
//
//   * **A quote is not a packet.** It never creates a stream, never moves a
//     stream count, and never enters the SIP evidence report. The signaling
//     side holds that line for message counts; this holds it for stream counts.
//   * **Unmatched is reported, not dropped.** A quote that matches no stream
//     still names a real socket that a real router said was unreachable. It is
//     counted as unattributed and its endpoint is still tallied, so the report
//     distinguishes "no evidence" from "evidence sipnab could not place".
//   * **What the payload is and what it matched are different facts.** A quote
//     can be recognizably RTP and match no stream (media this capture does not
//     hold), or match a stream with no payload left to read (the RFC 792
//     minimum). Collapsing them into one "is media" flag would lose which of
//     the two a reader is looking at.

pub use crate::rtp::stream_store::{MediaAttribution, MediaMatch};

/// Distinct quoted flows the media store retains.
///
/// The totals stay exact past this; [`IcmpMediaReport::untracked_flows`] says
/// how many errors reached no flow entry at all.
pub const MAX_ICMP_MEDIA_FLOWS: usize = 4_096;

/// Errors retained per flow. Past this the per-flow COUNT still rises — only
/// the retained detail stops, because the ninth quote of one flow shows
/// nothing the first eight did not.
pub const MAX_ICMP_PER_FLOW: usize = 8;

/// What a quoted non-SIP payload turned out to be.
///
/// Read from the quote itself, never inferred from the port: a "media port" is
/// a convention, and reporting a failed DNS query as a media blackhole because
/// it used a high UDP port would be a fabricated diagnosis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotedMediaKind {
    /// An RTP header. `ssrc` is the second key onto a tracked stream.
    Rtp {
        /// Synchronization source from the RTP header.
        ssrc: u32,
        /// Payload type, so a reader knows which codec went missing.
        payload_type: u8,
    },
    /// An RTCP packet — a sender or receiver report, SDES, BYE, or feedback.
    Rtcp {
        /// Synchronization source from the report.
        ssrc: u32,
        /// RTCP packet type (200 SR, 201 RR, 202 SDES, …).
        packet_type: u8,
    },
    /// The quote carried no payload past the transport header, which is what
    /// RFC 792's 8-byte minimum guarantees and nothing more. Not a failure:
    /// the flow may still match a stream.
    Unread,
    /// Payload was present and is neither RTP nor RTCP.
    NotMedia,
}

impl QuotedMediaKind {
    /// The SSRC this payload named, when it named one.
    pub fn ssrc(self) -> Option<u32> {
        match self {
            Self::Rtp { ssrc, .. } | Self::Rtcp { ssrc, .. } => Some(ssrc),
            Self::Unread | Self::NotMedia => None,
        }
    }

    /// Whether the payload itself proves this datagram was media.
    pub fn is_media(self) -> bool {
        matches!(self, Self::Rtp { .. } | Self::Rtcp { .. })
    }
}

/// Read a quoted non-SIP UDP payload as RTP or RTCP.
///
/// # The bar is set where a false positive stops being cheap
///
/// A bare "version == 2" test passes on a quarter of all random two-bit
/// prefixes, and this module already carries the scar of a looser media check:
/// a payload-only RTP heuristic once invented four phantom streams out of DNS
/// traffic. So:
///
/// * **RTCP** must have version 2 *and* a packet type in the assigned range
///   *and* a length field that fits inside the datagram. That is roughly 19
///   bits of agreement, and it is what the corpus's media errors actually are.
/// * **RTP** must have version 2, a payload type outside 64–95 (which
///   [RFC 5761 section 4](https://www.rfc-editor.org/rfc/rfc5761.html#section-4) reserves so RTP and RTCP can be told apart on one port), no padding
///   claim it cannot support, and twelve bytes to hold a header.
///
/// Even then the answer only ever *labels* a quote. It never creates a stream
/// and never attributes one on its own: attribution is
/// [`crate::rtp::stream_store::StreamStore::attribute_media_quote`]'s job, and
/// the SSRC read here is one of the keys it is offered.
///
/// # Examples
///
/// ```
/// use sipnab::pipeline::{QuotedMediaKind, quoted_media_kind};
///
/// // An RTP header: version 2, PCMU, SSRC 0x0BADF00D.
/// let mut rtp = vec![0x80u8, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xA0];
/// rtp.extend_from_slice(&0x0BAD_F00Du32.to_be_bytes());
/// assert_eq!(
///     quoted_media_kind(&rtp),
///     QuotedMediaKind::Rtp { ssrc: 0x0BAD_F00D, payload_type: 0 }
/// );
///
/// // RFC 792's minimum quote reaches no payload at all.
/// assert_eq!(quoted_media_kind(&[]), QuotedMediaKind::Unread);
///
/// // A DNS query is not claimed as media.
/// let dns = [0x12u8, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
/// assert_eq!(quoted_media_kind(&dns), QuotedMediaKind::NotMedia);
/// ```
pub fn quoted_media_kind(payload: &[u8]) -> QuotedMediaKind {
    if payload.is_empty() {
        return QuotedMediaKind::Unread;
    }
    let Some(&first) = payload.first() else {
        return QuotedMediaKind::Unread;
    };
    if first >> 6 != 2 {
        return QuotedMediaKind::NotMedia;
    }
    // A DNS transaction ID is random, so a quarter of all DNS messages pass
    // the version test. Their question section gives them away.
    if spells_a_dns_question(payload) {
        return QuotedMediaKind::NotMedia;
    }
    let Some(&second) = payload.get(1) else {
        // One byte of payload is not enough to tell RTP from RTCP from
        // anything else, and guessing from it would be guessing.
        return QuotedMediaKind::Unread;
    };

    // RTCP first: its packet types occupy 192-223, which RFC 5761 §4 excludes
    // from RTP's payload-type space precisely so this test is unambiguous.
    if (192..=223).contains(&second) && payload.len() >= 8 {
        let words = u16::from_be_bytes([payload[2], payload[3]]);
        let declared = (usize::from(words) + 1) * 4;
        // A truncated quote holds less than the packet declared, so the
        // header may legitimately claim more than is here — but never less,
        // and never zero.
        if declared >= 8 {
            return QuotedMediaKind::Rtcp {
                ssrc: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
                packet_type: second,
            };
        }
        return QuotedMediaKind::NotMedia;
    }

    let payload_type = second & 0x7f;
    // 64-95 is the RTCP range under RFC 5761 multiplexing: an RTP packet must
    // not use it, so a "version 2" payload that does is not RTP.
    if (64..=95).contains(&payload_type) {
        return QuotedMediaKind::NotMedia;
    }
    if payload.len() < 12 {
        return QuotedMediaKind::Unread;
    }
    QuotedMediaKind::Rtp {
        ssrc: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        payload_type,
    }
}

/// Whether `payload` opens with a DNS header ([RFC 1035 section 4.1.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1.1)) whose
/// question count is one, followed by that question in full: a name of
/// length-prefixed labels of at most 63 octets, no compression (nothing
/// precedes it to point at), at most 255 octets in all, then a type and a
/// class of IN, CH, HS or ANY (the top bit is mDNS's unicast-response flag).
///
/// Nothing in RTP lines up with that. A quote cut short before the class is
/// not claimed as DNS: that is guessing.
fn spells_a_dns_question(payload: &[u8]) -> bool {
    const HEADER: usize = 12;
    if payload.get(4..6) != Some(&[0, 1][..]) {
        return false;
    }
    let mut at = HEADER;
    loop {
        let Some(&label) = payload.get(at) else {
            return false;
        };
        at += 1;
        if label == 0 {
            break;
        }
        if label > 63 || at + usize::from(label) - HEADER > 255 {
            return false;
        }
        at += usize::from(label);
    }
    let Some(tail) = payload.get(at..at + 4) else {
        return false;
    };
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]) & 0x7FFF;
    qtype != 0 && matches!(qclass, 1 | 3 | 4 | 255)
}

/// The quoted datagram's flow: who sent it, who did not answer, and over what.
///
/// The association key for a media quote, and the reason the media store is
/// keyed differently from the signaling one. Two sockets and a transport,
/// with no room for the reporter's address — naming the router that noticed as
/// the endpoint that failed is the mistake this whole area is shaped to
/// prevent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuotedFlow {
    /// Source socket of the failed datagram: the sender of the media.
    pub src: std::net::SocketAddr,
    /// Destination socket: THE SOCKET THAT DID NOT ANSWER.
    pub dst: std::net::SocketAddr,
    /// Transport the failed datagram used.
    pub transport: TransportProto,
}

/// One ICMP error about a datagram that was not a SIP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaIcmpEvidence {
    /// Capture time of the ICMP error.
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Who reported the failure: the ICMP message's source. A router on the
    /// path — not the endpoint that failed, and never to be named as one.
    pub reported_by: std::net::IpAddr,
    /// Raw ICMP type byte.
    pub icmp_type: u8,
    /// Raw ICMP code byte.
    pub icmp_code: u8,
    /// The network's own words for this type/code.
    pub description: &'static str,
    /// What the quoted payload turned out to be.
    pub payload: QuotedMediaKind,
    /// Whether the quote is known to be shorter than the datagram it quotes.
    pub truncated: bool,
    /// Bytes of the original transport payload the quote actually carried.
    pub quoted_bytes: usize,
}

/// Every ICMP error recorded against one quoted flow.
///
/// `errors` is exact; `samples` is capped at [`MAX_ICMP_PER_FLOW`], for the
/// same reason the signaling side caps its own: a flow hit thirty times must
/// not be reported as hit eight.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowIcmpEvidence {
    /// How many ICMP errors quoted this flow. Exact, whatever the cap.
    pub errors: u64,
    /// Retained errors, oldest first.
    pub samples: Vec<MediaIcmpEvidence>,
}

/// Retained media evidence, plus the counters that stay exact past the caps.
struct MediaIcmpStore {
    /// Evidence keyed by the quoted datagram's flow.
    by_flow: std::collections::HashMap<QuotedFlow, FlowIcmpEvidence>,
    /// Per-endpoint tally, so a quote matching no stream still names the
    /// socket that failed.
    endpoints: std::collections::HashMap<(std::net::IpAddr, Option<u16>), UnreachableEndpoint>,
    /// Exact total, unaffected by the caps below.
    errors: u64,
    /// Errors whose quote stopped before the transport header, so they have no
    /// flow to be keyed on at all.
    unkeyed: u64,
    /// Errors whose flow was never tracked, because the store was full.
    untracked_flows: u64,
    /// Errors whose endpoint was never tallied, because the store was full.
    untallied_endpoints: u64,
}

impl MediaIcmpStore {
    /// Empty store.
    fn new() -> Self {
        Self {
            by_flow: std::collections::HashMap::new(),
            endpoints: std::collections::HashMap::new(),
            errors: 0,
            unkeyed: 0,
            untracked_flows: 0,
            untallied_endpoints: 0,
        }
    }
}

/// Process-global media evidence. Global for the same reason the signaling
/// store is: `--cores` shards by outer host pair, and an ICMP error's outer
/// pair is (router, sender) — a different pair from the media it describes.
///
/// One per thread in the lib's own unit tests, for the reason
/// [`with_resolved_media`] gives. A unit test that files evidence and resolves
/// it on different threads would lose it there; none does.
#[cfg(not(test))]
static MEDIA_ICMP: parking_lot::Mutex<Option<Box<MediaIcmpStore>>> = parking_lot::Mutex::new(None);

#[cfg(test)]
thread_local! {
    static MEDIA_ICMP: parking_lot::Mutex<Option<Box<MediaIcmpStore>>> =
        const { parking_lot::Mutex::new(None) };
}

/// Run `f` against the media evidence store.
fn with_media_store<R>(f: impl FnOnce(&parking_lot::Mutex<Option<Box<MediaIcmpStore>>>) -> R) -> R {
    #[cfg(not(test))]
    {
        f(&MEDIA_ICMP)
    }
    #[cfg(test)]
    {
        MEDIA_ICMP.with(f)
    }
}

/// Record one ICMP error about a datagram that was not a SIP request.
///
/// Called only from [`record_icmp_error`], on the path where the quote failed
/// to parse as a SIP request start line. Filing it by flow here, and resolving
/// it against a `StreamStore` later in [`icmp_media_report`], is what lets the
/// same error be recorded under `--cores` (where no worker owns the media it
/// describes) and still be attributed to the right stream.
///
/// # Side effects
///
/// Takes the process-global media evidence lock, which is only ever contended
/// by other ICMP errors.
fn record_media_icmp_error(quote: &crate::capture::parse::IcmpQuote) {
    with_media_store(|m| {
        let mut guard = m.lock();
        file_media_icmp_error(
            guard.get_or_insert_with(|| Box::new(MediaIcmpStore::new())),
            quote,
        );
    });
}

/// File one media ICMP error in `store`. See [`record_media_icmp_error`].
fn file_media_icmp_error(store: &mut MediaIcmpStore, quote: &crate::capture::parse::IcmpQuote) {
    let evidence = MediaIcmpEvidence {
        timestamp: quote.timestamp,
        reported_by: quote.reporter,
        icmp_type: quote.icmp_type,
        icmp_code: quote.icmp_code,
        description: quote.description(),
        payload: quoted_media_kind(&quote.quoted_payload),
        truncated: quote.quoted_truncated,
        quoted_bytes: quote.quoted_payload.len(),
    };

    store.errors += 1;

    // The quoted DESTINATION, never the ICMP source: the former did not
    // answer, the latter is the device that noticed.
    let endpoint_key = (quote.quoted_dst, quote.quoted_dst_port);
    let endpoints_full = store.endpoints.len() >= MAX_ICMP_ENDPOINTS;
    if let Some(e) = store.endpoints.get_mut(&endpoint_key) {
        e.errors += 1;
        e.description = evidence.description;
    } else if endpoints_full {
        store.untallied_endpoints += 1;
    } else {
        store.endpoints.insert(
            endpoint_key,
            UnreachableEndpoint {
                addr: quote.quoted_dst,
                port: quote.quoted_dst_port,
                errors: 1,
                description: evidence.description,
            },
        );
    }

    // No ports means no flow: the quote stopped before the transport header,
    // or quoted a non-first fragment, which has none. The endpoint tally above
    // already holds what the error proves; only the flow is unknown, and the
    // report says so rather than the error vanishing.
    let (Some(src_port), Some(dst_port), Some(transport)) = (
        quote.quoted_src_port,
        quote.quoted_dst_port,
        quote.quoted_transport,
    ) else {
        store.unkeyed += 1;
        return;
    };
    let flow = QuotedFlow {
        src: std::net::SocketAddr::new(quote.quoted_src, src_port),
        dst: std::net::SocketAddr::new(quote.quoted_dst, dst_port),
        transport,
    };

    let flows_full = store.by_flow.len() >= MAX_ICMP_MEDIA_FLOWS;
    if let Some(f) = store.by_flow.get_mut(&flow) {
        f.errors += 1;
        if f.samples.len() < MAX_ICMP_PER_FLOW {
            f.samples.push(evidence);
        }
    } else if flows_full {
        store.untracked_flows += 1;
    } else {
        store.by_flow.insert(
            flow,
            FlowIcmpEvidence {
                errors: 1,
                samples: vec![evidence],
            },
        );
    }
}

/// One quoted flow the network reported as undeliverable, resolved against the
/// media sipnab tracked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaIcmpFinding {
    /// `address:port` that sent the datagram that failed.
    pub source: String,
    /// `address:port` of the socket that did not answer. The thing to look at.
    pub unreachable_endpoint: String,
    /// Address of the device that reported the failure. Not the fault.
    pub reported_by: String,
    /// Transport the failed datagram used.
    pub transport: &'static str,
    /// The network's own words, e.g. `port unreachable`.
    pub description: String,
    /// Raw ICMP type byte.
    pub icmp_type: u8,
    /// Raw ICMP code byte.
    pub icmp_code: u8,
    /// How many errors named this flow. Exact — not the number of retained
    /// samples, which is capped.
    pub errors: u64,
    /// What the quoted payload was.
    pub payload: QuotedMediaKind,
    /// Which rule tied this flow to tracked media, if any.
    pub matched: MediaMatch,
    /// How many tracked streams the rule matched.
    pub streams: usize,
    /// `Call-ID`s of the affected dialogs, when the match named any.
    pub call_ids: Vec<String>,
    /// Plain-language rendering, so surfaces do not each re-invent it.
    pub hint: String,
}

/// What ICMP reported about this run's non-signaling traffic.
///
/// All zeroes when no ICMP error quoted anything but SIP, which is the common
/// case for a healthy capture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IcmpMediaReport {
    /// ICMP errors quoting a datagram that was not a SIP request.
    pub errors: u64,
    /// How many were tied to media: the quoted payload was RTP or RTCP, or the
    /// flow matched a tracked stream, or both. The rest are ordinary network
    /// failures about something else and are not claimed as audio problems.
    pub media: u64,
    /// How many were tied to a tracked stream or SDP-advertised endpoint.
    pub attributed: u64,
    /// How many matched nothing this capture holds. The evidence is real; only
    /// the stream is unknown.
    ///
    /// `attributed + unattributed == errors`, always.
    pub unattributed: u64,
    /// Errors whose quote stopped before the transport header, so they carry
    /// no flow to match at all. A subset of `unattributed`.
    pub unkeyed: u64,
    /// Errors whose flow was never tracked because the flow cap was full. A
    /// subset of `unattributed`.
    pub untracked_flows: u64,
    /// Errors whose endpoint was not tallied because the endpoint cap was
    /// full. These are missing from `endpoints`.
    pub untallied_endpoints: u64,
    /// One finding per retained flow, busiest first.
    pub flows: Vec<MediaIcmpFinding>,
    /// Endpoints ICMP named unreachable, busiest first.
    pub endpoints: Vec<UnreachableEndpoint>,
}

/// What ICMP reported about this run's media, resolved against the streams
/// sipnab tracked.
///
/// The second half of the split described at the top of this section: quotes
/// are filed by flow as they are parsed, and tied to streams here, once, at
/// the end of a run when the store is complete. Calling it earlier is not
/// wrong, only less informative — a flow whose stream has not been seen yet
/// reports as unattributed.
///
/// # Arguments
///
/// * `streams` — the run's stream store. An empty one is valid and yields a
///   report in which everything is unattributed, which is the honest answer
///   for a capture that holds no media.
///
/// # Returns
///
/// An [`IcmpMediaReport`] with exact totals, one finding per retained flow and
/// every unreachable endpoint, both busiest first.
pub fn icmp_media_report(streams: &StreamStore) -> IcmpMediaReport {
    with_media_store(|m| match m.lock().as_deref() {
        Some(store) => media_report_from(store, streams),
        None => IcmpMediaReport::default(),
    })
}

/// The [`icmp_media_report`] of `store`.
fn media_report_from(store: &MediaIcmpStore, streams: &StreamStore) -> IcmpMediaReport {
    let mut flows: Vec<MediaIcmpFinding> = Vec::with_capacity(store.by_flow.len());
    let mut attributed = 0u64;
    let mut media = 0u64;

    for (flow, evidence) in &store.by_flow {
        // The most recent sample describes the flow's current state; the count
        // beside it is every error, retained or not.
        let Some(last) = evidence.samples.last() else {
            continue;
        };
        // Read the payload across every retained sample, not only the last.
        // Routers on one path do not all quote the same number of bytes, and
        // one quote that reached the RTP header is enough to know what the
        // flow carries — taking only the newest would throw that away because
        // a later router was stingier.
        let payload = evidence
            .samples
            .iter()
            .rev()
            .map(|s| s.payload)
            .find(|p| p.is_media())
            .unwrap_or(last.payload);

        let attribution = streams.attribute_media_quote(flow.src, flow.dst, payload.ssrc());
        // Every error on the flow is credited, not one: the match is a
        // property of the flow, and each error on it is about the same media.
        if attribution.matched != MediaMatch::None {
            attributed += evidence.errors;
        }
        // Either proof will do: a recognizable RTP header, or a match onto
        // media sipnab watched. A quote can have one without the other.
        if payload.is_media() || attribution.matched != MediaMatch::None {
            media += evidence.errors;
        }

        let hint = media_hint(flow, last, payload, evidence.errors, &attribution);
        flows.push(MediaIcmpFinding {
            source: flow.src.to_string(),
            unreachable_endpoint: flow.dst.to_string(),
            reported_by: last.reported_by.to_string(),
            transport: flow.transport.as_str(),
            description: last.description.to_string(),
            icmp_type: last.icmp_type,
            icmp_code: last.icmp_code,
            errors: evidence.errors,
            payload,
            matched: attribution.matched,
            streams: attribution.streams,
            call_ids: attribution.call_ids,
            hint,
        });
    }

    // Busiest first; ties by endpoint then source so the report is
    // deterministic across runs of a hash map.
    flows.sort_unstable_by(|a, b| {
        b.errors
            .cmp(&a.errors)
            .then(a.unreachable_endpoint.cmp(&b.unreachable_endpoint))
            .then(a.source.cmp(&b.source))
    });

    let mut endpoints: Vec<UnreachableEndpoint> = store.endpoints.values().cloned().collect();
    endpoints.sort_unstable_by(|a, b| {
        b.errors
            .cmp(&a.errors)
            .then(a.addr.cmp(&b.addr))
            .then(a.port.cmp(&b.port))
    });

    IcmpMediaReport {
        errors: store.errors,
        media,
        attributed,
        unattributed: store.errors.saturating_sub(attributed),
        unkeyed: store.unkeyed,
        untracked_flows: store.untracked_flows,
        untallied_endpoints: store.untallied_endpoints,
        flows,
        endpoints,
    }
}

// ── Getting media findings to machine-readable surfaces ──────────────
//
// [`icmp_media_report`] answers the question once, on stderr, at the end of a
// run. That left every structured surface — `--report`, `--json-dialogs`, the
// REST dialog document, MCP — unable to see a single one of these findings,
// which is the same "evidence that reaches no consumer" defect the media
// reader itself was written to remove, one layer up.
//
// Two facts decide the shape of what follows.
//
// **A media flow is not a dialog.** Most of these findings name no call at
// all: on one real corpus, 205 of 514 errors matched nothing this capture
// holds, and one more quoted too little to be keyed on a flow. A per-dialog
// surface is therefore the WRONG home for the collection — hanging the set off
// dialogs would silently drop every finding that has no dialog to hang from,
// and "silently drops the majority" is how this feature got filed in the first
// place. So the ledger is capture-wide (rendered by
// [`crate::output::dialog_report`] as its own section), and a dialog carries
// only the findings whose attribution NAMED that dialog, as a convenience view
// onto the same objects. A reader of one call still sees the capture-wide
// counters beside them, so "there is evidence here you are not looking at" is
// never invisible.
//
// **The tier is part of the finding, not decoration.** Flow (the quoted
// directed 5-tuple is exactly a tracked stream), Ssrc (read out of the quoted
// RTP/RTCP header), Endpoint, SdpEndpoint and None are five different
// strengths of claim, and a consumer that cannot tell them apart will present
// a None-tier guess with the confidence of an exact 5-tuple match. That is
// worse than omitting the finding, so every serialized finding carries
// [`MediaIcmpFinding::attribution_tier`] and no surface may emit one without
// it.
//
// The caching below exists because attribution is the one part of a finding
// that cannot be derived from the finding: the tier is a statement about the
// run's `StreamStore`, and the per-dialog and per-report renderers are handed a
// dialog's streams, never the store. Resolving once, where the store is whole,
// is also what keeps stderr, `--report` and the JSON from disagreeing about the
// same capture.

impl MediaIcmpFinding {
    /// The attribution tier, as a stable machine-readable token.
    ///
    /// The five tiers are not equally strong claims — see
    /// [`crate::rtp::stream_store::StreamStore::attribute_media_quote`] for
    /// what each one proves. Rendered from one place so no two surfaces can
    /// spell the same tier differently, and so a consumer can branch on it.
    ///
    /// # Examples
    ///
    /// ```
    /// use sipnab::pipeline::icmp_media_report;
    /// use sipnab::rtp::stream_store::StreamStore;
    ///
    /// // An empty run has no findings, so there is no tier to read.
    /// let report = icmp_media_report(&StreamStore::new(1));
    /// assert!(report.flows.is_empty());
    /// ```
    #[must_use]
    pub const fn attribution_tier(&self) -> &'static str {
        match self.matched {
            MediaMatch::Flow => "flow",
            MediaMatch::Ssrc => "ssrc",
            MediaMatch::Endpoint => "endpoint",
            MediaMatch::SdpEndpoint => "sdp_endpoint",
            MediaMatch::None => "none",
        }
    }

    /// What the quoted payload turned out to be, as a stable token.
    ///
    /// Separate from the tier because they answer different questions: this is
    /// what the router quoted, the tier is what sipnab could tie it to. A quote
    /// can be unmistakably RTP and match nothing (`rtp` + `none`), or match a
    /// stream exactly with no payload left to read (`unread` + `flow`).
    #[must_use]
    pub const fn payload_kind(&self) -> &'static str {
        match self.payload {
            QuotedMediaKind::Rtp { .. } => "rtp",
            QuotedMediaKind::Rtcp { .. } => "rtcp",
            QuotedMediaKind::Unread => "unread",
            QuotedMediaKind::NotMedia => "not_media",
        }
    }
}

/// The run's media findings, resolved once and indexed by `Call-ID`.
///
/// Built by [`resolve_icmp_media`] and read by [`icmp_media_findings`]. The
/// index is built once rather than scanned per dialog because the post-capture
/// surfaces walk every dialog in the store: a linear scan per dialog would be
/// O(dialogs × flows) for an answer that does not vary between dialogs.
#[derive(Debug, Clone, Default)]
pub struct ResolvedIcmpMedia {
    /// The capture-wide report, exactly as [`icmp_media_report`] built it.
    report: IcmpMediaReport,
    /// `Call-ID` → indices into `report.flows`.
    by_call_id: std::collections::HashMap<String, Vec<usize>>,
}

impl ResolvedIcmpMedia {
    /// Index a report by the `Call-ID`s its findings named.
    ///
    /// Public so a caller holding a report from [`icmp_media_report`] can index
    /// it without going through the process-global set — which is what lets the
    /// surfaces be tested against a known set of findings rather than against
    /// whatever the last capture left behind.
    #[must_use]
    pub fn new(report: IcmpMediaReport) -> Self {
        let mut by_call_id: std::collections::HashMap<String, Vec<usize>> =
            std::collections::HashMap::new();
        for (i, finding) in report.flows.iter().enumerate() {
            for call_id in &finding.call_ids {
                by_call_id.entry(call_id.clone()).or_default().push(i);
            }
        }
        Self { report, by_call_id }
    }

    /// The capture-wide report: every finding, with the totals that stay exact
    /// past the caps.
    #[must_use]
    pub fn report(&self) -> &IcmpMediaReport {
        &self.report
    }

    /// The findings whose attribution named this dialog, busiest first.
    ///
    /// Empty for almost every dialog, and empty for EVERY dialog when the
    /// attribution reached no tier that names a call — which is why the
    /// capture-wide [`report`](Self::report) is the ledger and this is a view
    /// onto it.
    #[must_use]
    pub fn findings_for(&self, call_id: &str) -> Vec<&MediaIcmpFinding> {
        self.by_call_id
            .get(call_id)
            .map(|idx| {
                idx.iter()
                    .filter_map(|&i| self.report.flows.get(i))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// The empty answer, shared so a dialog-by-dialog walk allocates nothing.
static NO_ICMP_MEDIA: std::sync::OnceLock<std::sync::Arc<ResolvedIcmpMedia>> =
    std::sync::OnceLock::new();

/// Resolved media findings for the current run, or none.
struct ResolvedSlot {
    /// The published set.
    set: parking_lot::Mutex<Option<std::sync::Arc<ResolvedIcmpMedia>>>,
    /// Set once a set has been published, so the per-dialog lookup on a
    /// capture with no media ICMP — the common case — costs one relaxed load
    /// and no lock.
    seen: std::sync::atomic::AtomicBool,
}

impl ResolvedSlot {
    /// Empty slot.
    const fn new() -> Self {
        Self {
            set: parking_lot::Mutex::new(None),
            seen: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Replace the published set with `resolved`.
    fn publish(&self, resolved: std::sync::Arc<ResolvedIcmpMedia>) {
        *self.set.lock() = Some(resolved);
        self.seen.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Drop the published set.
    fn clear(&self) {
        *self.set.lock() = None;
        self.seen.store(false, std::sync::atomic::Ordering::Release);
    }

    /// The published set, or the shared empty one.
    fn current(&self) -> std::sync::Arc<ResolvedIcmpMedia> {
        let none = || std::sync::Arc::clone(NO_ICMP_MEDIA.get_or_init(Default::default));
        if !self.seen.load(std::sync::atomic::Ordering::Acquire) {
            return none();
        }
        self.set
            .lock()
            .as_ref()
            .map(std::sync::Arc::clone)
            .unwrap_or_else(none)
    }
}

/// The resolved media findings every surface reads.
#[cfg(not(test))]
static MEDIA_ICMP_RESOLVED: ResolvedSlot = ResolvedSlot::new();

#[cfg(test)]
thread_local! {
    static MEDIA_ICMP_RESOLVED: ResolvedSlot = const { ResolvedSlot::new() };
}

/// Run `f` against the resolved media findings.
///
/// Process-global in every build except the lib's own unit tests, where each
/// thread has its own. Those tests run in parallel in one process, and the
/// capture-wide `icmp_media` block reaches EVERY dialog surface once any
/// finding is published, whatever its Call-ID — so with one shared set, a test
/// publishing or resolving findings changed what every concurrently running
/// test rendered, related or not. Each libtest test runs on its own thread, so
/// one set per thread is one set per test. No unit test resolves on one thread
/// and renders on another. Integration tests link the lib without `cfg(test)`
/// and still exercise the global.
fn with_resolved_media<R>(f: impl FnOnce(&ResolvedSlot) -> R) -> R {
    #[cfg(not(test))]
    {
        f(&MEDIA_ICMP_RESOLVED)
    }
    #[cfg(test)]
    {
        MEDIA_ICMP_RESOLVED.with(f)
    }
}

/// Resolve this run's media ICMP evidence against `streams` and publish it.
///
/// The single point at which a media quote acquires an attribution tier. Call
/// it once per run, from the one place holding the complete stream store; every
/// structured surface then reads the same answer through
/// [`icmp_media_findings`] instead of re-deriving it from the dialog-shaped
/// fragment it happens to have been handed.
///
/// # Arguments
///
/// * `streams` — the run's stream store, merged when the run was parallel. An
///   empty one is valid and resolves every finding to the `none` tier, which is
///   the honest answer for a capture holding no media.
///
/// # Returns
///
/// The resolved findings, indexed by `Call-ID`.
///
/// # Side effects
///
/// Replaces the process-global resolved set (in the lib's own unit tests, the
/// calling thread's). Calling it again with a more complete store re-resolves — the store only grows, so a later answer is
/// never weaker.
pub fn resolve_icmp_media(streams: &StreamStore) -> std::sync::Arc<ResolvedIcmpMedia> {
    let resolved = std::sync::Arc::new(ResolvedIcmpMedia::new(icmp_media_report(streams)));
    with_resolved_media(|slot| slot.publish(std::sync::Arc::clone(&resolved)));
    resolved
}

/// This run's resolved media findings, or an empty set.
///
/// Empty is returned when nothing has resolved yet, NOT a set of findings with
/// their tiers guessed at: a finding without its tier is exactly the misleading
/// output this whole path exists to prevent, so an unresolved run reports
/// nothing rather than reporting badly.
#[must_use]
pub fn icmp_media_findings() -> std::sync::Arc<ResolvedIcmpMedia> {
    with_resolved_media(ResolvedSlot::current)
}

/// Publish a known set of findings as this run's resolved evidence.
///
/// Test-only, and seen only by the calling thread, which in a unit test is the
/// calling test. The surfaces read the published set, so proving that a
/// finding reaches a surface means putting a KNOWN finding there — building one
/// through a capture would tie every surface test to whatever a fixture's
/// routers happened to quote, and could not produce a `sdp_endpoint` or an
/// `endpoint` tier on demand at all.
#[cfg(test)]
pub fn publish_icmp_media_for_test(resolved: ResolvedIcmpMedia) {
    with_resolved_media(|slot| slot.publish(std::sync::Arc::new(resolved)));
}

/// Render one media finding in plain language.
///
/// Kept next to the report rather than in each surface for the reason
/// [`crate::output::call_report`] states about the signaling hints: one
/// renderer means two surfaces cannot disagree about what a failure meant.
fn media_hint(
    flow: &QuotedFlow,
    last: &MediaIcmpEvidence,
    payload: QuotedMediaKind,
    errors: u64,
    attribution: &MediaAttribution,
) -> String {
    let occurrences = if errors == 1 {
        String::new()
    } else {
        format!(" ({errors} times)")
    };
    let what = match payload {
        QuotedMediaKind::Rtp { payload_type, .. } => {
            format!("RTP (payload type {payload_type})")
        }
        QuotedMediaKind::Rtcp { packet_type, .. } => format!("RTCP (type {packet_type})"),
        QuotedMediaKind::Unread | QuotedMediaKind::NotMedia => {
            format!("a {} datagram", flow.transport.as_str())
        }
    };
    let placed = match attribution.matched {
        MediaMatch::Flow => "This is one of the media streams in this capture".to_string(),
        MediaMatch::Ssrc => {
            "The SSRC in the quote belongs to a media stream in this capture".to_string()
        }
        MediaMatch::Endpoint => {
            "That socket carries one of the media streams in this capture".to_string()
        }
        MediaMatch::SdpEndpoint => {
            "That socket was negotiated in SDP for a call in this capture".to_string()
        }
        MediaMatch::None => "It matched no stream in this capture, so the evidence is \
                             reported without a call — the endpoint is real either way"
            .to_string(),
    };
    let calls = if attribution.call_ids.is_empty() {
        String::new()
    } else {
        format!(" ({} call(s) affected)", attribution.call_ids.len())
    };
    let audio = if attribution.matched == MediaMatch::None && !payload.is_media() {
        String::new()
    } else {
        " Audio sent that way is discarded before it arrives, which is heard as one-way or \
         missing audio."
            .to_string()
    };
    format!(
        "ICMP {}: {what} from {} to {} could not be delivered{occurrences}, reported by {}. \
         {placed}{calls}.{audio} {}",
        last.description,
        flow.src,
        flow.dst,
        last.reported_by,
        crate::sip::diagnosis::icmp_remedy(
            last.icmp_type,
            last.icmp_code,
            last.reported_by.is_ipv6()
        ),
    )
}

/// Extract the RTP-stream link tuples `(media_ip, media_port, call_id, media)`
/// from an SDP offer/answer, one per `m=` line with a resolvable connection
/// address (media-level `c=`, else the session `c=`). Media without an address
/// is skipped. The media descriptions are cloned so codec / clock-rate can be
/// propagated to dynamic-payload-type RTP streams (e.g. Opus, H264).
///
/// The single source of truth for SDP→stream association across the live,
/// batch, and `--cores` paths. Handles multiple media streams (audio + video)
/// by returning a tuple per stream.
pub fn extract_sdp_links(
    sdp: &sip::sdp::SdpSession,
    call_id: &str,
) -> Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)> {
    sdp.media
        .iter()
        // RFC 3264 §6: "To reject an offered stream, the port number in the
        // corresponding stream in the answer MUST be set to zero." §5.1
        // generalizes it — "a port number of zero indicates that the media
        // stream is not wanted" — and §8 uses the same value to TERMINATE an
        // existing stream in a re-INVITE.
        //
        // All three say the same thing to a passive observer: no media will
        // arrive there. Registering an endpoint anyway gave a call that
        // declined video a video endpoint, and made a teardown look like a
        // setup. The rest of the tree already knew — `sip::lint::dialog` and
        // `rtp::diagnosis` both read `port == 0` as a rejection — and this was
        // the one place that created endpoints without asking.
        //
        // The description itself is kept by the parser on purpose: a rejected
        // `m=` line is evidence that a rejection happened, which the lints
        // report. Only the STREAM LINK is refused.
        .filter(|media| media.port != 0)
        .filter_map(|media| {
            sip::sdp::effective_address(media, sdp)
                .and_then(|a| a.parse::<std::net::IpAddr>().ok())
                .map(|ip| (ip, media.port, call_id.to_string(), media.clone()))
        })
        .collect()
}

/// Bind the media sockets one SIP message's SDP named to its call, in `ss`.
///
/// `reused`: the key of the message's call when its Call-ID was used by more
/// than one ([`sip::dialog_store::DialogStore::process_message_of_call`]
/// answers it); `None` when the links' Call-ID is the key. Every applier of a
/// SIP message calls this.
pub(crate) fn link_sdp(
    ss: &mut rtp::stream_store::StreamStore,
    reused: Option<&str>,
    links: &[(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)],
    provenance: rtp::stream_store::SdpProvenance,
) {
    for (ip, port, call_id, media) in links {
        match reused {
            Some(key) => ss.follow_call(call_id, key),
            None => ss.forget_reuse(call_id),
        }
        let call = reused.unwrap_or(call_id);
        ss.link_to_dialog_with_sdp_from(*ip, *port, call, media, provenance);
    }
}

/// Apply media-relay-asserted SDP links to the stream store.
///
/// The relay half of what the `Sip` arm does inline, factored out because it
/// has to happen identically on all FOUR packet appliers — the live router,
/// the `--cores` shard, the batch path and the TUI's file-open — and this
/// codebase's most-named defect is a change that reached some of them and not
/// the others. One definition means the drift is not available to be made.
///
/// The provenance is [`rtp::stream_store::SdpProvenance::relay_asserted`] and
/// not `observed`: this endpoint is a relay describing a port it allocated
/// itself, which is authoritative about the socket and says nothing about
/// either party's own address (RE3).
///
/// `implementation` and `delivery` travel with it because they decide what the
/// claim is worth (RP3). Two relays with different trust properties produce two
/// different claims, and a bare datagram read off the wire is authenticated by
/// nothing whoever sent it -- so the caller states both rather than letting a
/// consumer assume the estate runs only one relay, reachable only one way.
///
/// A message's cookie, when it has one, counts toward its socket's retried
/// commands (RP4).
pub fn apply_relay_control(
    ss: &mut rtp::stream_store::StreamStore,
    message: &RelayControlMessage,
    input_origin: crate::capture::parse::InputOrigin,
    timestamp: chrono::DateTime<chrono::Utc>,
) {
    if let Some(control) = &message.control {
        ss.record_relay_control(control);
    }
    learn_relay_links(
        ss,
        message,
        relay_provenance(message, input_origin, timestamp),
    );
}

/// The provenance the media a relay control message names is recorded
/// under: the relay's own assertion, as it reached the capture.
#[must_use]
pub fn relay_provenance(
    message: &RelayControlMessage,
    input_origin: crate::capture::parse::InputOrigin,
    timestamp: chrono::DateTime<chrono::Utc>,
) -> rtp::stream_store::SdpProvenance {
    rtp::stream_store::SdpProvenance::relay_asserted(
        message.implementation,
        message.delivery,
        input_origin,
        timestamp,
    )
}

/// Bind the media a relay control message names to its call, in `ss`: the
/// linking half of [`apply_relay_control`], without the retry count.
///
/// Also what a `--cores` worker applies for a copy of a control packet
/// another worker owns (see `crate::parallel`): the owner counts the
/// packet's cookie, and every worker learns the media it names at the same
/// place in the capture.
pub fn learn_relay_links(
    ss: &mut rtp::stream_store::StreamStore,
    message: &RelayControlMessage,
    provenance: rtp::stream_store::SdpProvenance,
) {
    // The relay knows a call by its Call-ID alone, and commands the newest
    // call that uses it.
    for (ip, port, call_id, media) in &message.sdp_links {
        let call = ss.newest_call(call_id).to_owned();
        ss.link_to_dialog_with_sdp_from(*ip, *port, &call, media, provenance);
    }
    // No rtpmap and no ptime: the relay named a port, not a codec.
    for link in &message.relay_links {
        let call = ss.newest_call(&link.call_id).to_owned();
        ss.link_endpoint_from(link.address, link.port, &call, &[], None, provenance);
    }
}

/// Record the engine one relay control message says a call's `offer` or
/// `delete` reached, on the dialog store every relay surface reads a call's
/// evidence from.
///
/// Every applier of [`PacketAction::RelayControl`] calls this beside
/// [`apply_relay_control`], which writes the stream store; they are two
/// functions because the live path takes the two stores' locks one at a time.
/// `frame` is the packet's, which the sighting keeps as its place in the
/// run's read order (see [`crate::relay_vocab::EngineSightings::merge`]).
pub fn apply_engine_sighting(
    ds: &mut sip::dialog_store::DialogStore,
    message: &RelayControlMessage,
    frame: Option<crate::capture::packet::FrameLocator>,
) {
    if let Some(seen) = &message.engine_sighting {
        let (call_id, sighting) = &**seen;
        let mut sighting = sighting.clone();
        sighting.frame = frame.map(crate::capture::packet::FrameLocator::to_frame_ref);
        ds.record_engine_sighting(call_id, sighting);
    }
}

/// Register a relay's startup snapshot as media endpoints on one store.
///
/// The counterpart to [`apply_relay_control`] for the half of RE4 that
/// ASKS rather than watches, and factored out for the same reason: each worker
/// builds its own [`rtp::stream_store::StreamStore`], and a snapshot that
/// reached some of them and not the others is the drift one definition makes
/// unavailable.
///
/// Registering rather than linking is what keeps the packet path free of
/// network calls. `link_endpoint_from` remembers the endpoint, so a stream
/// that appears AFTER the snapshot -- which is every stream, since the
/// snapshot is taken before the capture opens -- is attributed at creation
/// from memory.
///
/// The rtpmap is empty and the ptime absent because the relay reported neither.
/// A `query` reply names a codec but no payload type, and an rtpmap entry needs
/// both; synthesizing one would put a number sipnab was never told into a field
/// an operator reads as measured.
pub fn apply_relay_snapshot(
    ss: &mut rtp::stream_store::StreamStore,
    snapshot: &crate::relay::reconcile::RelaySnapshot,
) {
    let Some(taken_at) = snapshot.taken_at else {
        // Never asked. Not an empty relay -- see `Unattributed`.
        return;
    };
    // sipnab opened this connection itself and knows which relay answered, so
    // the snapshot carries the implementation rather than leaving a consumer
    // to infer it from the port it happened to be asked on.
    let provenance =
        rtp::stream_store::SdpProvenance::relay_queried(snapshot.implementation, taken_at);
    for link in &snapshot.links {
        ss.link_endpoint_from(
            link.address,
            link.port,
            &link.call_id,
            &[],
            None,
            provenance,
        );
    }
}

/// Check if a UDP payload looks like RTCP.
///
/// Two conventions are recognized:
///
/// - Classic separate-port RTCP (RTP port + 1): an ODD destination port with
///   version=2 and a packet type in the 200-204 range.
/// - RFC 5761 RTP/RTCP multiplexing: RTP and RTCP share ONE (typically even)
///   port, so parity can no longer distinguish them. RTCP is then identified
///   by content — version=2, the RTCP packet-type byte in 192-223 (RTP payload
///   types are chosen to avoid this range precisely so the two demultiplex),
///   and an RTCP length field that frames the packet consistently. The length
///   check rejects an RTP packet whose marker+payload-type byte merely lands in
///   192-223, so muxed RTP is never misread as RTCP.
pub fn is_rtcp_packet(data: &[u8], dst_port: u16) -> bool {
    if data.len() < 8 {
        return false;
    }
    if (data[0] >> 6) & 0x03 != 2 {
        return false;
    }
    if !dst_port.is_multiple_of(2) {
        // Odd port: classic separate-port RTCP (RTP+1). The whole RFC 5761
        // range, not just SR..APP — an XR (207) here is still RTCP, and
        // rejecting it hands the datagram to the RTP path, where the first
        // report-block header reads as an SSRC and invents a stream.
        //
        // No length demand on this arm on purpose: parity has already said
        // RTCP, and a snaplen-truncated control packet is still control.
        return crate::rtp::rtcp::is_rtcp_packet_type(data[1]);
    }
    // Even port: RFC 5761 mux. Parity says nothing, so the datagram is judged
    // entirely on content — by the ONE function that holds the content rules,
    // never by a copy kept here.
    //
    // There was a copy here, and it cost a shipped release. `looks_like_rtcp`
    // gained RFC 3550 section 6.1's padding rule in 0.5.164; this arm had its
    // own length check and never heard about it. So the rule landed on a
    // function nothing in the capture path calls, while the release note told
    // operators it applied to "the classifier that decides RTP against RTCP
    // for every datagram on a media port". It did not apply to that classifier
    // at all. `the_muxed_verdict_is_the_public_classifiers_verdict` fails now
    // if the two ever answer differently again.
    crate::rtp::rtcp::looks_like_rtcp(data)
}

/// Try to unwrap a WebSocket frame from a TCP packet on a configured WS port.
///
/// Returns `Some(payload)` if the packet is TCP, the data contains a valid
/// WebSocket data frame wrapping SIP content, and the destination or source
/// port is in the WebSocket port set (`--ws-portrange` / `[capture] ws_ports`,
/// else 80, 443, 8080, 8443).
///
/// # Side effects
///
/// A frame that unwraps to real SIP on a port OUTSIDE the set is tallied by
/// `record_ws_port_skip` before `None` is returned, so
/// [`ws_port_skip_report`] can name what the set discarded. The port test
/// deliberately runs LAST: it decides whether recognized SIP is analyzed or
/// counted, and running it first is what made the loss invisible.
pub fn try_websocket_unwrap(pp: &ParsedPacket) -> Option<Vec<u8>> {
    match websocket_sip(pp)? {
        WebSocketSip::OnPort(payload) => Some(payload),
        WebSocketSip::OffPort(payload) => {
            record_ws_port_skip(pp.src_port, pp.dst_port, &payload);
            None
        }
        WebSocketSip::Oversized(declared) => {
            if let Some(total) = crate::capture::tally_warning_due(&WS_OVERSIZE_FRAMES, 1) {
                tracing::warn!("{}", ws_oversize_warning(declared, total));
            }
            None
        }
    }
}

/// WebSocket data frames over the 64 KB limit dropped on a WebSocket port,
/// since start. Process-global for the reason `WS_PORT_SKIPS` is.
static WS_OVERSIZE_FRAMES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// WebSocket data frames over the 64 KB limit this run dropped on a
/// WebSocket port. Reported at the end of a batch run: the SIP in each was
/// not analyzed.
#[must_use]
pub fn ws_oversize_frames() -> u64 {
    WS_OVERSIZE_FRAMES.load(std::sync::atomic::Ordering::Relaxed)
}

/// The WARN line for a dropped oversized WebSocket frame.
fn ws_oversize_warning(declared: u64, total: u64) -> String {
    format!(
        "a WebSocket frame declaring {declared} bytes exceeds the 65536-byte frame limit and \
         was dropped, so the SIP in it is not analyzed ({total} frame(s) dropped so far)"
    )
}

/// SIP found inside a WebSocket frame, and whether its port is in the set.
enum WebSocketSip {
    /// On a WebSocket port: the SIP is analyzed.
    OnPort(Vec<u8>),
    /// Outside the port set: the SIP is discarded, and counted by whoever
    /// owns the packet.
    OffPort(Vec<u8>),
    /// On a WebSocket port, the start of a data frame declaring more than
    /// the 64 KB limit: dropped, and counted by whoever owns the packet.
    Oversized(u64),
}

/// The rule behind [`try_websocket_unwrap`], recording nothing.
fn websocket_sip(pp: &ParsedPacket) -> Option<WebSocketSip> {
    if pp.transport != TransportProto::Tcp {
        return None;
    }

    // Two bytes, no allocation, and it rejects almost every TCP payload that
    // is not a WebSocket data frame — which is what makes running the unwrap
    // on every port affordable at all.
    if !websocket::is_websocket_frame(&pp.payload) {
        // The sniff turns an oversized frame away with the rest; on a
        // WebSocket port it is named, so it is counted and said rather than
        // lost in silence. Off the port set such bytes are too likely to be
        // something else.
        return websocket::oversized_data_frame(&pp.payload)
            .filter(|_| websocket::is_ws_port(pp.dst_port) || websocket::is_ws_port(pp.src_port))
            .map(WebSocketSip::Oversized);
    }

    let payload = match websocket::unwrap_websocket_frame(&pp.payload) {
        // `starts_sip_message`, for the same reason `classify_packet` uses it:
        // the narrower `sip::is_sip_message` would refuse to unwrap a frame
        // carrying an extension-method request, and SIP-over-WebSocket
        // (RFC 7118) is exactly where private methods turn up.
        Ok(Some(payload)) if sip::parser::starts_sip_message(&payload) => payload,
        _ => return None,
    };

    if !websocket::is_ws_port(pp.dst_port) && !websocket::is_ws_port(pp.src_port) {
        return Some(WebSocketSip::OffPort(payload));
    }

    Some(WebSocketSip::OnPort(payload))
}

/// Options controlling which protocols the pipeline tracks.
#[derive(Debug, Clone, Copy, Default)]
pub struct PipelineOptions {
    /// Skip dialog tracking for SIP messages. Classification still returns
    /// `PacketAction::Sip` (batch mode counts/matches/outputs untracked
    /// messages), but SDP link extraction is skipped and appliers must not
    /// write the dialog store.
    pub no_dialog: bool,
    /// Skip RTP/RTCP media tracking.
    pub no_rtp: bool,
    /// When set, SIP detection only considers packets with a source or
    /// destination port in this inclusive range (`--portrange` — signaling
    /// only; RTP uses SDP-negotiated dynamic ports and is never gated).
    /// `None` disables the gate (live capture, where BPF already filtered).
    pub sip_portrange: Option<(u16, u16)>,
    /// rtpproxy's control socket, named by `--rtpproxy-control`.
    ///
    /// Datagrams to and from this socket are read as rtpproxy control and name
    /// the relay's media. `None` believes none: rtpproxy's UDP control socket
    /// is opt-in and its datagrams carry no credential, so no socket is
    /// assumed, not even the 22222 it uses when given no port.
    pub rtpproxy_control: Option<std::net::SocketAddr>,
    /// The port of `--rtpengine-control`, on which a captured `ng` request
    /// (not a HEP copy) is read for the engine it reached.
    ///
    /// `None` reads none. A bare `ng` datagram carries no credential, so it is
    /// believed only on the port the operator named for rtpengine's control
    /// socket. The address it went to may be another engine's: that address
    /// is reported as the call's engine and is asked only when the operator
    /// listed it.
    pub ng_control_port: Option<u16>,
    /// Suppress the per-packet "SIP parse error" diagnostic for SIP-looking
    /// packets that fail to parse (`--quiet-bad-parse`). The
    /// packet is dropped either way; only the notice is silenced.
    pub quiet_bad_parse: bool,
    /// `--hep-parse` / `[capture] hep_parse`: unwrap HEP-encapsulated packets
    /// (a proxy's HEP copy sniffed off an interface or read from a file) and
    /// read the SIP inside them. Applied by [`apply_hep_parse`] at every
    /// router's entry: the headless loop, `--cores`, the TUI's capture thread,
    /// a capture opened inside the TUI, and the capture-file reader MCP
    /// `open_capture`, `compare_captures`, `find_in_captures` and REST
    /// `GET /v1/captures/compare` share (`crate::capture::replay`).
    pub hep_parse: bool,
}

/// What `--hep-parse` leaves of one parsed packet.
///
/// The one rule every packet router applies, so a HEP copy reads the same
/// headless, under `--cores`, and in the TUI. Before it, only the headless
/// loop unwrapped, and the TUI showed no dialogs for a HEP copy the headless
/// run decoded in full.
///
/// # Returns
///
/// * `Some(Cow::Owned(inner))` — `enabled` and `pp` is HEP: the packet it
///   carried, addressed as the HEP sender reported it.
/// * `Some(Cow::Borrowed(pp))` — not enabled, or not HEP: `pp` unchanged.
/// * `None` — HEP whose transport no rule names. Counted by its number, as
///   `--hep-listen` counts it, and not read as the UDP payload it arrived in;
///   the caller drops it.
///
/// # Side effects
///
/// Records the undecodable frame in the capture counters when it returns
/// `None`.
pub fn apply_hep_parse(
    pp: &ParsedPacket,
    enabled: bool,
) -> Option<std::borrow::Cow<'_, ParsedPacket>> {
    if !enabled {
        return Some(std::borrow::Cow::Borrowed(pp));
    }
    #[cfg(feature = "hep")]
    match unwrap_hep(pp) {
        Some(Ok(inner)) => return Some(std::borrow::Cow::Owned(inner)),
        Some(Err(e)) => {
            crate::capture::record_undecodable(&e, crate::capture::FrameFacts::UNRECORDED);
            return None;
        }
        None => {}
    }
    Some(std::borrow::Cow::Borrowed(pp))
}

/// Unwrap a HEP datagram read off the wire, keeping what the wrapper said.
///
/// The inner payload replaces the outer one, which is the point of
/// `--hep-parse`: HEP-encapsulated SIP becomes SIP the parser can read.
///
/// The wrapper's metadata is carried onto the result, and that is not a
/// nicety. rtpengine mirrors its `ng` control plane as HEP, and the pipeline
/// recognizes it two ways -- by `pp.hep` when a listener already stripped the
/// wrapper, or by parsing the wrapper off an intact sniffed datagram. Dropping
/// the metadata here left neither arm able to fire: the wrapper was gone and
/// nothing had recorded what it said, so every mirrored control message was
/// silently discarded and every relay stream stayed unnamed. `--hep-parse` and
/// relay media-naming were mutually exclusive, and nothing said so.
///
/// `correlation_id` matters most: an `ng` REPLY carries no `call-id` at all,
/// and the correlation id is the only thing naming the call it belongs to.
///
/// The transport comes from the wrapper's IP protocol chunk by
/// `crate::capture::parse::hep_transport`, the rule `--hep-listen` uses, so
/// one feed reads the same from a socket and from a file (issue #301). It
/// used to keep the outer datagram's UDP, which named every TLS, WebSocket
/// and TCP leg UDP.
///
/// # Returns
///
/// `None` when the packet is not a HEP datagram. `Some(Err)` when it is one
/// whose IP protocol chunk names no transport, which the caller counts as
/// NOT DECODED by that number, as `--hep-listen` does.
#[cfg(feature = "hep")]
pub fn unwrap_hep(pp: &ParsedPacket) -> Option<Result<ParsedPacket, crate::error::CaptureError>> {
    // A datagram that cannot be HEP is turned away before `parse_hep` builds
    // an error value for it: see `looks_like_hep`.
    if pp.transport != TransportProto::Udp || !crate::capture::hep::looks_like_hep(&pp.payload) {
        return None;
    }
    let hep = crate::capture::hep::parse_hep(&pp.payload).ok()?;
    let Some(transport) = crate::capture::parse::hep_transport(hep.ip_protocol, &hep.payload)
    else {
        return Some(Err(crate::error::CaptureError::UnsupportedIpProtocol(
            hep.ip_protocol,
        )));
    };
    let mut unwrapped = pp.clone();
    unwrapped.transport = transport;
    unwrapped.ip_protocol = hep.ip_protocol;
    unwrapped.payload = hep.payload.into();
    unwrapped.src_addr = hep.src_addr;
    unwrapped.dst_addr = hep.dst_addr;
    unwrapped.src_port = hep.src_port;
    unwrapped.dst_port = hep.dst_port;
    // The time the HEP sender stamped, as `--hep-listen` uses it
    // (`hep_to_packet`), not the time the wrapper was sniffed: a feed sniffed
    // after a relay or a replay otherwise times every message by the sniffer.
    // A packet that carries no time (a v3 packet without `TS_SEC`, or v2)
    // keeps the sniffed time, as `--hep-listen` keeps the arrival time.
    if let Some(carried) = hep.timestamp {
        unwrapped.timestamp = carried;
    }
    unwrapped.hep = Some(crate::capture::packet::HepOrigin {
        protocol: hep.protocol.to_byte(),
        correlation_id: hep.correlation_id.clone(),
        // The OUTER port, read before the inner addressing replaced it: the
        // sniffed-`ng` gate is about where the wrapper was going.
        sniffed_on_port: Some(pp.dst_port),
        json_event: false,
        capture_id: hep.capture_id,
    });
    // The inner addressing was asserted by the HEP sender, not observed on the
    // wire, so it is Hep however the wrapper arrived. Under --hep-parse the
    // wrapper is read from a pcap or interface (Wire) and cloned, so the origin
    // is set here: kill_response_eligible then treats --hep-parse as it treats
    // --hep-listen, for the kill path and for the
    // jail.
    unwrapped.input_origin = crate::capture::parse::InputOrigin::Hep;
    Some(Ok(unwrapped))
}

/// Optional media-decryption state threaded through the live pipeline: the SRTP
/// context (`--srtp-keys` + SDES `a=crypto`) and the DTLS-SRTP extractor
/// (`--dtls-keylog`). Both absent in non-`tls` builds; construct with
/// `Default` and populate the fields when a `tls` build has keys.
#[derive(Default)]
pub struct MediaDecrypt<'a> {
    /// SRTP context that authenticates and decrypts RTP payloads in place.
    #[cfg(feature = "tls")]
    pub srtp: Option<&'a mut crate::rtp::srtp::SrtpContext>,
    /// DTLS-SRTP extractor that recovers SRTP keys from DTLS handshakes.
    #[cfg(feature = "tls")]
    pub dtls: Option<&'a mut crate::capture::dtls::DtlsSrtpExtractor>,
    /// `--pcap-export-mode decrypted` (PCAPX-DEC), for callers that go
    /// through [`process_packet`]: told when a packet's SRTP decrypted, or it
    /// was RTCP. Batch mode applies actions itself and tells its own export.
    #[cfg(feature = "tls")]
    pub export: Option<&'a mut crate::capture::decrypted_export::DecryptedExport>,
    /// Holds the `'a` lifetime when neither decrypt field is compiled in.
    #[cfg(not(feature = "tls"))]
    _marker: std::marker::PhantomData<&'a ()>,
}

/// One relay control message, as the decoder that read it states it.
///
/// One value rather than loose fields, because every consumer applies it the
/// same way: [`apply_relay_control`] takes it whole.
#[derive(Debug, Clone)]
pub struct RelayControlMessage {
    /// `(media_ip, media_port, call_id, media)` links to apply to streams.
    pub sdp_links: Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)>,
    /// Media the relay named WITHOUT an SDP body. rtpproxy's protocol
    /// carries no SDP, only the port it opened, so there is no `SdpMedia`
    /// to put in `sdp_links` and inventing one would state codecs nobody
    /// sent.
    pub relay_links: Vec<crate::relay::reconcile::RelayLink>,
    /// Which relay said it, stated by the DECODER that read the message.
    ///
    /// Carried here so no consuming layer has to name a vendor to apply an
    /// attribution. The decoder is the only thing that knows -- it just
    /// parsed that relay's wire format -- and a consumer picking a name
    /// would be guessing, which is what made the second relay a second
    /// code path the first time.
    pub implementation: crate::relay::RelayImplementation,
    /// How the message reached the capture, on the same terms.
    pub delivery: crate::relay::ControlDelivery,
    /// The datagram's cookie, when its protocol has one, so a retried
    /// command is counted per capture (RP4). `None` for a message that
    /// carries no cookie this decoder reads. Boxed so it does not set the
    /// size of [`PacketAction`]: only rtpproxy's datagrams carry one.
    pub control: Option<Box<crate::relay_vocab::ControlCookie>>,
    /// The engine an `offer` or `delete` reached, and the call it names.
    /// `None` for every other message. Boxed so it does not set the size of
    /// [`PacketAction`], which every classified packet pays.
    pub engine_sighting: Option<Box<(String, crate::relay_vocab::EngineSighting)>>,
}

impl RelayControlMessage {
    /// Whether applying it changes anything: a link to make, or a cookie to
    /// count.
    #[must_use]
    pub fn carries_anything(&self) -> bool {
        !self.sdp_links.is_empty()
            || !self.relay_links.is_empty()
            || self.control.is_some()
            || self.engine_sighting.is_some()
    }
}

/// The store-mutation intent produced by `classify_packet` — the outcome of
/// classifying one packet without touching either DIALOG STORE. Each router
/// applies it with its own store access: the live path takes brief per-store
/// write locks (`process_packet`); the offline `--cores` and batch paths call
/// plain `&mut` stores directly. Separating the (duplicated) classification
/// from the (legitimately different) application is the core of the pipeline
/// unification (WS1).
pub enum PacketAction {
    /// Nothing to record: not SIP/RTP/RTCP, a DTLS handshake already consumed
    /// for key material, or opted out via `PipelineOptions`.
    None,
    /// A parsed SIP message plus the RTP-stream link tuples derived from its
    /// SDP (see `extract_sdp_links`). Returned even under
    /// `PipelineOptions::no_dialog` (with empty `sdp_links`) — batch mode
    /// still counts, matches, and outputs the message; appliers gate the
    /// dialog-store write on the option.
    Sip {
        /// The parsed message, to move into the dialog store. Boxed so the
        /// largest variant does not set the size every `PacketAction` pays.
        msg: Box<sip::message::SipMessage>,
        /// `(media_ip, media_port, call_id, media)` links to apply to streams.
        sdp_links: Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)>,
    },
    /// SDP media endpoints a MEDIA RELAY asserted about its own allocation,
    /// decoded from rtpengine's `ng` control plane.
    ///
    /// Deliberately not `Sip`. No SIP message was observed, and synthesizing
    /// one to reuse that variant would put signaling into the dialog store
    /// that nobody sent — in a tool whose whole value is saying what it
    /// actually saw. The links carry the same tuple shape as `Sip::sdp_links`
    /// so the appliers can share their linking code, but they are applied with
    /// relay provenance (`SdpProvenance::relay_asserted`) rather than the
    /// signaled provenance an SDP body on the wire would get.
    RelayControl(RelayControlMessage),
    /// An OpenSIPS `E_SIPNAB_TH_MAP` event the HEP listener received, parsed
    /// or refused, for [`DialogStore::apply_th_mapping`].
    ThMapping(Result<crate::sip::th_mapping::ThMapping, crate::sip::th_mapping::EventRefusal>),
    /// Parsed RTCP compound-packet reports, to feed to `process_rtcp`.
    Rtcp(Vec<rtp::rtcp::RtcpPacket>),
    /// An RTP packet to record. `decrypted_payload` is `Some` only when SRTP
    /// substituted a plaintext payload; `None` means use the original
    /// `ParsedPacket` unchanged — so the common (unencrypted) path never
    /// clones the packet.
    Rtp {
        /// The parsed RTP header.
        hdr: rtp::parser::RtpHeader,
        /// SRTP-decrypted payload, if any.
        decrypted_payload: Option<bytes::Bytes>,
        /// `true` when the packet failed the strict `rtp::is_rtp_packet`
        /// pre-filter and was promoted by the consecutive-packet heuristic
        /// instead. Batch mode uses this to skip DTMF extraction and quality
        /// events for heuristic streams.
        via_heuristic: bool,
    },
}

/// A packet's [`PacketAction`] and, for a SIP message, its SDP as
/// classification parsed it, for the crate's own appliers.
///
/// The parsed SDP travels beside the action, not in it: `PacketAction::Sip` is
/// public, and a field added to it would break every caller that builds or
/// matches it field by field. The appliers in this crate hand `sdp` to the
/// dialog store with the message, so the body is parsed once instead of twice
/// (2.9% of a run over a SIP-only capture); [`classify_packet`] drops it.
pub(crate) struct ClassifiedPacket {
    /// What the packet is, as [`classify_packet`] returns it.
    pub(crate) action: PacketAction,
    /// The SIP message's SDP as the links were read from it: `Unread` for
    /// every other action, and under `no_dialog`, where nothing parsed it.
    pub(crate) sdp: sip::sdp::SdpRead,
}

impl From<PacketAction> for ClassifiedPacket {
    /// An action that carries no parsed SDP.
    fn from(action: PacketAction) -> Self {
        Self {
            action,
            sdp: sip::sdp::SdpRead::Unread,
        }
    }
}

/// Classify one parsed packet into a `PacketAction` — the store-free core of
/// the per-packet pipeline. WebSocket unwrap, SIP parse + SDP-link extraction,
/// DTLS/SRTP key learning, RTCP parse, and RTP (header or heuristic) detection
/// all happen here, touching neither the dialog store nor the stream store.
/// `decrypt` is mutated in place to learn SDES/DTLS keys and to decrypt SRTP
/// payloads; `rtp_heuristic` is advanced for RTP discovery. The caller applies
/// the returned action to its stores.
///
/// NOT lock-free, and this doc said it was until 0.5.122. Three process-global
/// side-tallies are written from here when they have something to record: the
/// `--portrange` skip counter, the LLMNR store, and the STUN tracker. Each
/// takes a mutex, and each is conditional -- a packet that is neither skipped
/// nor LLMNR nor STUN takes none of them.
///
/// The distinction matters under `--cores`. Those tallies are process-global,
/// not per-worker, so on a capture that trips one of them often, every worker
/// contends on one mutex. "Lock-free" read as a promise that adding workers
/// adds no shared state, and that is not what this function does.
pub fn classify_packet(
    pp: &ParsedPacket,
    rtp_heuristic: &mut rtp::heuristic::RtpHeuristic,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
) -> PacketAction {
    classify_packet_read(pp, rtp_heuristic, opts, decrypt).action
}

/// [`classify_packet`], and the SDP it parsed, for an applier that hands the
/// message to the dialog store: see [`ClassifiedPacket`].
pub(crate) fn classify_packet_read(
    pp: &ParsedPacket,
    rtp_heuristic: &mut rtp::heuristic::RtpHeuristic,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
) -> ClassifiedPacket {
    classify_carried(pp, rtp_heuristic, opts, decrypt, Carriage::Direct)
}

/// Whether a packet came as it is, or out of the TURN ChannelData frame that
/// carried it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carriage {
    /// As captured.
    Direct,
    /// Unwrapped from a ChannelData frame, so a second frame inside is refused.
    Relayed,
}

/// The one classifier, for a packet as captured and for what a relay carried
/// in it.
fn classify_carried(
    pp: &ParsedPacket,
    rtp_heuristic: &mut rtp::heuristic::RtpHeuristic,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
    carriage: Carriage,
) -> ClassifiedPacket {
    if let Some(action) = claim_th_mapping(pp) {
        return action.into();
    }
    // Try WebSocket unwrapping for TCP on common WS ports
    let ws_payload = try_websocket_unwrap(pp);
    let effective_transport = if ws_payload.is_some() {
        TransportProto::Ws
    } else {
        pp.transport
    };
    // An unwrapped WebSocket frame is owned here; otherwise borrow the
    // packet's own bytes. Cloning them instead cost an atomic increment and
    // decrement on the shared read buffer for every packet, RTP included,
    // which under `--cores` is a cache line every worker contends for.
    let ws_frame: Option<bytes::Bytes> = ws_payload.map(Into::into);
    let signaling = Signaling {
        payload: ws_frame.as_ref().unwrap_or(&pp.payload),
        transport: effective_transport,
    };

    if let Some(classified) = classify_signaling(pp, &signaling, opts, decrypt) {
        return classified;
    }
    if let Some(action) = claim_control(pp, opts) {
        return action.into();
    }

    // RTP/RTCP detection
    if opts.no_rtp || pp.transport != TransportProto::Udp {
        return PacketAction::None.into();
    }
    classify_media(pp, rtp_heuristic, opts, decrypt, carriage).into()
}

/// An OpenSIPS `E_SIPNAB_TH_MAP` event, claimed before anything else looks
/// at the bytes; `None` for every other packet.
///
/// Only a datagram the HEP listener marked (`HepOrigin::json_event`) is one:
/// the listener checks the sender against `--hep-allow` before it marks it,
/// and the same bytes from anywhere else are not believed. A marked datagram
/// that does not parse is still claimed, as a refused mapping, so it is
/// counted rather than offered to the SIP or RTP detectors.
#[inline]
fn claim_th_mapping(pp: &ParsedPacket) -> Option<PacketAction> {
    pp.hep
        .as_ref()
        .filter(|h| h.json_event)
        .map(|_| PacketAction::ThMapping(crate::sip::th_mapping::parse_event(&pp.payload)))
}

/// The payload and transport SIP detection runs on: the WebSocket frame's
/// contents and `Ws` when the packet carried one, the packet's own otherwise.
struct Signaling<'p> {
    /// The bytes SIP detection reads.
    payload: &'p bytes::Bytes,
    /// The transport the SIP message is recorded as arriving on.
    transport: TransportProto,
}

/// SIP detection: parse and derive links, touching no store. `None` when the
/// payload is not SIP or the port gate refused it, and classification moves
/// on to the control and media checks.
#[inline]
fn classify_signaling(
    pp: &ParsedPacket,
    signaling: &Signaling<'_>,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
) -> Option<ClassifiedPacket> {
    let effective_payload = signaling.payload;
    // SIP detection first — parse and derive links, touching no store. The
    // port gate applies to signaling only; RTP uses SDP-negotiated dynamic
    // ports and falls through to the media checks below.
    //
    // `sip::parser::starts_sip_message`, not `sip::is_sip_message`: the latter
    // sniffs the first line against a list of the fourteen registered methods,
    // so a request using an RFC 3261 §7.1 `extension-method` was discarded here
    // — before the parser, which handles it — and never appeared in any output.
    let sip_looks_like_sip = sip::parser::starts_sip_message(effective_payload);
    let sip_port_ok = sip_port_ok(pp, opts);
    if let Some(range) = opts.sip_portrange
        && !sip_port_ok
        && sip_looks_like_sip
    {
        // The gate is doing what `--portrange` asked, but it is discarding real
        // SIP and nothing downstream could tell. Record it so the loss is
        // reportable instead of silent; see `portrange_skip_report`.
        record_portrange_skip(pp.src_port, pp.dst_port, effective_payload, range);
    }
    // A payload that is not SIP is where the Asterisk Manager Interface has
    // always been: `capture_status` reports `unanalysed_sip_messages: 0` on a
    // capture full of AMI, and that number is honest — AMI never becomes a SIP
    // message, so there was no unparsed SIP to count. Every detector sipnab
    // had ran on parsed messages, and this traffic never became one.
    //
    // Recorded here rather than returned, following `record_portrange_skip`
    // above: noticing during classification and reporting later needs no new
    // `PacketAction` variant and no signature change in the four callers.
    if !sip_looks_like_sip && signaling.transport == crate::net::TransportProto::Tcp {
        crate::security::ami::record(effective_payload, pp.src_addr, pp.dst_addr, pp.dst_port);
    }

    (sip_port_ok && sip_looks_like_sip).then(|| parse_sip_action(pp, signaling, opts, decrypt))
}

/// Parse a payload that looks like SIP into the `Sip` action, with the
/// packet's provenance attached and its SDP links derived. A parse failure
/// is the `None` action: the packet is consumed either way. The SDP parsed
/// for the links comes back beside the action.
#[inline]
fn parse_sip_action(
    pp: &ParsedPacket,
    signaling: &Signaling<'_>,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
) -> ClassifiedPacket {
    contained_sip_action(|| sip_action(pp, signaling, opts, decrypt))
}

/// [`parse_sip_action`]'s work with the parse passed in, so a test can hand
/// it one that panics: no real message is known to make the parser panic.
///
/// The parse, the SIP message and the SDP it carries, runs in a containment
/// scope: a panic in it is the `None` action for
/// that one packet, as a parse failure is, instead of ending the process. The
/// panic hook logs it.
fn contained_sip_action(parse: impl FnOnce() -> ClassifiedPacket) -> ClassifiedPacket {
    crate::capture::contained("SIP message", parse).unwrap_or_else(|_| PacketAction::None.into())
}

/// [`parse_sip_action`] without the containment.
fn sip_action(
    pp: &ParsedPacket,
    signaling: &Signaling<'_>,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
) -> ClassifiedPacket {
    match sip::parser::parse_sip_bytes(
        signaling.payload,
        pp.timestamp,
        pp.src_addr,
        pp.dst_addr,
        pp.src_port,
        pp.dst_port,
        signaling.transport,
    ) {
        Ok(mut sip_msg) => {
            attach_packet_provenance(&mut sip_msg, pp);
            let (sdp_links, sdp) = sdp_links_read(&sip_msg, opts, decrypt);
            ClassifiedPacket {
                action: PacketAction::Sip {
                    msg: Box::new(sip_msg),
                    sdp_links,
                },
                sdp,
            }
        }
        Err(e) => {
            if !opts.quiet_bad_parse {
                tracing::debug!("SIP parse error: {e}");
            }
            PacketAction::None.into()
        }
    }
}

/// Whether `--portrange` lets `pp` be read as SIP.
///
/// `--portrange` picks SIP out of a capture that holds everything: the
/// file-reading stand-in for the BPF filter a live capture applies. A HEP
/// message was selected by its sender, and its ports are the sender's
/// assertion, not something sipnab captured, so the gate never applies to
/// it. It used to, and a proxy tracing SIP on 7060 fed `-L` or
/// `--hep-parse` nothing but a NOT ANALYZED notice (issue #301).
///
/// A message rebuilt from a stored vCon is exempt for the same reason: its
/// producer already chose the SIP, and the ports are the container's
/// record of a call, not traffic this run is picking signaling out of.
///
/// So is a uprobe read: the probe on the TLS library chose it, and the
/// tracefs backend observes no socket, so its ports are 0. Gating it left
/// `sipnab -N --uprobe-tls` analyzing nothing under the default range.
fn sip_port_ok(pp: &ParsedPacket, opts: &PipelineOptions) -> bool {
    matches!(
        pp.input_origin,
        crate::capture::parse::InputOrigin::Hep
            | crate::capture::parse::InputOrigin::Vcon
            | crate::capture::parse::InputOrigin::Uprobe
    ) || opts
        .sip_portrange
        .is_none_or(|range| port_in_range(pp.src_port, pp.dst_port, range))
}

/// The SDP links [`classify_packet`] would derive from `pp`, and nothing
/// else: no message, no counter, no record of what was skipped.
///
/// For a `--cores` worker reading a copy of a packet another worker owns
/// (see `crate::parallel`). The owner classifies the packet and records
/// everything a packet records; the copy exists only so that every worker's
/// stream store learns which call holds which media socket at the same point
/// in the capture as the owner's does. Recording the skip or the parse error
/// a second time would report one packet as several.
///
/// The same gate, the same WebSocket rule, the same parser and the same link
/// derivation as the classifier: the rules are shared, not copied.
pub fn sdp_links_of(
    pp: &ParsedPacket,
    opts: &PipelineOptions,
) -> Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)> {
    if opts.no_dialog || !sip_port_ok(pp, opts) {
        return Vec::new();
    }
    let (payload, transport): (bytes::Bytes, TransportProto) = match websocket_sip(pp) {
        Some(WebSocketSip::OnPort(payload)) => (payload.into(), TransportProto::Ws),
        Some(WebSocketSip::OffPort(_) | WebSocketSip::Oversized(_)) => return Vec::new(),
        None => (pp.payload.clone(), pp.transport),
    };
    if !sip::parser::starts_sip_message(&payload) {
        return Vec::new();
    }
    sdp_links_in(pp, opts, &payload, transport)
}

/// The SDP links of the SIP message `payload`, which `pp` carried over
/// `transport`: [`sdp_links_of`] once the gate and the WebSocket unwrap have
/// chosen the bytes.
fn sdp_links_in(
    pp: &ParsedPacket,
    opts: &PipelineOptions,
    payload: &bytes::Bytes,
    transport: TransportProto,
) -> Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)> {
    match sip::parser::parse_sip_bytes(
        payload,
        pp.timestamp,
        pp.src_addr,
        pp.dst_addr,
        pp.src_port,
        pp.dst_port,
        transport,
    ) {
        Ok(sip_msg) => sdp_links_for(&sip_msg, opts, &mut MediaDecrypt::default()),
        Err(_) => Vec::new(),
    }
}

/// Copy what the packet knows and the parser never sees onto the message:
/// its frame pointer, its QoS marking and the source that delivered it.
#[inline]
fn attach_packet_provenance(sip_msg: &mut sip::SipMessage, pp: &ParsedPacket) {
    // Carry the frame pointer across the SIP parse boundary. The
    // parser takes bytes and addressing, deliberately — it has no
    // business knowing about captures — so the packet's provenance
    // is attached here, at the one place that holds both the
    // `ParsedPacket` and the message it produced.
    //
    // Cloning an `Option<FrameRef>` is a refcount bump on an
    // `Arc<str>` already interned once per source, plus two words.
    // Paid per SIP message rather than per packet, which on real
    // traffic is a small fraction of the frames.
    // Materialize the owned pointer HERE, where the message keeps
    // it. The parser carries a Copy locator precisely so the ~93%
    // of frames that never reach a retention site pay no refcount.
    sip_msg.frame = pp.retained_frame_ref();
    // The QoS marking rides across the same boundary and for the
    // same reason: it is a fact about the packet, the parser never
    // sees a packet, and every consumer downstream sees only the
    // message. A `Copy` byte, so this costs nothing.
    sip_msg.dscp = pp.dscp;
    // Which source delivered it, across the same boundary and for
    // the same reason. In a mixed run this is the only thing that
    // makes a HEP-reported fact distinguishable from a
    // wire-observed one, and their DISAGREEMENT is the finding the
    // next item compares for (SRC1 stage 2). Per message, never
    // per run: a composite run has no run-level answer.
    sip_msg.input_origin = Some(pp.input_origin);
}

/// The SDP media links a message carries, learning any SDES keys in its SDP
/// on the way. Empty under `--no-dialog`, or when the message has no SDP or
/// no Call-ID.
#[inline]
fn sdp_links_for(
    sip_msg: &sip::SipMessage,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
) -> Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)> {
    sdp_links_read(sip_msg, opts, decrypt).0
}

/// [`sdp_links_for`], and the message's SDP as it was parsed for them, for
/// the dialog store to take: [`sip::sdp::SdpRead::Unread`] under
/// `--no-dialog`, where it is not parsed.
#[inline]
fn sdp_links_read(
    sip_msg: &sip::SipMessage,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
) -> (
    Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)>,
    sip::sdp::SdpRead,
) {
    if opts.no_dialog {
        return (Vec::new(), sip::sdp::SdpRead::Unread);
    }
    let Some(sdp) = sip_msg.sdp() else {
        return (Vec::new(), sip::sdp::SdpRead::Read(None));
    };
    let links = sdp_links_in_sdp(sip_msg, &sdp, decrypt);
    (links, sip::sdp::SdpRead::Read(Some(Box::new(sdp))))
}

/// The links `sdp`, the SDP of `sip_msg`, carries, learning its SDES keys.
#[inline]
fn sdp_links_in_sdp(
    sip_msg: &sip::SipMessage,
    sdp: &sip::sdp::SdpSession,
    decrypt: &mut MediaDecrypt<'_>,
) -> Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)> {
    // `decrypt` is only consumed by the `tls`-gated media-decryption paths.
    #[cfg(not(feature = "tls"))]
    let _ = &decrypt;

    let Some(call_id) = sip_msg.call_id() else {
        return Vec::new();
    };
    // SDP that is not an offer or an answer sets up no media, so the sockets
    // it names belong to no dialog through it. An OPTIONS 200 OK describes
    // capabilities; linking it bound a call's early media to the OPTIONS
    // dialog. The SDES keys below are still learned.
    let sdp_links = if sip_msg.sdp_sets_up_media() {
        extract_sdp_links(sdp, call_id)
    } else {
        Vec::new()
    };

    // Feed SDES `a=crypto` key material into the SRTP context
    // (mutates decrypt, not stores — so it belongs in
    // classification).
    #[cfg(feature = "tls")]
    if let Some(ctx) = decrypt.srtp.as_deref_mut() {
        learn_sdes_keys(ctx, sdp);
    }
    sdp_links
}

/// Add every SDES `a=crypto` key an SDP offers to the SRTP context. Keyed by
/// the media's effective address even when it is not a parseable IP
/// (hostname or absent), so key learning is never narrower than the SDP.
///
/// # Side effects
///
/// Counts the keys past `MAX_KEYS_PER_SDP`, which it leaves out.
#[cfg(feature = "tls")]
fn learn_sdes_keys(ctx: &mut crate::rtp::srtp::SrtpContext, sdp: &sip::sdp::SdpSession) {
    // Most SDP offers no key, and the clock is read only for one that does.
    if sdp.media.iter().all(|media| media.crypto.is_empty()) {
        return;
    }
    let now = std::time::Instant::now();
    let mut room = crate::rtp::srtp::MAX_KEYS_PER_SDP;
    for media in &sdp.media {
        if media.crypto.is_empty() {
            continue;
        }
        let addr = sip::sdp::effective_address(media, sdp);
        let added = ctx.add_sdes_at(
            addr.clone(),
            Some(media.port),
            &media.crypto,
            &mut room,
            now,
        );
        if added > 0 {
            tracing::info!(
                "SRTP: +{added} SDES key(s) from SDP for {}:{}",
                addr.as_deref().unwrap_or("?"),
                media.port
            );
        }
    }
}

/// Claim a packet that is control traffic and must never be read as media:
/// LLMNR, rtpengine's `ng` over HEP, and rtpproxy's control protocol on the
/// socket the operator named. `None` leaves the packet to the media checks.
#[inline]
fn claim_control(pp: &ParsedPacket, opts: &PipelineOptions) -> Option<PacketAction> {
    if let Some(action) = claim_llmnr(pp, opts) {
        return Some(action);
    }
    claim_relay_control(pp, opts)
}

/// The relay control half of [`claim_control`]: rtpengine's `ng` over HEP,
/// `ng` captured on its port, and rtpproxy's control socket. `None` when the
/// packet is none of them.
#[inline]
fn claim_relay_control(pp: &ParsedPacket, opts: &PipelineOptions) -> Option<PacketAction> {
    #[cfg(feature = "hep")]
    if let Some(action) = claim_rtpengine_ng(pp) {
        return Some(action);
    }
    if let Some(action) = claim_captured_ng(pp, opts) {
        return Some(action);
    }
    claim_rtpproxy(pp, opts)
}

/// What a `--cores` worker learns from a copy of a packet another worker
/// owns (see `crate::parallel`).
#[derive(Debug)]
pub enum CopyLearning {
    /// Nothing: the packet binds no media socket to a call.
    Nothing,
    /// The SDP links of a SIP message.
    Sdp(Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)>),
    /// The media a relay control message names, with its cookie and engine
    /// sighting removed: the packet's owner records those, once.
    Relay(RelayControlMessage),
}

/// What [`classify_packet`] would bind from `pp`, and nothing else: the SDP
/// links of a SIP message, or the media a relay control message names.
///
/// For a `--cores` worker reading a copy, as [`sdp_links_of`] is, now for the
/// relay control plane too. The rules are the classifier's own, in its
/// order: an OpenSIPS mapping event, then SIP on the port gate, then LLMNR,
/// then the relay arms. Run with the process-wide tallies off
/// (`crate::capture::untallied`): the owner counts the packet once.
///
/// One rule does change state: rtpproxy's command-reply pairing, which every
/// worker keeps for itself (`crate::relay::rtpproxy::with_worker_pairings`)
/// so that each pairs every control datagram, owned or copied, in read order.
#[cfg(feature = "native")]
pub fn copy_learning(pp: &ParsedPacket, opts: &PipelineOptions) -> CopyLearning {
    if opts.no_dialog || pp.hep.as_ref().is_some_and(|h| h.json_event) {
        return CopyLearning::Nothing;
    }
    crate::capture::untallied(|| {
        let (payload, transport): (bytes::Bytes, TransportProto) = match websocket_sip(pp) {
            Some(WebSocketSip::OnPort(payload)) => (payload.into(), TransportProto::Ws),
            Some(WebSocketSip::OffPort(_) | WebSocketSip::Oversized(_)) => {
                return CopyLearning::Nothing;
            }
            None => (pp.payload.clone(), pp.transport),
        };
        if sip_port_ok(pp, opts) && sip::parser::starts_sip_message(&payload) {
            return CopyLearning::Sdp(sdp_links_in(pp, opts, &payload, transport));
        }
        if pp.transport == TransportProto::Udp
            && crate::llmnr::is_llmnr_packet(&pp.payload, pp.src_port, pp.dst_port)
        {
            return CopyLearning::Nothing;
        }
        match claim_relay_control(pp, opts) {
            Some(PacketAction::RelayControl(message)) => CopyLearning::Relay(RelayControlMessage {
                control: None,
                engine_sighting: None,
                ..message
            }),
            _ => CopyLearning::Nothing,
        }
    })
}

/// rtpengine's `ng` control traffic captured on its way to or from an engine,
/// not a HEP copy: believed only on the `--rtpengine-control` port. `None`
/// when the packet is not `ng` on that port.
///
/// A request sent TO the port names the address it went to as the engine
/// the call is on ([`crate::rtpengine::engine_sighting_from_ng`]). That
/// address came from captured traffic and may be any host listening on the
/// port: it is reported, and asked only when the operator listed it
/// (`crate::relay::engines`). A reply FROM the port names no call (an `ng`
/// reply carries no `call-id`) and is claimed only so it is not read as
/// media.
#[inline]
fn claim_captured_ng(pp: &ParsedPacket, opts: &PipelineOptions) -> Option<PacketAction> {
    let port = opts.ng_control_port?;
    let to_engine = pp.dst_port == port;
    if pp.transport != TransportProto::Udp || !(to_engine || pp.src_port == port) {
        return None;
    }
    crate::rtpengine::ng::parse(&pp.payload).ok()?;
    let engine_sighting = if to_engine {
        crate::rtpengine::engine_sighting_from_ng(
            &pp.payload,
            None,
            crate::relay_vocab::EngineIdentity::ListenNg(std::net::SocketAddr::new(
                pp.dst_addr,
                pp.dst_port,
            )),
            None,
            pp.timestamp,
        )
    } else {
        None
    };
    Some(PacketAction::RelayControl(RelayControlMessage {
        sdp_links: Vec::new(),
        relay_links: Vec::new(),
        implementation: crate::relay::RelayImplementation::Rtpengine,
        delivery: crate::relay::ControlDelivery::BareDatagram,
        control: None,
        engine_sighting: engine_sighting.map(Box::new),
    }))
}

/// LLMNR, claimed on sight and BEFORE any media check.
///
/// The packet is recorded in the LLMNR store and consumed; `None` when it is
/// not LLMNR.
#[inline]
fn claim_llmnr(pp: &ParsedPacket, opts: &PipelineOptions) -> Option<PacketAction> {
    // LLMNR is NOT a VoIP protocol and sipnab is NOT a general dissector. It is
    // claimed here for one reason: a Windows name lookup is a DNS-format
    // message whose first two bytes are a random transaction ID, and one ID in
    // four carries `0b10` in the top two bits — the RTP version. The rest of
    // the strict RTP pre-filter (12+ bytes, a payload type outside the RTCP
    // range) a 23-byte query passes trivially. That is not hypothetical: two
    // such queries became two phantom RTP streams, SSRC 0x00000000, two packets
    // each, in a real capture. The same collision is documented below for DNS
    // from port 53, and that guard only covers ports under 1024 — LLMNR sits at
    // 5355. Claiming the packet here removes the whole class by construction
    // rather than by tuning a heuristic.
    //
    // Ahead of the `no_rtp` guard on purpose, so `--no-rtp` (which opts out of
    // MEDIA analysis) does not also empty the host roster below.
    //
    // The CONTENTS are kept for a reason unrelated to any call: a query names a
    // machine looking for a hostname and a response names the machine that owns
    // one, so the messages are the segment's host roster — and LLMNR being
    // enabled at all is the exposure the Responder tool abuses to harvest NTLM
    // credentials. It feeds nothing in the media path or in call diagnosis, and
    // it must never start to.
    if pp.transport != TransportProto::Udp
        || !crate::llmnr::is_llmnr_packet(&pp.payload, pp.src_port, pp.dst_port)
    {
        return None;
    }
    match crate::llmnr::parser::parse_llmnr(&pp.payload) {
        Ok(msg) => crate::llmnr::store::record_llmnr(&msg, pp.src_addr, pp.timestamp),
        Err(e) => {
            if !opts.quiet_bad_parse {
                tracing::debug!("LLMNR parse error: {e}");
            }
        }
    }
    // Consumed either way: a datagram on the LLMNR port whose header passed
    // the structural checks is LLMNR, and a later parse failure makes it
    // MALFORMED LLMNR, not media.
    Some(PacketAction::None)
}

/// rtpengine's `ng` control plane, mirrored over HEP and observed HERE
/// rather than delivered to our own listener (RE6). `None` when the packet
/// is not `ng` over HEP.
#[cfg(feature = "hep")]
#[inline]
fn claim_rtpengine_ng(pp: &ParsedPacket) -> Option<PacketAction> {
    // On a standalone media relay this is the only thing that names a call.
    // Without it every stream on the box is an orphan: the relay carries no
    // SIP, so a capture there is media with nothing to attribute it to.
    //
    // Claimed off the wire on purpose. rtpengine takes exactly ONE Homer
    // destination — `--homer` is a single string, not a repeatable option —
    // so pointing it at sipnab would TAKE IT AWAY from the collector it is
    // already feeding. Reading the copy it already sends needs no
    // configuration change anywhere and leaves that pipeline untouched.
    //
    // Scoped to `ng` and nothing else. HEP carrying SIP or RTP is left to fall
    // through exactly as before, because claiming those here would change what
    // every existing capture containing HEP reports, which is a much larger
    // decision than this requirement asked for.
    //
    // Ahead of the RTP pre-filter for the same reason LLMNR is: whatever else
    // happens, these bytes must not be read as media.
    //
    // TWO arms, because there are two ways `ng` reaches sipnab and they arrive
    // in different shapes.
    if pp.transport != TransportProto::Udp {
        return None;
    }

    // This first arm is the DELIVERED one: `--hep-listen`, where sipnab is the
    // collector rtpengine exports to. The listener strips the wrapper before
    // the parser runs, so the payload here is the bare `ng` body and there is
    // no HEP header left for the second arm to find. What the wrapper said
    // travels in `pp.hep` instead — and the correlation id it carries is the
    // ONLY thing naming the call on a reply, whose body has no `call-id` at
    // all.
    //
    // This arm decoded nothing at all before 0.5.125 while the documentation
    // offered the method, and the cost of that landed on the operator rather
    // than here: rtpengine takes exactly one `--homer` destination, so anybody
    // following the page gave up their Homer collector and received no relay
    // visibility in exchange.
    //
    // A wrapper `--hep-parse` unwrapped off the wire arrives here too, since
    // the unwrap records what the wrapper said. It was sniffed, not
    // delivered, so it passes the sniffed arm's port gate first.
    //
    // The delivery recorded is what decides the trust a reader is shown
    // (DEF29): only a message the listener delivered is `Encapsulated`, and
    // takes the posture `--hep-auth-mode` configured. An unwrapped sniffed
    // wrapper reached no listener, so it is a `BareDatagram`, as the second
    // arm's are.
    if let Some(hep) = &pp.hep
        && crate::rtpengine::is_ng_over_hep(hep.protocol, &pp.payload)
    {
        let delivery = if hep.sniffed_on_port.is_none() {
            crate::relay::ControlDelivery::Encapsulated
        } else {
            crate::relay::ControlDelivery::BareDatagram
        };
        if let Some(port) = hep.sniffed_on_port
            && !crate::rtpengine::sniffed_mirror_port_believed(port)
        {
            return Some(rtpengine_ng_action(Vec::new(), delivery, None));
        }
        let sdp_links =
            crate::rtpengine::sdp_links_from_ng(&pp.payload, hep.correlation_id.as_deref());
        // The capture id is the engine's `homer-id`, and the destination chunk
        // is its `listen-ng` as it bound it: what this copy says of where the
        // request went. A copy with no capture id names no engine.
        let engine_sighting = hep.capture_id.and_then(|id| {
            crate::rtpengine::engine_sighting_from_ng(
                &pp.payload,
                hep.correlation_id.as_deref(),
                crate::relay_vocab::EngineIdentity::HomerId(id),
                Some(std::net::SocketAddr::new(pp.dst_addr, pp.dst_port)),
                pp.timestamp,
            )
        });
        return Some(rtpengine_ng_action(sdp_links, delivery, engine_sighting));
    }

    // The second arm is the SNIFFED one: a HEP datagram read off the wire,
    // wrapper intact, on its way to somebody else's collector.
    //
    // GATED, unlike the delivered arm above. The delivered arm reaches a
    // socket an operator bound and can put behind `--hep-allow` and
    // `--hep-auth`; this one reads whatever is on the segment. Nothing
    // authenticates it, the Call-ID comes verbatim out of the correlation-id
    // chunk, and the media address comes out of the SDP, so what this arm
    // reads counts only when it is addressed to a HEP mirror port. A copy on
    // any other port asserts nothing. `sniffed_ng_sdp_links` holds
    // the gate, and `docs/rtpengine.md` says plainly what a sniffed assertion is
    // and is not worth.
    //
    // Consumed either way. A datagram that parsed as HEP and decoded as
    // `ng` is control traffic; that it named no endpoint this time (a
    // `delete`, a `ping`, a reply to one, or a refusal by the port gate)
    // is not a reason to reconsider it as media.
    crate::rtpengine::sniffed_ng(pp.dst_port, &pp.payload, pp.timestamp).map(|ng| {
        rtpengine_ng_action(
            ng.sdp_links,
            crate::relay::ControlDelivery::BareDatagram,
            ng.engine_sighting,
        )
    })
}

/// The relay-control action for one `ng` message over HEP, delivered or
/// sniffed.
///
/// `delivery` is `Encapsulated` only for a message the `--hep-listen` socket
/// delivered; everything read off the wire is a `BareDatagram`.
#[cfg(feature = "hep")]
#[inline]
fn rtpengine_ng_action(
    sdp_links: Vec<(std::net::IpAddr, u16, String, sip::sdp::SdpMedia)>,
    delivery: crate::relay::ControlDelivery,
    engine_sighting: Option<(String, crate::relay_vocab::EngineSighting)>,
) -> PacketAction {
    PacketAction::RelayControl(RelayControlMessage {
        sdp_links,
        relay_links: Vec::new(),
        // The decoder names its own relay.
        implementation: crate::relay::RelayImplementation::Rtpengine,
        delivery,
        control: None,
        engine_sighting: engine_sighting.map(Box::new),
    })
}

/// rtpproxy's control plane, on the one socket the operator named. Believed
/// there and nowhere else: its datagrams carry no credential, so a socket
/// the operator did not name, 22222 included, is not believed. `None` when
/// the packet is not rtpproxy control on that socket.
#[inline]
fn claim_rtpproxy(pp: &ParsedPacket, opts: &PipelineOptions) -> Option<PacketAction> {
    if pp.transport != TransportProto::Udp {
        return None;
    }
    let control = opts.rtpproxy_control?;
    let (named, cookie) = crate::relay::rtpproxy::observe_on(
        control,
        std::net::SocketAddr::new(pp.src_addr, pp.src_port),
        std::net::SocketAddr::new(pp.dst_addr, pp.dst_port),
        &pp.payload,
    )?;
    Some(PacketAction::RelayControl(RelayControlMessage {
        sdp_links: Vec::new(),
        relay_links: named.into_iter().collect(),
        implementation: crate::relay::RelayImplementation::Rtpproxy,
        delivery: crate::relay::ControlDelivery::BareDatagram,
        control: Some(Box::new(cookie)),
        engine_sighting: None,
    }))
}

/// Classify a UDP packet that is neither SIP nor control traffic: DTLS key
/// material, TURN-relayed media, STUN, RTCP or RTP.
#[inline]
fn classify_media(
    pp: &ParsedPacket,
    rtp_heuristic: &mut rtp::heuristic::RtpHeuristic,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
    carriage: Carriage,
) -> PacketAction {
    // DTLS-SRTP: recover SRTP keys from DTLS handshakes and hand them to the
    // SRTP context. DTLS packets are not RTP, so consume and stop.
    #[cfg(feature = "tls")]
    if crate::capture::dtls::is_dtls(&pp.payload) {
        learn_dtls_keys(pp, decrypt);
        return PacketAction::None;
    }

    // TURN ChannelData: the media is four bytes in, behind a channel number
    // and a length. Unwrap and classify what is inside, or a call whose audio
    // went through a relay reports as a call with NO MEDIA — the same finding
    // sipnab gives for a call that genuinely carried nothing, which are
    // opposite conclusions rendered identically (backlog NAT4).
    //
    // One level only. A relay puts a client's application data in a frame, and
    // no TURN client sends a frame as that data. So a frame inside a frame is
    // left as data, and the work for one datagram does not grow with what is
    // nested in it.
    if let Some(inner) =
        crate::stun::channel_data_payload_on_port(&pp.payload, pp.src_port, pp.dst_port)
    {
        if carriage == Carriage::Relayed {
            crate::capture::input_limits::InputLimit::NestedChannelData.note(1);
            return PacketAction::None;
        }
        // Recorded before the recursion, and only against an allocation that
        // was actually granted: relayed media IS the traffic that kept flowing
        // past an allocation's expiry, and an activity clock that only ever
        // advanced on signaling could never show a relay torn down mid-call
        // (see `TurnAllocation::expired_before_last_activity`). The call is
        // guarded by a relaxed atomic inside, so a capture that never touched
        // a relay pays a load and no lock.
        // The WHOLE frame, not the unwrapped payload: the channel number is in
        // the header and the SSRC is inside the payload, and those two
        // together are what attribute the stream this recursion is about to
        // create back to the allocation that carried it.
        crate::stun::note_channel_data(
            std::net::SocketAddr::new(pp.src_addr, pp.src_port),
            std::net::SocketAddr::new(pp.dst_addr, pp.dst_port),
            &pp.payload,
            pp.timestamp,
        );
        let mut unwrapped = pp.clone();
        unwrapped.payload = bytes::Bytes::copy_from_slice(inner);
        return classify_carried(&unwrapped, rtp_heuristic, opts, decrypt, Carriage::Relayed)
            .action;
    }

    // STUN: the endpoint asking the network who it is. Checked BEFORE RTP/RTCP
    // because ICE multiplexes STUN and media on one port, and `stun::parse`
    // rejects RTP outright (RTP's version bits are 0b10; STUN's top two bits
    // are always zero), so this cannot swallow media.
    //
    // Consumed and stopped: a STUN message is not SIP and not media, and
    // letting it fall through made a capture of nothing but failed NAT
    // discovery report as "no SIP traffic found".
    if let Some(stun_msg) = crate::stun::parse(&pp.payload) {
        crate::stun::note_message(
            &stun_msg,
            std::net::SocketAddr::new(pp.src_addr, pp.src_port),
            std::net::SocketAddr::new(pp.dst_addr, pp.dst_port),
            pp.timestamp,
        );
        return PacketAction::None;
    }

    classify_rtp(pp, rtp_heuristic, decrypt)
}

/// Hand the SRTP keys a DTLS handshake packet yields to the SRTP context.
#[cfg(feature = "tls")]
#[inline]
fn learn_dtls_keys(pp: &ParsedPacket, decrypt: &mut MediaDecrypt<'_>) {
    let keys = decrypt
        .dtls
        .as_deref_mut()
        .map(|ext| ext.process_dtls(&pp.payload))
        .unwrap_or_default();
    if !keys.is_empty()
        && let Some(ctx) = decrypt.srtp.as_deref_mut()
    {
        ctx.add_keys(keys);
    }
}

/// RTCP, then RTP by its header, then RTP by the consecutive-packet
/// heuristic; the `None` action when the packet is none of them.
#[inline]
fn classify_rtp(
    pp: &ParsedPacket,
    rtp_heuristic: &mut rtp::heuristic::RtpHeuristic,
    decrypt: &mut MediaDecrypt<'_>,
) -> PacketAction {
    // `decrypt` is only consumed by the `tls`-gated media-decryption paths.
    #[cfg(not(feature = "tls"))]
    let _ = &decrypt;

    if is_rtcp_packet(&pp.payload, pp.dst_port) {
        let rtcp_packets = rtp::rtcp::parse_rtcp(&pp.payload);
        if rtcp_packets.is_empty() {
            return PacketAction::None;
        }
        return PacketAction::Rtcp(rtcp_packets);
    }

    // `is_rtp_packet` looks at the payload only: 12+ bytes, version bits `10`,
    // payload type outside the RTCP range. That admits about a quarter of
    // arbitrary bytes on the version check alone, so on a well-known service
    // port it is not enough on its own — a DNS response from `1.1.1.1:53`
    // supplied the pattern from its transaction ID and became a one-packet
    // stream with SSRC `0x00000000`. Four such streams appeared in a
    // 1217-stream corpus of real traffic.
    //
    // Below 1024 the payload therefore has to be corroborated by the strict
    // heuristic (even destination port, three consecutive packets agreeing on
    // SSRC, payload type and sequence), which no single stray packet survives.
    // Real media is untouched: RFC 3550 §11 places RTP in the dynamic range,
    // and nothing legitimately carries it on a system port.
    let on_system_port = pp.src_port < 1024 || pp.dst_port < 1024;
    if !on_system_port
        && rtp::is_rtp_packet(&pp.payload)
        && let Ok(rtp_hdr) = rtp::parser::parse_rtp_header(&pp.payload)
    {
        // SRTP: substitute a decrypted payload when a key authenticates it.
        #[cfg(feature = "tls")]
        let decrypted_payload = decrypt
            .srtp
            .as_deref_mut()
            .and_then(|ctx| {
                let ends = [
                    std::net::SocketAddr::new(pp.src_addr, pp.src_port),
                    std::net::SocketAddr::new(pp.dst_addr, pp.dst_port),
                ];
                ctx.decrypt(&pp.payload, rtp_hdr.payload_offset, ends)
            })
            .map(bytes::Bytes::from);
        #[cfg(not(feature = "tls"))]
        let decrypted_payload = None;
        return PacketAction::Rtp {
            hdr: rtp_hdr,
            decrypted_payload,
            via_heuristic: false,
        };
    }

    if let Some(rtp_hdr) = rtp_heuristic.check(pp) {
        return PacketAction::Rtp {
            hdr: rtp_hdr,
            decrypted_payload: None,
            via_heuristic: true,
        };
    }

    PacketAction::None
}

/// Route one parsed packet into the dialog / stream stores (live/TUI path).
///
/// Classifies via `classify_packet` (lock-free), then applies the result
/// with brief per-store write locks — each store is locked once and released,
/// never both at once, to minimize contention with the TUI render thread.
///
/// `decrypt` carries optional SRTP/DTLS-SRTP key state; when present, SRTP
/// payloads are authenticated and decrypted before media analysis, SDES keys
/// are learned from SDP, and DTLS handshakes feed the SRTP key store.
pub fn process_packet(
    pp: &ParsedPacket,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    rtp_heuristic: &mut rtp::heuristic::RtpHeuristic,
    opts: &PipelineOptions,
    decrypt: &mut MediaDecrypt<'_>,
    relay_orphans: Option<&crate::relay::reconcile::OrphanSink>,
) {
    let ClassifiedPacket { action, sdp } = classify_packet_read(pp, rtp_heuristic, opts, decrypt);
    match action {
        PacketAction::None => {}
        PacketAction::Sip { msg, sdp_links } => {
            // Classification returns Sip even with no_dialog (batch needs the
            // message); the live path simply drops untracked messages.
            if opts.no_dialog {
                return;
            }
            // Quick write to dialog store, then release. The SDP the links
            // were read from goes with the message, so it is parsed once.
            let reused = dialog_store.write().process_message_of_call(*msg, &sdp);
            // Link SDP media endpoints to RTP streams (separate lock).
            if !sdp_links.is_empty() {
                let mut ss = stream_store.write();
                // The endpoint remembers WHICH source advertised it and WHEN,
                // because both decide what a stream created later may claim
                // from it: a binding across sources is a weaker tie and must
                // say so, and an offer stale enough to belong to a previous
                // call on the same socket must claim nothing (F3).
                let provenance = crate::rtp::stream_store::SdpProvenance::observed(
                    pp.input_origin,
                    pp.timestamp,
                );
                link_sdp(&mut ss, reused.as_deref(), &sdp_links, provenance);
            }
        }
        PacketAction::ThMapping(event) => {
            // Same gate as the SIP arm: a mapping is call association.
            if opts.no_dialog {
                return;
            }
            dialog_store.write().apply_th_mapping(event, pp.timestamp);
        }
        PacketAction::RelayControl(message) => {
            // Same gate the SIP arm uses: `--no-dialog` opts out of call
            // association, and a relay-derived association is still one.
            if opts.no_dialog {
                return;
            }
            if message.carries_anything() {
                // One lock at a time: the dialog store's, then the stream
                // store's.
                apply_engine_sighting(&mut dialog_store.write(), &message, pp.frame);
                apply_relay_control(
                    &mut stream_store.write(),
                    &message,
                    pp.input_origin,
                    pp.timestamp,
                );
            }
        }
        PacketAction::Rtcp(rtcp_packets) => {
            #[cfg(feature = "tls")]
            if let Some(x) = decrypt.export.as_deref_mut() {
                x.rtcp_seen(std::net::SocketAddr::new(pp.src_addr, pp.src_port));
            }
            stream_store
                .write()
                .process_rtcp(&rtcp_packets, pp.timestamp, pp.frame);
        }
        PacketAction::Rtp {
            hdr,
            decrypted_payload,
            via_heuristic: _,
        } => {
            let mut ss = stream_store.write();
            match decrypted_payload {
                Some(payload) => {
                    #[cfg(feature = "tls")]
                    if let Some(x) = decrypt.export.as_deref_mut() {
                        x.srtp_decrypted(&payload);
                    }
                    let mut d = pp.clone();
                    d.payload = payload;
                    ss.process_decrypted_rtp(&d, &hdr, d.timestamp);
                }
                None => {
                    ss.process_rtp(pp, &hdr, pp.timestamp);
                }
            }
            // RE4's second trigger. Drained under the write lock this branch
            // already holds -- a second acquisition per packet would be a
            // contention cost paid on every RTP packet to serve a feature
            // almost no run enables.
            let orphans = if relay_orphans.is_some() {
                ss.drain_new_orphan_sockets()
            } else {
                Vec::new()
            };
            // Released BEFORE offering. The reconciler takes this same lock to
            // apply what it learns, and the capture path must not be the one
            // holding it while handing work to the thread that wants it.
            drop(ss);
            if let Some(sink) = relay_orphans {
                for (address, port) in orphans {
                    sink.offer(address, port);
                }
            }
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(all(test, feature = "native"))]
mod contained_sip_tests {
    //! A SIP message whose parse panics is dropped
    //! like one that does not parse, and the run goes on.

    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The panic comes from the parse handed in, because no real message is
    /// known to make the parser panic.
    #[test]
    fn a_sip_message_whose_parse_panics_is_dropped() -> Result<(), TestError> {
        let before = crate::crash::contained_panics();
        let got = contained_sip_action(|| -> ClassifiedPacket { panic!("hostile sip probe") });
        assert!(
            matches!(got.action, PacketAction::None),
            "a panicking parse is the None action"
        );
        assert!(
            matches!(got.sdp, crate::sip::sdp::SdpRead::Unread),
            "and hands on no SDP: {:?}",
            got.sdp
        );
        assert!(
            crate::crash::contained_panics() > before,
            "the panic is counted"
        );
        Ok(())
    }
}

// The `--quiet-bad-parse` diagnostic gate is verified by capturing tracing
// output, which needs `tracing-subscriber` (only compiled under `native`).
#[cfg(all(test, feature = "native"))]
mod quiet_bad_parse_tests {
    //! Tests that `--quiet-bad-parse` gates only the parse-error diagnostic and
    //! never changes how a packet classifies.

    use super::*;
    use crate::capture::parse::{ParsedPacket, TransportProto};
    use chrono::Utc;
    use proptest::strategy::Strategy as _;
    use std::net::{IpAddr, Ipv4Addr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Run `f` with a thread-local DEBUG subscriber and return captured output.
    fn capture_logs(f: impl FnOnce()) -> String {
        crate::test_utils::capture_logs(tracing::Level::DEBUG, f)
    }

    /// Build a UDP `ParsedPacket` from 10.0.0.1:5060 → 10.0.0.2:5060 carrying
    /// `payload`, for driving `classify_packet` without a real capture.
    fn packet(payload: &[u8]) -> ParsedPacket {
        ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: Utc::now(),
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
            payload: payload.to_vec().into(),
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

    /// `-E` reads every UDP datagram as a possible HEP wrapper; one that cannot
    /// be HEP is turned away before an error value (a heap allocation and a
    /// backtrace capture) is built for it.
    #[cfg(feature = "hep")]
    #[test]
    fn hep_parse_turns_away_a_datagram_that_is_not_hep_without_allocating() {
        for (what, bytes) in [
            (
                "RTP",
                &[0x80u8, 0x00, 0x12, 0x34, 0, 0, 0, 0, 1, 2, 3, 4][..],
            ),
            ("SIP", &b"OPTIONS sip:x SIP/2.0\r\n\r\n"[..]),
            ("empty", &[][..]),
            ("\"HEP\" alone", &b"HEP"[..]),
        ] {
            let pp = packet(bytes);
            let (allocations, got) =
                crate::test_alloc::allocations_during(|| unwrap_hep(&pp).is_none());
            assert!(got, "{what}: not read as HEP");
            assert_eq!(allocations, 0, "{what}: turned away without allocating");
        }
    }

    /// `-E` stamps an unwrapped message with the time inside the HEP packet,
    /// as `-L` does (`hep_to_packet`). It kept the time the wrapper was
    /// sniffed, so a HEP feed sniffed on `lo` on 2026-10-07 showed a 60 s
    /// call as seven messages in the same millisecond, and every duration,
    /// setup delay and ladder offset came from the sniffer's clock.
    #[cfg(feature = "hep")]
    #[test]
    fn hep_parse_keeps_the_time_the_hep_packet_carries() -> Result<(), TestError> {
        use crate::capture::hep::{HepEndpoint, HepProtocol, build_hep_v3};
        use chrono::TimeZone as _;

        let carried = Utc
            .with_ymd_and_hms(2023, 11, 14, 22, 13, 20)
            .single()
            .ok_or("fixture time")?;
        let ep = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        let hep = build_hep_v3(
            &ep,
            carried,
            HepProtocol::Sip,
            0,
            None,
            b"OPTIONS sip:x SIP/2.0\r\n\r\n",
        );
        let wrapper = packet(&hep);
        assert_ne!(
            wrapper.timestamp, carried,
            "the fixture must tell the two times apart"
        );
        let inner = unwrap_hep(&wrapper).ok_or("not read as HEP")??;
        assert_eq!(inner.timestamp, carried);
        assert_eq!(inner.src_addr, ep.src_addr);
        Ok(())
    }

    /// `-E` keeps the time the wrapper was sniffed for a HEP v3 packet that
    /// carries no `TS_SEC`/`TS_USEC` chunks (HEP-TS2). The parser defaulted
    /// the missing seconds to 0, so the message was timed 1970-01-01.
    #[cfg(feature = "hep")]
    #[test]
    fn hep_parse_keeps_the_sniff_time_when_the_hep_packet_carries_none() -> Result<(), TestError> {
        use crate::capture::hep::{HepEndpoint, HepProtocol, build_hep_v3, hep3_without_time};
        use chrono::TimeZone as _;

        let carried = Utc
            .with_ymd_and_hms(2023, 11, 14, 22, 13, 20)
            .single()
            .ok_or("fixture time")?;
        let ep = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        let timed = build_hep_v3(
            &ep,
            carried,
            HepProtocol::Sip,
            0,
            None,
            b"OPTIONS sip:x SIP/2.0\r\n\r\n",
        );
        let mut wrapper = packet(&hep3_without_time(&timed)?);
        // A sniff time distinct from both the carried time and the clock.
        wrapper.timestamp = Utc
            .with_ymd_and_hms(2020, 2, 3, 4, 5, 6)
            .single()
            .ok_or("sniff time")?;
        let inner = unwrap_hep(&wrapper).ok_or("not read as HEP")??;
        assert_eq!(
            inner.timestamp, wrapper.timestamp,
            "no time in the HEP packet: the sniffed time stands"
        );
        assert_eq!(inner.src_addr, ep.src_addr);
        Ok(())
    }

    /// A reference-layout HEP v1 or v2 datagram carrying an OPTIONS from
    /// 192.0.2.1:5060 to 198.51.100.2:5080 over `ip_protocol`.
    #[cfg(feature = "hep")]
    fn hep12_options(
        version: u8,
        ip_protocol: u8,
        time: Option<crate::capture::hep::ReferenceHepTime>,
    ) -> Result<Vec<u8>, TestError> {
        Ok(crate::capture::hep::reference_hep12_datagram(
            &crate::capture::hep::ReferenceHep12 {
                version,
                src: "192.0.2.1:5060".parse()?,
                dst: "198.51.100.2:5080".parse()?,
                ip_protocol,
                time,
                payload: b"OPTIONS sip:x SIP/2.0\r\n\r\n",
            },
        )?)
    }

    /// `-E` keeps the sniffed time for a HEP v1 packet, whose header has no
    /// time field. It used the time the packet was unwrapped instead, which
    /// for a capture file read later is the time of the read.
    #[cfg(feature = "hep")]
    #[test]
    fn hep_parse_keeps_the_sniff_time_for_hep_v1() -> Result<(), TestError> {
        let mut wrapper = packet(&hep12_options(1, 17, None)?);
        // A sniff time in the past, so the clock at unwrap cannot match it.
        wrapper.timestamp = chrono::TimeZone::with_ymd_and_hms(&Utc, 2020, 2, 3, 4, 5, 6)
            .single()
            .ok_or("sniff time")?;
        let inner = unwrap_hep(&wrapper).ok_or("not read as HEP")??;
        assert_eq!(inner.timestamp, wrapper.timestamp);
        assert_eq!(inner.src_addr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(inner.dst_addr, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
        Ok(())
    }

    /// `-E` takes the time a HEP v2 packet's time header carries, as it
    /// takes a v3 packet's `TS_SEC`/`TS_USEC`, and the transport from the
    /// header's IP protocol byte.
    #[cfg(feature = "hep")]
    #[test]
    fn hep_parse_takes_the_time_a_hep_v2_packet_carries() -> Result<(), TestError> {
        let time = crate::capture::hep::ReferenceHepTime {
            tv_sec: 1_700_000_000,
            tv_usec: 250_000,
            captid: 7,
        };
        let mut wrapper = packet(&hep12_options(2, 6, Some(time))?);
        wrapper.timestamp = chrono::TimeZone::with_ymd_and_hms(&Utc, 2020, 2, 3, 4, 5, 6)
            .single()
            .ok_or("sniff time")?;
        let inner = unwrap_hep(&wrapper).ok_or("not read as HEP")??;
        let carried = chrono::TimeZone::timestamp_opt(&Utc, 1_700_000_000, 250_000_000)
            .single()
            .ok_or("carried time")?;
        assert_eq!(inner.timestamp, carried);
        assert_eq!(inner.src_addr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(inner.dst_addr, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
        assert_eq!((inner.src_port, inner.dst_port), (5060, 5080));
        assert_eq!(inner.transport, TransportProto::Tcp);
        assert_eq!(&inner.payload[..], b"OPTIONS sip:x SIP/2.0\r\n\r\n");
        Ok(())
    }

    /// A cleartext AMI login on TCP, which is what the wire really carries.
    ///
    /// TCP because AMI is a TCP line protocol, and the recorder is deliberately
    /// only on the TCP arm: a UDP payload that happens to start with these
    /// bytes is not a manager interface.
    fn ami_login_packet() -> ParsedPacket {
        let mut p = packet(b"Action: login\r\nUsername: admin\r\nSecret: hunter2\r\n\r\n");
        p.transport = TransportProto::Tcp;
        p.ip_protocol = 6;
        p.dst_port = 5038;
        p
    }

    /// The packet path really records AMI, on traffic that never becomes SIP.
    ///
    /// The wiring test. `security::ami` covers the matcher; this proves the
    /// hook is on the path the traffic actually takes — the branch where a
    /// payload has already failed the SIP check, which is where AMI has always
    /// been and where nothing was looking.
    #[test]
    fn a_cleartext_ami_login_is_recorded_from_the_packet_path() -> Result<(), TestError> {
        crate::security::ami::reset_for_test();
        let before = crate::security::ami::findings().len();
        assert_eq!(before, 0, "the recorder starts clean");

        let pp = ami_login_packet();
        let mut heur = rtp::heuristic::RtpHeuristic::new();
        let opts = PipelineOptions::default();
        let mut decrypt = MediaDecrypt::default();
        let _ = classify_packet(&pp, &mut heur, &opts, &mut decrypt);

        let found = crate::security::ami::findings();
        assert_eq!(found.len(), 1, "the login was recorded: {found:?}");
        assert_eq!(found[0].dst_port, 5038);
        // The secret must not survive the journey.
        let rendered = serde_json::to_string(&found).map_err(|e| format!("serializes: {e:?}"))?;
        assert!(
            !rendered.contains("hunter2"),
            "the secret reached a finding: {rendered}"
        );
        crate::security::ami::reset_for_test();
        Ok(())
    }

    /// A SIP message carries what only the packet knew: the source that
    /// delivered it and its QoS marking.
    #[test]
    fn a_classified_sip_message_carries_its_packets_origin_and_marking() -> Result<(), TestError> {
        let mut pp = valid_invite();
        pp.input_origin = crate::capture::parse::InputOrigin::Hep;
        pp.dscp = Some(46);
        let mut heur = rtp::heuristic::RtpHeuristic::new();
        let opts = PipelineOptions::default();
        let mut decrypt = MediaDecrypt::default();
        let PacketAction::Sip { msg, .. } = classify_packet(&pp, &mut heur, &opts, &mut decrypt)
        else {
            return Err("a valid INVITE classifies as SIP".into());
        };
        assert_eq!(
            msg.input_origin,
            Some(crate::capture::parse::InputOrigin::Hep)
        );
        assert_eq!(msg.dscp, Some(46));
        Ok(())
    }

    /// `is_sip_message()` accepts the `SIP/2.0 ` response prefix, but the
    /// status token `XYZ` is not numeric, so `parse_sip_bytes()` errors — this
    /// is exactly the bad-parse path `--quiet-bad-parse` controls.
    fn malformed_sip() -> ParsedPacket {
        packet(b"SIP/2.0 XYZ Bad Status\r\n\r\n")
    }

    /// A well-formed INVITE packet that parses successfully.
    fn valid_invite() -> ParsedPacket {
        packet(
            b"INVITE sip:bob@example.com SIP/2.0\r\n\
              Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKq1\r\n\
              From: <sip:alice@example.com>;tag=q1\r\n\
              To: <sip:bob@example.com>\r\n\
              Call-ID: quiet-parse@test\r\n\
              CSeq: 1 INVITE\r\n\
              Content-Length: 0\r\n\r\n",
        )
    }

    /// Classify `pp` with default heuristic/decrypt state (test wrapper).
    fn classify(pp: &ParsedPacket, opts: &PipelineOptions) -> PacketAction {
        let mut heur = crate::rtp::heuristic::RtpHeuristic::new();
        let mut decrypt = MediaDecrypt::default();
        classify_packet(pp, &mut heur, opts, &mut decrypt)
    }

    /// A Windows LLMNR query must never be classified as media.
    ///
    /// This is the whole reason sipnab decodes a protocol that has nothing to
    /// do with VoIP. The query's first two bytes are a random transaction ID,
    /// and `0x80` is also the RTP version-2 bit pattern; the rest of the strict
    /// RTP pre-filter a 23-byte query passes trivially. Two such queries became
    /// two phantom RTP streams, SSRC `0x00000000`, in a real capture. The DNS
    /// guard elsewhere in this file only covers ports below 1024, and LLMNR
    /// sits at 5355.
    ///
    /// Asserts the classifier's ACTION rather than the parser's opinion: a
    /// correct `is_llmnr_packet` proves nothing if the branch runs after the
    /// media checks.
    #[test]
    #[serial_test::serial(llmnr_store)]
    fn an_llmnr_query_is_claimed_before_any_media_check() -> Result<(), TestError> {
        crate::llmnr::store::reset_llmnr();
        // The byte-exact query from the capture that motivated the module,
        // transaction ID 0x8006 — the ID that collided with the RTP version.
        let query: &[u8] = &[
            0x80, 0x06, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, b'G',
            b'H', b'S', b'0', b'8', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert_eq!(query[0] >> 6, 2, "the ID really does carry RTP's version");

        let mut pp = packet(query);
        pp.src_port = 55000;
        pp.dst_port = 5355;
        let action = classify(&pp, &PipelineOptions::default());
        assert!(
            matches!(action, PacketAction::None),
            "LLMNR must be consumed, not turned into a stream"
        );

        // And the contents are kept: the roster is the only reason to decode
        // anything past the port check.
        let report = crate::llmnr::store::llmnr_report();
        assert_eq!(report.packets, 1);
        assert!(
            report.hosts.iter().any(|h| h
                .names_queried
                .iter()
                .any(|n| n.eq_ignore_ascii_case("GHS08"))),
            "the queried name belongs in the roster: {report:?}"
        );
        crate::llmnr::store::reset_llmnr();
        Ok(())
    }

    /// A datagram full of ChannelData frames inside each other is unwrapped
    /// once, refused at the second frame and counted, on the 2 MiB stack a test
    /// thread gets.
    #[test]
    fn nested_channel_data_does_not_recurse() -> Result<(), TestError> {
        use crate::capture::input_limits::InputLimit;

        // The largest payload a UDP datagram over IPv4 carries.
        let mut nested = vec![0u8; 65_507];
        let whole = nested.len();
        let mut at = 0;
        while at + 4 < whole {
            nested[at..at + 2].copy_from_slice(&[0x40, 0x01]);
            let inner = u16::try_from(whole - at - 4)?;
            nested[at + 2..at + 4].copy_from_slice(&inner.to_be_bytes());
            at += 4;
        }
        let mut datagram = packet(&nested);
        datagram.src_port = 40000;
        datagram.dst_port = 40002;

        let mut action = None;
        let refused = InputLimit::NestedChannelData.counted_during(|| {
            action = Some(classify(&datagram, &PipelineOptions::default()));
        });
        assert!(
            matches!(action, Some(PacketAction::None)),
            "a frame in a frame is no media"
        );
        assert_eq!(refused, 1, "one refusal for the datagram");
        Ok(())
    }

    /// RTP relayed through TURN must reach reconstruction.
    ///
    /// The wrapper puts the media four bytes in. Without unwrapping, the
    /// classifier sees a payload whose first two bits are `01` — not RTP, not
    /// SIP, not STUN — and drops it, so a call whose audio went through a relay
    /// reports as having NO MEDIA. That is the same answer sipnab gives for a
    /// call that genuinely carried nothing, and they are opposite findings.
    ///
    /// Asserts the ACTION, not the unwrap helper: a test that only checked the
    /// bytes came back out would pass even with the pipeline still dropping
    /// them.
    #[test]
    fn rtp_relayed_through_turn_is_classified_as_media() -> Result<(), TestError> {
        let mut rtp = vec![0x80, 0x00, 0x00, 0x01];
        rtp.extend_from_slice(&[0x00, 0x00, 0x10, 0x00]); // timestamp
        rtp.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // ssrc
        rtp.extend_from_slice(&[0xaa; 160]); // G.711-sized payload

        // Bare RTP is the control: whatever the classifier does with it, the
        // wrapped form must do the same.
        let mut bare = packet(&rtp);
        bare.src_port = 40000;
        bare.dst_port = 40002;
        let opts = PipelineOptions::default();
        let bare_action = classify(&bare, &opts);

        let mut wrapped_bytes = vec![0x40, 0x01];
        wrapped_bytes.extend_from_slice(&(rtp.len() as u16).to_be_bytes());
        wrapped_bytes.extend_from_slice(&rtp);
        let mut wrapped = packet(&wrapped_bytes);
        wrapped.src_port = 40000;
        wrapped.dst_port = 40002;
        let wrapped_action = classify(&wrapped, &opts);

        assert_eq!(
            std::mem::discriminant(&bare_action),
            std::mem::discriminant(&wrapped_action),
            "relayed media must classify as the same thing as direct media"
        );
        assert!(
            !matches!(wrapped_action, PacketAction::None),
            "TURN-relayed RTP was dropped, so a relayed call reports as having no media"
        );
        assert!(
            !matches!(bare_action, PacketAction::None),
            "the control must itself be media, or this test proves nothing"
        );
        Ok(())
    }

    /// A DNS exchange must not be reported as an RTP stream.
    ///
    /// `is_rtp_packet` is payload-only: any UDP payload of 12+ bytes whose top
    /// two bits are `10` and whose payload type is outside 72..=76 passes. The
    /// version check alone admits roughly a quarter of arbitrary bytes, and a
    /// DNS transaction ID supplies them — a response from `1.1.1.1:53` landed
    /// in a real capture as a one-packet stream with SSRC `0x00000000`. Four
    /// of them appeared in a 1217-stream corpus.
    ///
    /// The strict multi-packet heuristic would have rejected every one, but it
    /// never ran: the payload-only branch returns first. So a system port
    /// (below 1024) now has to satisfy the heuristic instead of being taken on
    /// the payload's word. Real RTP is unaffected — [RFC 3550 section 11](https://www.rfc-editor.org/rfc/rfc3550.html#section-11) puts it in
    /// the dynamic range, and nothing legitimately carries media on port 53.
    #[test]
    fn a_dns_response_is_not_an_rtp_stream() -> Result<(), TestError> {
        // A DNS response whose transaction ID starts 0x80: two high bits set
        // to `10`, exactly what the RTP version check looks for.
        let mut dns = vec![0x80u8, 0x81, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        dns.extend_from_slice(&[0x03, b'w', b'w', b'w', 0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(
            crate::rtp::is_rtp_packet(&dns),
            "precondition: this payload does fool the payload-only check, \
              which is the whole reason the port guard exists"
        );

        let mut pp = packet(&dns);
        pp.src_port = 53;
        pp.dst_port = 44326; // even, so port parity alone does not save us
        assert!(
            matches!(
                classify(&pp, &PipelineOptions::default()),
                PacketAction::None
            ),
            "a single DNS packet must not become an RTP stream"
        );

        // The other direction, to the DNS port.
        let mut pp = packet(&dns);
        pp.src_port = 44326;
        pp.dst_port = 53;
        assert!(
            matches!(
                classify(&pp, &PipelineOptions::default()),
                PacketAction::None
            ),
            "a query to port 53 must not become an RTP stream either"
        );
        Ok(())
    }

    /// Real RTP on a dynamic port is still recognized from the payload alone.
    ///
    /// The guard must not cost the common case a single packet of latency:
    /// media on an ephemeral port is admitted immediately, without waiting for
    /// the three-packet heuristic to corroborate it.
    #[test]
    fn rtp_on_a_dynamic_port_is_still_recognized_immediately() -> Result<(), TestError> {
        let mut rtp = vec![0x80u8, 0x00]; // V=2, PT=0 (PCMU)
        rtp.extend_from_slice(&[0x00, 0x01]); // sequence
        rtp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // timestamp
        rtp.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // SSRC
        rtp.extend_from_slice(&[0u8; 160]);

        let mut pp = packet(&rtp);
        pp.src_port = 20000;
        pp.dst_port = 20002;
        assert!(
            matches!(
                classify(&pp, &PipelineOptions::default()),
                PacketAction::Rtp { .. }
            ),
            "media on a dynamic port must still be recognized from one packet"
        );
        Ok(())
    }

    /// RFC 5761 RTP/RTCP multiplexing: a well-formed RTCP packet arriving on an
    /// EVEN port (RTP and RTCP sharing one port) must be recognized as RTCP by
    /// content, not rejected for port parity. A malformed RTCP-looking packet
    /// whose length field does not frame the buffer stays rejected so muxed RTP
    /// is never swallowed; the classic odd-port path is unchanged.
    #[test]
    fn muxed_rtcp_on_even_port_is_recognized() -> Result<(), TestError> {
        // RTCP Receiver Report: V=2, PT=201, length=1 word => 8 bytes total.
        let rr = [0x80u8, 201, 0, 1, 0, 0, 0, 1];
        assert!(
            is_rtcp_packet(&rr, 5000),
            "well-formed muxed RTCP on an even port must be recognized (RFC 5761)"
        );
        // Length field claims 28 bytes but only 8 are present: not real RTCP,
        // so an even-port packet like this stays RTP (must not be swallowed).
        assert!(
            !is_rtcp_packet(&[0x80, 200, 0, 6, 0, 0, 0, 1], 5000),
            "inconsistent length field on an even port is not RTCP"
        );
        // Zero-length header on an even port is also rejected.
        assert!(!is_rtcp_packet(&[0x80, 200, 0, 0, 0, 0, 0, 0], 5000));
        // Odd-port classic behavior is unchanged.
        assert!(is_rtcp_packet(&rr, 5001));
        assert!(is_rtcp_packet(&[0x80, 200, 0, 6, 0, 0, 0, 1], 30001));
        Ok(())
    }

    /// Build an SDP body from lines, joined with CRLF.
    ///
    /// Not a multi-line byte literal: `cargo fmt` collapses one onto a single
    /// line and leaves the source indentation INSIDE the string, so every line
    /// after the first arrives with twelve leading spaces and the session
    /// parses to nothing. The first version of the tests below failed that way
    /// and looked exactly like the defect they were written to find.
    fn sdp_body(lines: &[&str]) -> Vec<u8> {
        let mut out = lines.join("\r\n");
        out.push_str("\r\n");
        out.into_bytes()
    }

    /// SECURITY. One SDP with a thousand keys does not push out the key of a
    /// call that is being set up: sipnab learns the first keys of it and
    /// counts the rest. Lines without a usable key in front take no place.
    #[cfg(feature = "tls")]
    #[test]
    fn one_sdp_does_not_push_out_the_key_of_another_call() -> Result<(), TestError> {
        use crate::capture::input_limits::InputLimit;
        use crate::rtp::srtp::{MAX_KEYS_PER_SDP, MAX_LEARNED_SRTP_KEYS};
        use base64::Engine as _;

        let offer = |unusable: usize, keys: std::ops::Range<usize>| {
            let mut body = sdp_body(&[
                "v=0",
                "o=- 1 1 IN IP4 10.0.0.1",
                "s=-",
                "c=IN IP4 10.0.0.1",
                "t=0 0",
                "m=audio 20000 RTP/SAVP 0",
            ]);
            for _ in 0..unusable {
                body.extend_from_slice(b"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:no-key\r\n");
            }
            for n in keys {
                let mut key = n.to_be_bytes().repeat(4);
                key.truncate(30);
                let key = base64::engine::general_purpose::STANDARD.encode(key);
                let line = format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{key}\r\n");
                body.extend_from_slice(line.as_bytes());
            }
            sip::sdp::parse_sdp(&body).map_err(|e| format!("the offer parses: {e:?}"))
        };
        let mut ctx = crate::rtp::srtp::test_support::keyless_context();
        let ringing = offer(0, 0..1)?;
        learn_sdes_keys(&mut ctx, &ringing);
        let mut next = 1;
        while next < MAX_LEARNED_SRTP_KEYS - MAX_KEYS_PER_SDP {
            let end = (next + MAX_KEYS_PER_SDP).min(MAX_LEARNED_SRTP_KEYS - MAX_KEYS_PER_SDP);
            learn_sdes_keys(&mut ctx, &offer(0, next..end)?);
            next = end;
        }

        let flood = offer(MAX_KEYS_PER_SDP, next..next + 1000)?;
        assert_eq!(
            flood.media[0].crypto.len(),
            MAX_KEYS_PER_SDP + 1000,
            "all of them parse"
        );
        let left_out =
            InputLimit::SrtpKeysUnused.counted_during(|| learn_sdes_keys(&mut ctx, &flood));

        assert_eq!(left_out, 1000 - MAX_KEYS_PER_SDP as u64, "and are counted");
        assert_eq!(ctx.key_count(), MAX_LEARNED_SRTP_KEYS, "the list is full");
        assert_eq!(
            ctx.add_sdes(None, None, &ringing.media[0].crypto),
            0,
            "the key of the call that rings is still held"
        );
        Ok(())
    }

    /// A media description with port zero is not a stream.
    ///
    /// [RFC 3264 section 6](https://www.rfc-editor.org/rfc/rfc3264.html#section-6) states it as a MUST: *"To reject an offered stream,
    /// the port number in the corresponding stream in the answer MUST be set to
    /// zero."* Section 5.1 generalizes it — *"a port number of zero indicates
    /// that the media stream is not wanted"* — and section 8 uses the same
    /// value to TERMINATE a stream in a re-INVITE.
    ///
    /// All three mean the same thing to a passive observer: there is no media
    /// on that port and there never will be. `extract_sdp_links` registered one
    /// anyway, so a call that declined video carried a video endpoint, and a
    /// re-INVITE that tore a stream down registered the teardown as a new one.
    ///
    /// The rest of this codebase already knew. `sip::lint::dialog` and
    /// `rtp::diagnosis` both test `port == 0` and read it as a rejection; the
    /// function that creates the endpoints did not. One rule, known in two
    /// places and applied in one.
    #[test]
    fn a_rejected_media_description_becomes_no_stream_link() -> Result<(), TestError> {
        let body = sdp_body(&[
            "v=0",
            "o=- 1 1 IN IP4 10.0.0.1",
            "s=-",
            "c=IN IP4 10.0.0.1",
            "t=0 0",
            "m=audio 20000 RTP/AVP 0",
            "m=video 0 RTP/AVP 96",
        ]);
        let sdp = sip::sdp::parse_sdp(&body).map_err(|e| format!("the fixture parses: {e:?}"))?;
        assert_eq!(
            sdp.media.len(),
            2,
            "the fixture must offer two descriptions"
        );

        let links = extract_sdp_links(&sdp, "call-1");
        assert_eq!(
            links.len(),
            1,
            "a rejected stream produced a media endpoint: {links:?}. RFC 3264 \
             section 6 sets the port to zero precisely to say there is none"
        );
        assert_eq!(links[0].1, 20000, "the surviving link is not the audio one");
        assert!(
            !links.iter().any(|(_, port, _, _)| *port == 0),
            "an endpoint was registered on port zero, which no media can use"
        );
        Ok(())
    }

    /// An accepted stream still becomes one, so the rule is not a blanket.
    ///
    /// The positive control. Without it the gate above passes on a function
    /// that returns nothing at all, which would lose every stream in the tool
    /// and look like a very clean test suite.
    #[test]
    fn an_accepted_media_description_still_becomes_a_stream_link() -> Result<(), TestError> {
        let body = sdp_body(&[
            "v=0",
            "o=- 1 1 IN IP4 10.0.0.1",
            "s=-",
            "c=IN IP4 10.0.0.1",
            "t=0 0",
            "m=audio 20000 RTP/AVP 0",
            "m=video 20002 RTP/AVP 96",
        ]);
        let sdp = sip::sdp::parse_sdp(&body).map_err(|e| format!("the fixture parses: {e:?}"))?;
        let links = extract_sdp_links(&sdp, "call-2");
        assert_eq!(
            links.len(),
            2,
            "two accepted streams did not both produce endpoints: {links:?}"
        );
        let ports: Vec<u16> = links.iter().map(|(_, p, _, _)| *p).collect();
        assert_eq!(ports, vec![20000, 20002]);
        Ok(())
    }

    /// The rejected description is still PARSED, only not turned into a stream.
    ///
    /// The distinction that keeps this a link-level rule rather than a parser
    /// one. A rejected `m=` line is real SDP and carries information an
    /// operator wants — which codec was offered, that video was declined at
    /// all — so dropping it in the parser would lose the evidence that the
    /// rejection happened. `sip::lint::dialog` reads exactly that.
    #[test]
    fn a_rejected_media_description_survives_parsing() -> Result<(), TestError> {
        let body = sdp_body(&[
            "v=0",
            "o=- 1 1 IN IP4 10.0.0.1",
            "s=-",
            "c=IN IP4 10.0.0.1",
            "t=0 0",
            "m=video 0 RTP/AVP 96",
        ]);
        let sdp = sip::sdp::parse_sdp(&body).map_err(|e| format!("the fixture parses: {e:?}"))?;
        assert_eq!(
            sdp.media.len(),
            1,
            "the rejected description was dropped by the parser, which loses the \
             evidence that a rejection happened at all"
        );
        assert_eq!(sdp.media[0].port, 0);
        assert_eq!(sdp.media[0].media_type, "video");
        assert!(extract_sdp_links(&sdp, "call-3").is_empty());
        Ok(())
    }

    // ── Only offer/answer SDP links media to a dialog ───────────────────

    /// A SIP message carrying one audio `m=` line at `addr:port`, its
    /// `Content-Length` computed from the body.
    fn sip_with_sdp(start_line: &str, call_id: &str, cseq: &str, addr: &str, port: u16) -> Vec<u8> {
        let origin = format!("o=- 1 1 IN IP4 {addr}");
        let connection = format!("c=IN IP4 {addr}");
        let media = format!("m=audio {port} RTP/AVP 0");
        let body = sdp_body(&["v=0", &origin, "s=-", &connection, "t=0 0", &media]);
        let mut message = format!(
            "{start_line}\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-{call_id}\r\n\
             From: <sip:alice@example.com>;tag=a\r\n\
             To: <sip:bob@example.com>;tag=b\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq}\r\n\
             Content-Type: application/sdp\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        message.extend_from_slice(&body);
        message
    }

    /// Feed each SIP message through the live applier, then `packets` RTP
    /// packets on one SSRC from `src` to `dst`, and return the stream store.
    fn store_after(
        messages: &[Vec<u8>],
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
        packets: u16,
    ) -> Result<StreamStore, TestError> {
        let dialogs = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let streams = Arc::new(RwLock::new(StreamStore::new(100)));
        let mut heur = rtp::heuristic::RtpHeuristic::new();
        let opts = PipelineOptions::default();
        for message in messages {
            let mut decrypt = MediaDecrypt::default();
            process_packet(
                &packet(message),
                &dialogs,
                &streams,
                &mut heur,
                &opts,
                &mut decrypt,
                None,
            );
        }
        let mut store = std::mem::replace(&mut *streams.write(), StreamStore::new(1));
        send_rtp(&mut store, src, dst, 0, packets);
        Ok(store)
    }

    /// `count` PCMU packets on SSRC `0x530A_1D36` from `src` to `dst`,
    /// sequence numbers from `first_seq`.
    fn send_rtp(
        store: &mut StreamStore,
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
        first_seq: u16,
        count: u16,
    ) {
        let base = Utc::now();
        for seq in first_seq..first_seq + count {
            let mut parsed = packet(&[0u8; 12 + 160]);
            parsed.src_addr = src.0;
            parsed.src_port = src.1;
            parsed.dst_addr = dst.0;
            parsed.dst_port = dst.1;
            parsed.timestamp = base + chrono::TimeDelta::milliseconds(i64::from(seq) * 20);
            let header = crate::rtp::parser::RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                csrc_count: 0,
                marker: false,
                payload_type: 0,
                sequence: seq,
                timestamp: u32::from(seq) * 160,
                ssrc: 0x530A_1D36,
                payload_offset: 12,
            };
            store.process_rtp(&parsed, &header, parsed.timestamp);
        }
    }

    /// The two media sockets of the scenario below.
    fn media_sockets() -> ((IpAddr, u16), (IpAddr, u16)) {
        (
            (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 49)), 4000),
            (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 86)), 15886),
        )
    }

    /// SDP in a 200 OK to OPTIONS links no RTP stream to the OPTIONS dialog.
    ///
    /// [RFC 3261 section 11.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-11.2): an OPTIONS response body is sent "to
    /// describe media capabilities", and [RFC 3264 section 9](https://www.rfc-editor.org/rfc/rfc3264.html#section-9) says such
    /// SDP is identified as capabilities "from the context of the higher layer
    /// protocol". It sets up no session, so the media it names belongs to no
    /// dialog through it.
    #[test]
    fn an_options_200_sdp_links_no_stream() -> Result<(), TestError> {
        let (caller, _) = media_sockets();
        let far = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 30000);
        let options_200 = sip_with_sdp(
            "SIP/2.0 200 OK",
            "options-1@test",
            "1 OPTIONS",
            "192.0.2.49",
            4000,
        );
        let store = store_after(&[options_200], caller, far, 10)?;
        assert_eq!(store.len(), 1, "the RTP made one stream");
        let stream = store.iter().next().ok_or("one stream")?;
        assert_eq!(
            stream.associated_dialog, None,
            "a capability description linked a stream to the OPTIONS dialog"
        );
        Ok(())
    }

    /// The positive control: the same SDP in a 200 OK to INVITE links it.
    #[test]
    fn an_invite_200_sdp_links_its_stream() -> Result<(), TestError> {
        let (caller, _) = media_sockets();
        let far = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 30000);
        let invite_200 = sip_with_sdp(
            "SIP/2.0 200 OK",
            "call-1@test",
            "1 INVITE",
            "192.0.2.49",
            4000,
        );
        let store = store_after(&[invite_200], caller, far, 10)?;
        let stream = store.iter().next().ok_or("one stream")?;
        assert_eq!(stream.associated_dialog.as_deref(), Some("call-1@test"));
        Ok(())
    }

    /// The request half of the positive control: an INVITE's own SDP links
    /// the stream sent to the socket it offered.
    #[test]
    fn an_invite_request_sdp_links_its_stream() -> Result<(), TestError> {
        let (_, callee) = media_sockets();
        let near = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 30000);
        let invite = sip_with_sdp(
            "INVITE sip:bob@example.com SIP/2.0",
            "call-1@test",
            "1 INVITE",
            "192.0.2.86",
            15886,
        );
        let store = store_after(&[invite], near, callee, 10)?;
        let stream = store.iter().next().ok_or("one stream")?;
        assert_eq!(stream.associated_dialog.as_deref(), Some("call-1@test"));
        Ok(())
    }

    /// [`sip_with_sdp`] with its `Content-Type` line replaced by `content_type`,
    /// or removed when it is `None`.
    fn sip_with_body_typed(content_type: Option<&str>, call_id: &str) -> Vec<u8> {
        let message = String::from_utf8_lossy(&sip_with_sdp(
            "INVITE sip:bob@example.com SIP/2.0",
            call_id,
            "1 INVITE",
            "192.0.2.86",
            15886,
        ))
        .into_owned();
        let header = "Content-Type: application/sdp\r\n";
        let replacement =
            content_type.map_or_else(String::new, |ct| format!("Content-Type: {ct}\r\n"));
        message.replacen(header, &replacement, 1).into_bytes()
    }

    /// An SDP body sent with no `Content-Type` links its media, by the rule
    /// that labels it `(SDP)` ([`sip::SipMessage::carries_sdp`]): a body with no
    /// `Content-Type` that starts `v=` is SDP. The label and the link read one
    /// rule, so a message labeled `(SDP)` is never one whose media is ignored.
    #[test]
    fn an_sdp_body_without_a_content_type_links_its_stream() -> Result<(), TestError> {
        let (_, callee) = media_sockets();
        let near = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 30000);
        let invite = sip_with_body_typed(None, "noct-1@test");
        assert!(
            !String::from_utf8_lossy(&invite).contains("Content-Type"),
            "the fixture has no Content-Type"
        );
        let store = store_after(&[invite], near, callee, 10)?;
        let stream = store.iter().next().ok_or("one stream")?;
        assert_eq!(
            stream.associated_dialog.as_deref(),
            Some("noct-1@test"),
            "a body with no Content-Type that starts `v=` is SDP, so its media links \
             to the dialog that offered it"
        );
        Ok(())
    }

    /// Negative control: the same body declared as another type is that type
    /// and links nothing.
    #[test]
    fn an_sdp_looking_body_declared_as_another_type_links_no_stream() -> Result<(), TestError> {
        let (_, callee) = media_sockets();
        let near = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 30000);
        let invite = sip_with_body_typed(Some("text/plain"), "typed-1@test");
        let store = store_after(&[invite], near, callee, 10)?;
        let stream = store.iter().next().ok_or("one stream")?;
        assert_eq!(
            stream.associated_dialog, None,
            "a body declared text/plain is not SDP however it starts, so it links no media"
        );
        Ok(())
    }

    /// The capture that found the defect, reduced: an OPTIONS 200 advertised
    /// the sender's socket, the INVITE advertised the receiver's, and RTP
    /// began before the INVITE's 200 OK. Every packet is the call's, in one
    /// stream.
    #[test]
    fn early_media_after_an_options_200_stays_one_stream_of_the_call() -> Result<(), TestError> {
        let (caller, callee) = media_sockets();
        let messages = [
            sip_with_sdp(
                "SIP/2.0 200 OK",
                "options-1@test",
                "1 OPTIONS",
                "192.0.2.49",
                4000,
            ),
            sip_with_sdp(
                "INVITE sip:bob@example.com SIP/2.0",
                "call-1@test",
                "1 INVITE",
                "192.0.2.86",
                15886,
            ),
        ];
        let mut store = store_after(&messages, caller, callee, 10)?;
        // The 200 OK to the INVITE arrives, then the rest of the media.
        let answer = sip_with_sdp(
            "SIP/2.0 200 OK",
            "call-1@test",
            "1 INVITE",
            "192.0.2.49",
            4000,
        );
        let PacketAction::Sip { sdp_links, .. } =
            classify(&packet(&answer), &PipelineOptions::default())
        else {
            return Err("the 200 OK classifies as SIP".into());
        };
        let provenance = rtp::stream_store::SdpProvenance::unknown();
        for (ip, port, call_id, media) in &sdp_links {
            store.link_to_dialog_with_sdp_from(*ip, *port, call_id, media, provenance);
        }
        send_rtp(&mut store, caller, callee, 10, 352);

        assert_eq!(store.len(), 1, "one SSRC on one socket pair is one stream");
        let stream = store.iter().next().ok_or("one stream")?;
        assert_eq!(stream.packet_count, 362);
        assert_eq!(stream.associated_dialog.as_deref(), Some("call-1@test"));
        Ok(())
    }

    /// A compound whose FIRST sub-packet claims padding, on a muxed port.
    ///
    /// [RFC 3550 section 6.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.1) permits padding only on the last packet of a
    /// compound, so a first sub-packet that does not fill the datagram cannot
    /// carry the bit. `rtp::rtcp::looks_like_rtcp` has applied that rule since
    /// 0.5.164 — and the classifier an operator's traffic actually reaches is
    /// this one, which had its own copy of the length logic and never heard
    /// about it. The release note said the rule was "one more bit of
    /// separation on the classifier that decides RTP against RTCP for every
    /// datagram on a media port". It was not on that classifier at all.
    #[test]
    fn the_padding_rule_reaches_the_classifier_the_pipeline_uses() -> Result<(), TestError> {
        // SR (28 bytes: 8 header + 20 sender info) followed by an RR, so the
        // first sub-packet plainly does not fill the datagram.
        let mut compound = vec![0x80u8, 200, 0, 6];
        compound.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // SSRC
        compound.extend_from_slice(&[0u8; 20]); // sender info
        compound.extend_from_slice(&[0x80, 201, 0, 1, 0x55, 0x66, 0x77, 0x88]);
        assert!(
            is_rtcp_packet(&compound, 5000),
            "the fixture must be muxed RTCP before the padding bit is set"
        );

        compound[0] |= 0x20;
        assert!(
            !is_rtcp_packet(&compound, 5000),
            "a padded first sub-packet of a compound violates RFC 3550 6.1, \
             and this is the classifier that decides RTP against RTCP for \
             every datagram on a media port"
        );
        Ok(())
    }

    /// The same datagram, driven through `classify` rather than the predicate.
    ///
    /// The predicate is where the rule lives; this is where an operator meets
    /// it. A rule that is right in a function nothing on the capture path
    /// calls is the defect this pair exists to catch, so one test asks the
    /// predicate and one asks the pipeline.
    #[test]
    fn a_padded_compound_is_not_reported_as_rtcp_by_the_pipeline() -> Result<(), TestError> {
        let mut compound = vec![0x80u8, 200, 0, 6];
        compound.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        compound.extend_from_slice(&[0u8; 20]);
        compound.extend_from_slice(&[0x80, 201, 0, 1, 0x55, 0x66, 0x77, 0x88]);

        let mut pp = packet(&compound);
        pp.dst_port = 5000;
        pp.src_port = 5000;
        assert!(
            matches!(
                classify(&pp, &PipelineOptions::default()),
                PacketAction::Rtcp(_)
            ),
            "the fixture must reach the RTCP arm before the padding bit is set"
        );

        compound[0] |= 0x20;
        let mut padded = packet(&compound);
        padded.dst_port = 5000;
        padded.src_port = 5000;
        assert!(
            !matches!(
                classify(&padded, &PipelineOptions::default()),
                PacketAction::Rtcp(_)
            ),
            "the pipeline reported a compound RFC 3550 forbids as RTCP"
        );
        Ok(())
    }

    /// A lone packet that fills the datagram may pad, on a muxed port too.
    ///
    /// The positive control. Without it, tightening the rule to "P is never
    /// set on byte zero" would pass the test above while refusing every padded
    /// single-packet datagram RFC 3550 permits outright.
    #[test]
    fn a_padded_lone_packet_is_still_muxed_rtcp() -> Result<(), TestError> {
        let mut only = vec![0xA0u8, 201, 0, 1, 0x55, 0x66, 0x77, 0x88];
        assert!(
            is_rtcp_packet(&only, 5000),
            "a lone packet is the last packet, and RFC 3550 lets the last pad"
        );
        only[0] &= !0x20;
        assert!(is_rtcp_packet(&only, 5000), "and without the bit as well");
        Ok(())
    }

    /// The two classifiers agree about content on a muxed port.
    ///
    /// Not a restatement of either one: it drives both over the same fixtures
    /// and requires the same verdict. A second private copy of the length rule
    /// in this file is how the padding rule missed the capture path, and the
    /// only durable fix is that there is nothing here left to drift.
    #[test]
    fn the_muxed_verdict_is_the_public_classifiers_verdict() -> Result<(), TestError> {
        let mut compound = vec![0x80u8, 200, 0, 6];
        compound.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        compound.extend_from_slice(&[0u8; 20]);
        compound.extend_from_slice(&[0x80, 201, 0, 1, 0x55, 0x66, 0x77, 0x88]);
        let mut padded_compound = compound.clone();
        padded_compound[0] |= 0x20;

        let fixtures: Vec<Vec<u8>> = vec![
            vec![0x80, 201, 0, 1, 0, 0, 0, 1],
            vec![0xA0, 201, 0, 1, 0, 0, 0, 1],
            vec![0x80, 200, 0, 6, 0, 0, 0, 1],
            vec![0x80, 200, 0, 0, 0, 0, 0, 0],
            vec![0x80, 96, 0, 1, 0, 0, 0, 1],
            vec![0x40, 201, 0, 1, 0, 0, 0, 1],
            compound,
            padded_compound,
        ];
        for f in fixtures {
            assert_eq!(
                is_rtcp_packet(&f, 5000),
                crate::rtp::rtcp::looks_like_rtcp(&f),
                "the muxed arm and rtp::rtcp::looks_like_rtcp disagree about \
                 {f:02x?}, which means this file is deciding content on its own"
            );
        }
        Ok(())
    }

    proptest::proptest! {
        /// On every even (muxed) port, `is_rtcp_packet` gives
        /// `rtp::rtcp::looks_like_rtcp`'s verdict for any datagram, so no
        /// second copy of the content rules can live in the pipeline.
        ///
        /// Half the cases are RTCP-shaped (version 2, a packet type in
        /// 192-223, a small length field), because uniform bytes almost never
        /// reach the length rule.
        #[test]
        fn the_muxed_verdict_is_the_rtcp_modules_verdict_for_any_datagram(
            data in proptest::prop_oneof![
                proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
                (
                    proptest::prelude::any::<bool>(),
                    192_u8..=223,
                    0_u16..16,
                    proptest::collection::vec(proptest::prelude::any::<u8>(), 0..96),
                )
                    .prop_map(|(padded, pt, words, tail)| {
                        let mut d = vec![if padded { 0xA0 } else { 0x80 }, pt];
                        d.extend_from_slice(&words.to_be_bytes());
                        d.extend_from_slice(&tail);
                        d
                    }),
            ],
            half_port in 0_u16..=u16::MAX / 2,
        ) {
            let port = half_port * 2;
            proptest::prop_assert_eq!(
                is_rtcp_packet(&data, port),
                crate::rtp::rtcp::looks_like_rtcp(&data),
                "the muxed arm and rtp::rtcp::looks_like_rtcp disagree about {:02x?} on port {}",
                data,
                port
            );
        }
    }

    /// The classic odd-port arm did not tighten.
    ///
    /// It answers a different question — parity already said RTCP — and takes
    /// the whole RFC 5761 type range with no length demand, so a truncated
    /// classic RTCP datagram is still control traffic. Folding the two arms
    /// together would have been the easy mistake.
    #[test]
    fn the_classic_odd_port_arm_still_takes_the_whole_type_range() -> Result<(), TestError> {
        for pt in [192u8, 200, 207, 210, 223] {
            let d = [0x80u8, pt, 0, 6, 0, 0, 0, 1];
            assert!(
                is_rtcp_packet(&d, 5001),
                "packet type {pt} on an odd port is RTCP whatever its length \
                 field says"
            );
            assert!(
                !is_rtcp_packet(&d, 5000),
                "the same datagram on a muxed port must still be judged by \
                 content"
            );
        }
        Ok(())
    }

    /// The "SIP parse error" notice is a `debug` event: an `info` log does
    /// not show it. `--quiet-bad-parse`'s help names `SIPNAB_LOG=debug` as
    /// the way to see it, which holds only while this level holds.
    #[test]
    fn bad_parse_notice_is_logged_at_debug_not_info() {
        let pp = malformed_sip();
        let opts = PipelineOptions::default();
        let info = crate::test_utils::capture_logs(tracing::Level::INFO, || {
            let _ = classify(&pp, &opts);
        });
        assert!(!info.contains("SIP parse error"), "{info:?}");
        let debug = crate::test_utils::capture_logs(tracing::Level::DEBUG, || {
            let _ = classify(&pp, &opts);
        });
        assert!(debug.contains("SIP parse error"), "{debug:?}");
    }

    /// By default a malformed SIP packet drops to `None` and emits the
    /// "SIP parse error" diagnostic.
    #[test]
    fn default_reports_bad_parse() -> Result<(), TestError> {
        let pp = malformed_sip();
        let logs = capture_logs(|| {
            let action = classify(&pp, &PipelineOptions::default());
            assert!(matches!(action, PacketAction::None), "bad parse → None");
        });
        assert!(
            logs.contains("SIP parse error"),
            "default must emit the bad-parse diagnostic; got {logs:?}"
        );
        Ok(())
    }

    /// With `quiet_bad_parse` set, the same malformed packet still drops but
    /// the diagnostic is silenced.
    #[test]
    fn quiet_flag_suppresses_diagnostic() -> Result<(), TestError> {
        let pp = malformed_sip();
        let opts = PipelineOptions {
            quiet_bad_parse: true,
            ..Default::default()
        };
        let logs = capture_logs(|| {
            let action = classify(&pp, &opts);
            assert!(matches!(action, PacketAction::None), "still dropped");
        });
        assert!(
            !logs.contains("SIP parse error"),
            "quiet_bad_parse must silence the diagnostic; got {logs:?}"
        );
        Ok(())
    }

    /// The flag never changes classification of a valid INVITE (still `Sip`).
    #[test]
    fn quiet_flag_does_not_affect_valid_sip() -> Result<(), TestError> {
        // Adversarial: the flag must only gate the error notice, never change
        // how a well-formed message classifies.
        let pp = valid_invite();
        let opts = PipelineOptions {
            quiet_bad_parse: true,
            ..Default::default()
        };
        let action = classify(&pp, &opts);
        assert!(
            matches!(action, PacketAction::Sip { .. }),
            "valid INVITE must still classify as Sip"
        );
        Ok(())
    }
}

/// Tests for reading a quoted non-SIP payload.
///
/// The rest of the media path needs a `StreamStore` and a parsed packet and
/// lives in `tests/icmp_media_test.rs`; this is the one piece that is a pure
/// function of bytes, and it is the piece where a loose check turns unrelated
/// traffic into a fabricated media diagnosis.
#[cfg(test)]
mod relay_control_tests {

    type TestError = Box<dyn std::error::Error>;

    /// The ordering RE4 actually runs in: the snapshot is taken BEFORE the
    /// capture opens, so every stream is created after it. A snapshot that
    /// only linked streams already in the store would attribute nothing at
    /// all, and the whole point of RE4 -- naming a call that was already up
    /// when sipnab started -- would silently do nothing.
    #[test]
    fn a_snapshot_attributes_a_stream_created_afterwards() -> Result<(), TestError> {
        use crate::capture::parse::{InputOrigin, ParsedPacket, TransportProto};
        use crate::relay::reconcile::{RelayLink, RelaySnapshot};
        use crate::rtp::parser::RtpHeader;
        use crate::rtp::stream_store::{EndpointAssertion, StreamStore};
        use std::net::{IpAddr, Ipv4Addr};

        let relay = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut store = StreamStore::new(1000);
        let ts = chrono::Utc::now();

        // The relay was asked first, and answered. No stream exists yet.
        super::apply_relay_snapshot(
            &mut store,
            &RelaySnapshot {
                implementation: crate::relay::RelayImplementation::Rtpengine,
                links: vec![RelayLink {
                    address: relay,
                    port: 30000,
                    call_id: "already-in-progress".to_owned(),
                }],
                taken_at: Some(ts),
            },
        );
        assert_eq!(
            store.streams_for("already-in-progress").count(),
            0,
            "nothing has been captured yet"
        );

        // Then media for that call turns up.
        let parsed = ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: ts,
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: relay,
            src_port: 20000,
            dst_port: 30000,
            transport: TransportProto::Udp,
            payload: vec![0u8; 12 + 160].into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: InputOrigin::Wire,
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
            ssrc: 0xDEAD_BEEF,
            payload_offset: 12,
        };
        store.process_rtp(&parsed, &rtp, ts);

        let attributed: Vec<_> = store.streams_for("already-in-progress").collect();
        assert_eq!(
            attributed.len(),
            1,
            "the stream must be named by the snapshot taken before it existed"
        );
        assert_eq!(
            attributed[0].dialog_assertion,
            Some(EndpointAssertion::media_relay(
                crate::relay::RelayImplementation::Rtpengine,
                crate::relay::ControlDelivery::Encapsulated,
            )),
            "the relay asserted this, not a party's SDP"
        );
        assert_eq!(
            attributed[0].dialog_origin, None,
            "sipnab ASKED for this endpoint rather than capturing it, so there \
             is no capture source to record -- and a binding with no source \
             withholds the cross-source claim instead of inventing one"
        );
        assert!(
            !attributed[0].dialog_bound_across_sources(),
            "an absent origin must not read as a disagreement between sources"
        );
        Ok(())
    }

    /// The relay assertion survives all the way to a reader.
    ///
    /// The test below proves the pipeline writes the right provenance onto the
    /// stream. That is not the same as anyone being able to SEE it, and for as
    /// long as this feature existed nobody could: `dialog_assertion` was
    /// written on every binding, and `EndpointAssertion::as_str` carried a doc
    /// comment describing itself as "the name this assertion is written under
    /// on every output surface" while no output surface wrote it and nothing
    /// outside tests ever called it. The whole point of asking an rtpengine
    /// relay what it is carrying is to be able to tell its claim about a port
    /// apart from a party's claim about its own address -- and the answer
    /// reached no operator, no agent and no HTTP client.
    ///
    /// Asserted through the SHARED renderer both APIs and the call report
    /// serialize through, so this covers `GET /v1/streams/{id}`, MCP
    /// `rtp_stats` and the `streams` array of a call report at once.
    ///
    /// Gated on the ITEM rather than the module, per the pre-push hook's own
    /// advice: `crate::output` is `native`-only, and gating the whole
    /// `relay_control_tests` module would take the three tests either side of
    /// this one out of every feature combination that does not build a
    /// renderer -- which is exactly where a store-level regression would be
    /// cheapest to catch.
    #[cfg(feature = "native")]
    #[test]
    fn a_relay_assertion_reaches_the_serialized_stream() -> Result<(), TestError> {
        use crate::capture::ParsedPacket;
        use crate::capture::parse::{InputOrigin, TransportProto};
        use crate::rtp::parser::RtpHeader;
        use crate::rtp::stream_store::StreamStore;
        use std::net::{IpAddr, Ipv4Addr};

        let relay = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 40));
        let ts = chrono::Utc::now();

        // One RTP packet at the endpoint under test, built the way production
        // builds one. Registration alone creates no stream -- a stream is a
        // thing packets made -- so without this there is nothing to serialize.
        let media = |port: u16| ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: ts,
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: relay,
            src_port: 20000,
            dst_port: port,
            transport: TransportProto::Udp,
            payload: vec![0u8; 12 + 160].into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: InputOrigin::Wire,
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
            ssrc: 0xDEAD_BEEF,
            payload_offset: 12,
        };

        let rendered = |store: &StreamStore| -> Result<serde_json::Value, TestError> {
            let stream = store.iter().next().ok_or("the packet created a stream")?;
            Ok(serde_json::from_str(&crate::output::json::stream_to_json(
                stream,
                crate::rtp::quality::MosDelay::unknown(),
            ))
            .map_err(|e| format!("the renderer emits valid JSON: {e:?}"))?)
        };

        // The relay's own `ng` control plane naming a port it allocated.
        let sdp = "v=0\r\nc=IN IP4 10.0.0.40\r\nm=audio 38664 RTP/AVP 0";
        let raw = format!("ck d3:sdp{}:{sdp}6:result2:oke", sdp.len());
        let links = crate::rtpengine::sdp_links_from_ng(raw.as_bytes(), Some("cid1"));
        assert_eq!(links.len(), 1, "fixture must yield exactly one endpoint");

        let mut relay_store = StreamStore::new(1000);
        super::apply_relay_control(
            &mut relay_store,
            &super::RelayControlMessage {
                sdp_links: links.clone(),
                relay_links: Vec::new(),
                implementation: crate::relay::RelayImplementation::Rtpengine,
                delivery: crate::relay::ControlDelivery::BareDatagram,
                control: None,
                engine_sighting: None,
            },
            InputOrigin::Hep,
            ts,
        );
        relay_store.process_rtp(&media(links[0].1), &rtp, ts);
        let relay_json = rendered(&relay_store)?;

        assert_eq!(
            relay_json["dialog_assertion"], "media-relay",
            "a reader must be able to tell the relay named this port: {relay_json}"
        );

        // The other arm, and the reason the first one means anything. If a
        // relay assertion and an ordinary signaled one rendered the same, the
        // key would be decoration -- present, stable, and carrying nothing.
        let mut signaled_store = StreamStore::new(1000);
        signaled_store.link_to_dialog_with_sdp_from(
            links[0].0,
            links[0].1,
            &links[0].2,
            &links[0].3,
            crate::rtp::stream_store::SdpProvenance::observed(InputOrigin::Wire, ts),
        );
        signaled_store.process_rtp(&media(links[0].1), &rtp, ts);
        let signaled_json = rendered(&signaled_store)?;

        assert_eq!(
            signaled_json["dialog_assertion"], "signaled",
            "a party's own SDP must not read as a relay's claim: {signaled_json}"
        );
        assert_ne!(
            relay_json["dialog_assertion"], signaled_json["dialog_assertion"],
            "the two assertions must be distinguishable on the wire, or the key \
             tells a reader nothing"
        );
        Ok(())
    }

    /// RE3, at the point it actually matters: the endpoint WRITTEN to the
    /// store must record that a media relay asserted it.
    ///
    /// The type-level test in `rtp::stream_store` proves the two provenances
    /// are distinguishable; this proves the pipeline picks the right one.
    /// Without it, swapping `relay_asserted` for `observed` here changes
    /// nothing observable and no test notices.
    #[test]
    fn relay_control_links_reach_the_store_as_a_relay_assertion() -> Result<(), TestError> {
        use crate::capture::parse::InputOrigin;
        use crate::rtp::stream_store::{EndpointAssertion, StreamStore};

        let sdp = "v=0\r\nc=IN IP4 10.0.0.40\r\nm=audio 38664 RTP/AVP 0";
        let raw = format!("ck d3:sdp{}:{sdp}6:result2:oke", sdp.len());
        let links = crate::rtpengine::sdp_links_from_ng(raw.as_bytes(), Some("cid1"));
        assert_eq!(links.len(), 1, "fixture must yield exactly one endpoint");

        let mut store = StreamStore::new(1000);
        let ts = chrono::Utc::now();
        super::apply_relay_control(
            &mut store,
            &super::RelayControlMessage {
                sdp_links: links.clone(),
                relay_links: Vec::new(),
                implementation: crate::relay::RelayImplementation::Rtpengine,
                delivery: crate::relay::ControlDelivery::BareDatagram,
                control: None,
                engine_sighting: None,
            },
            InputOrigin::Hep,
            ts,
        );

        let (ip, port, ..) = &links[0];
        let provenance = store
            .sdp_endpoint_provenance(*ip, *port)
            .ok_or("the endpoint must be registered")?;
        assert_eq!(
            provenance.asserted_by,
            EndpointAssertion::media_relay(
                crate::relay::RelayImplementation::Rtpengine,
                // SNIFFED off the wire, so nothing vouched for it. The
                // snapshot path is the encapsulated one; this is not it.
                crate::relay::ControlDelivery::BareDatagram
            ),
            "an ng endpoint is the relay's assertion about its own allocation"
        );
        assert_eq!(
            provenance.origin,
            Some(InputOrigin::Hep),
            "and the transport it arrived over is recorded independently"
        );
        Ok(())
    }
}

#[cfg(test)]
mod quoted_media_tests {
    use super::{QuotedMediaKind, quoted_media_kind};

    type TestError = Box<dyn std::error::Error>;

    /// A well-formed RTP header yields its SSRC and payload type.
    #[test]
    fn an_rtp_header_yields_its_ssrc_and_payload_type() -> Result<(), TestError> {
        let mut p = vec![0x80u8, 8]; // V=2, PT=8 (PCMA)
        p.extend_from_slice(&7u16.to_be_bytes());
        p.extend_from_slice(&1600u32.to_be_bytes());
        p.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        p.extend_from_slice(&[0u8; 160]);
        assert_eq!(
            quoted_media_kind(&p),
            QuotedMediaKind::Rtp {
                ssrc: 0x1234_5678,
                payload_type: 8
            }
        );
        Ok(())
    }

    /// An RTCP sender report yields its SSRC and packet type.
    #[test]
    fn an_rtcp_sender_report_yields_its_ssrc() -> Result<(), TestError> {
        let mut p = vec![0x80u8, 200]; // V=2, RC=0, PT=200 (SR)
        p.extend_from_slice(&6u16.to_be_bytes());
        p.extend_from_slice(&0x00C0_FFEEu32.to_be_bytes());
        p.extend_from_slice(&[0u8; 20]);
        assert_eq!(
            quoted_media_kind(&p),
            QuotedMediaKind::Rtcp {
                ssrc: 0x00C0_FFEE,
                packet_type: 200
            }
        );
        Ok(())
    }

    /// RFC 792 guarantees only the IP header plus 8 bytes, which for UDP is
    /// the transport header and nothing else. That is `Unread`, not
    /// `NotMedia`: the flow may still match a stream, and saying "not media"
    /// would rule that out on no evidence.
    #[test]
    fn an_empty_quote_is_unread_not_not_media() -> Result<(), TestError> {
        assert_eq!(quoted_media_kind(&[]), QuotedMediaKind::Unread);
        Ok(())
    }

    /// A truncated RTP header — version and payload type readable, SSRC not —
    /// is also `Unread`. Reading an SSRC out of bytes that are not there is
    /// how a quote gets attributed to the wrong stream.
    #[test]
    fn a_quote_too_short_for_an_ssrc_is_unread() -> Result<(), TestError> {
        assert_eq!(
            quoted_media_kind(&[0x80, 0x00, 0x00, 0x01, 0x00, 0x00]),
            QuotedMediaKind::Unread
        );
        Ok(())
    }

    /// A DNS query is not media. Version bits of anything but 2 settle it.
    #[test]
    fn a_dns_query_is_not_media() -> Result<(), TestError> {
        let dns = [0x12u8, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(quoted_media_kind(&dns), QuotedMediaKind::NotMedia);
        Ok(())
    }

    /// A DNS message with its question, as a resolver's late answer or a
    /// query to an unreachable server is quoted back.
    fn dns_message(id: u16, response: bool) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend_from_slice(if response {
            &[0x81, 0x80]
        } else {
            &[0x01, 0x00]
        });
        m.extend_from_slice(&[0, 1, 0, u8::from(response), 0, 0, 0, 1]);
        m.extend_from_slice(b"\x07example\x03com\x00");
        m.extend_from_slice(&[0, 1, 0, 1]); // A, IN
        if response {
            m.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        }
        m
    }

    /// A DNS transaction ID is random, so a quarter of them open with the
    /// two bits RTP's version field reads as 2. Read on those bits alone, a
    /// failed DNS lookup became "RTP (payload type 21) could not be
    /// delivered" inside a critical media finding. The question section is
    /// the tell: a count of one, then a well-formed name, type and class,
    /// which RTP bytes do not happen to spell.
    #[test]
    fn a_dns_message_whose_id_reads_as_rtp_version_2_is_not_media() -> Result<(), TestError> {
        for id in [0x9A15u16, 0x80FF, 0xBF00] {
            for response in [false, true] {
                assert_eq!(
                    quoted_media_kind(&dns_message(id, response)),
                    QuotedMediaKind::NotMedia,
                    "DNS id {id:#06x}, response {response}"
                );
            }
        }
        // A resolver's priming query asks for the root name itself: one
        // zero octet.
        let priming = [
            0x9Au8, 0x15, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 2, 0, 1,
        ];
        assert_eq!(quoted_media_kind(&priming), QuotedMediaKind::NotMedia);
        Ok(())
    }

    /// Each rule of the question is load-bearing: a message wrong in exactly
    /// one of them is not DNS, and falls to the RTP bar.
    #[test]
    fn a_question_wrong_in_any_one_rule_is_not_dns() -> Result<(), TestError> {
        let head = |qdcount: u8| vec![0x9Au8, 0x15, 0x01, 0x00, 0, qdcount, 0, 0, 0, 0, 0, 0];
        let with = |qdcount: u8, name: &[u8], qtype: u8, qclass: u8| {
            let mut m = head(qdcount);
            m.extend_from_slice(name);
            m.extend_from_slice(&[0, qtype, 0, qclass]);
            m
        };
        let long_label = [&[64u8][..], &[b'a'; 64], &[0]].concat();
        let long_name: Vec<u8> = std::iter::repeat_n([&[63u8][..], &[b'a'; 63]].concat(), 5)
            .flatten()
            .chain([0])
            .collect();
        for (why, m) in [
            ("two questions", with(2, b"\x07example\x03com\x00", 1, 1)),
            ("a 64-octet label", with(1, &long_label, 1, 1)),
            ("a name over 255 octets", with(1, &long_name, 1, 1)),
            ("a compression pointer", with(1, b"\xC0\x0C", 1, 1)),
            ("type zero", with(1, b"\x07example\x03com\x00", 0, 1)),
            ("class two", with(1, b"\x07example\x03com\x00", 1, 2)),
        ] {
            assert!(
                matches!(quoted_media_kind(&m), QuotedMediaKind::Rtp { .. }),
                "{why}"
            );
        }
        for class in [1u8, 3, 4, 255] {
            assert_eq!(
                quoted_media_kind(&with(1, b"\x07example\x03com\x00", 1, class)),
                QuotedMediaKind::NotMedia,
                "class {class}"
            );
        }
        // mDNS sets the class's top bit to ask for a unicast answer.
        let mut unicast = with(1, b"\x07example\x03com\x00", 1, 1);
        let class_hi = unicast.len() - 2;
        unicast[class_hi] = 0x80;
        assert_eq!(quoted_media_kind(&unicast), QuotedMediaKind::NotMedia);
        Ok(())
    }

    /// A quote that stops before the question's class cannot be told from
    /// RTP by its question, so it is read on the RTP bar as before rather
    /// than guessed at.
    #[test]
    fn a_dns_question_cut_short_is_not_claimed_as_dns() -> Result<(), TestError> {
        let full = dns_message(0x9A15, false);
        let cut = &full[..full.len() - 2];
        assert!(matches!(
            quoted_media_kind(cut),
            QuotedMediaKind::Rtp { .. }
        ));
        Ok(())
    }

    /// RTP whose timestamp happens to begin 0x0001 -- the question count's
    /// position in a DNS header -- is still RTP: its payload is no DNS name.
    #[test]
    fn rtp_that_shares_a_dns_header_prefix_is_still_rtp() -> Result<(), TestError> {
        let mut p = vec![0x80u8, 0x60, 0x12, 0x34, 0x00, 0x01, 0x5F, 0x90];
        p.extend_from_slice(&0x0BAD_F00Du32.to_be_bytes());
        p.extend_from_slice(&[0xF4, 0x7A, 0x33, 0x01, 0x9C, 0x00, 0x42, 0x17]);
        assert_eq!(
            quoted_media_kind(&p),
            QuotedMediaKind::Rtp {
                ssrc: 0x0BAD_F00D,
                payload_type: 0x60
            }
        );
        Ok(())
    }

    /// [RFC 5761 section 4](https://www.rfc-editor.org/rfc/rfc5761.html#section-4) reserves payload types 64-95 so RTP and RTCP can share one
    /// port unambiguously. A "version 2" datagram using one is not RTP, and
    /// claiming it is would let a whole class of traffic pass the check on two
    /// bits of agreement.
    #[test]
    fn the_rtcp_demux_range_is_not_read_as_rtp() -> Result<(), TestError> {
        for pt in [64u8, 80, 95] {
            let mut p = vec![0x80u8, pt];
            p.extend_from_slice(&[0u8; 20]);
            assert_eq!(
                quoted_media_kind(&p),
                QuotedMediaKind::NotMedia,
                "payload type {pt} is reserved for RTCP demultiplexing"
            );
        }
        Ok(())
    }

    /// An RTCP packet type with a length field that cannot describe even its
    /// own header is malformed, not RTCP.
    #[test]
    fn an_rtcp_length_that_cannot_hold_a_header_is_rejected() -> Result<(), TestError> {
        // length = 0 declares 4 bytes, which is less than the 8-byte minimum
        // for a report with an SSRC.
        let p = [0x80u8, 201, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
        assert_eq!(quoted_media_kind(&p), QuotedMediaKind::NotMedia);
        Ok(())
    }

    /// The SSRC accessor answers for both media shapes and for neither of the
    /// other two, so a caller cannot accidentally match on a zero.
    #[test]
    fn only_a_media_payload_offers_an_ssrc() -> Result<(), TestError> {
        assert_eq!(
            QuotedMediaKind::Rtp {
                ssrc: 9,
                payload_type: 0
            }
            .ssrc(),
            Some(9)
        );
        assert_eq!(
            QuotedMediaKind::Rtcp {
                ssrc: 9,
                packet_type: 200
            }
            .ssrc(),
            Some(9)
        );
        assert_eq!(QuotedMediaKind::Unread.ssrc(), None);
        assert_eq!(QuotedMediaKind::NotMedia.ssrc(), None);
        assert!(!QuotedMediaKind::Unread.is_media());
        assert!(!QuotedMediaKind::NotMedia.is_media());
        Ok(())
    }
}

/// Tests for the attribution tier and the resolved-findings index.
///
/// The tier is the part of a media finding a consumer cannot recover on its
/// own: `flow` is an exact directed 5-tuple match against a stream sipnab
/// watched and `none` is no match at all, and a surface that prints one where
/// it meant the other is more misleading than a surface that prints neither.
/// So the token each tier renders to is pinned here rather than left to
/// whichever surface writes it out.
/// Test-only fixtures shared with the surface test modules.
///
/// The media ICMP store is written by the PARSER, never by a constructor: a
/// quote is filed by [`record_icmp_error`] as it walks the packet. A test that
/// wants REAL evidence in the store therefore has to hand the parser a real
/// ICMP error, and more than one module wants the same one -- so it is built
/// here rather than copied into each of them, where the copies would drift.
#[cfg(test)]
pub(crate) mod test_support {
    use chrono::{TimeZone, Utc};

    /// The error a fallible fixture builder here returns.
    pub(crate) type TestError = Box<dyn std::error::Error>;

    /// Ethernet (DLT_EN10MB), the link type the fixture is framed for.
    const DLT_EN10MB: i32 = 1;

    /// One ICMPv4 port-unreachable quoting an RTP datagram.
    ///
    /// Quoting RTP rather than SIP is what routes it to the MEDIA store:
    /// [`super::record_icmp_error`] branches on whether the quoted payload
    /// parses as a SIP request, not on the port it was sent to.
    pub(crate) fn icmp_error_quoting_rtp() -> Result<crate::capture::Packet, TestError> {
        // V=2, PT=0 (PCMU), one sequence, one timestamp, an SSRC and audio.
        let mut rtp = vec![0x80u8, 0x00];
        rtp.extend_from_slice(&1u16.to_be_bytes());
        rtp.extend_from_slice(&160u32.to_be_bytes());
        rtp.extend_from_slice(&0x0BAD_F00Du32.to_be_bytes());
        rtp.extend_from_slice(&[0xAB; 160]);

        // The datagram that failed: 192.0.2.10:40000 -> 198.51.100.20:20000.
        let udp_len = (8 + rtp.len()) as u16;
        let quoted_len = 20 + udp_len;
        let mut quoted = Vec::with_capacity(quoted_len as usize);
        quoted.extend_from_slice(&[0x45, 0x00]);
        quoted.extend_from_slice(&quoted_len.to_be_bytes());
        quoted.extend_from_slice(&[0x00, 0x07, 0x40, 0x00, 64, 17, 0x00, 0x00]);
        quoted.extend_from_slice(&[192, 0, 2, 10]);
        quoted.extend_from_slice(&[198, 51, 100, 20]);
        quoted.extend_from_slice(&40000u16.to_be_bytes());
        quoted.extend_from_slice(&20000u16.to_be_bytes());
        quoted.extend_from_slice(&udp_len.to_be_bytes());
        quoted.extend_from_slice(&[0x00, 0x00]);
        quoted.extend_from_slice(&rtp);

        // The ICMP error carrying the news: type 3 code 3, port unreachable.
        let mut icmp = vec![3u8, 3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        icmp.extend_from_slice(&quoted);

        // Reported BY the router at 203.0.113.1, TO the sender.
        let total_len = (20 + icmp.len()) as u16;
        let mut pkt = Vec::with_capacity(14 + total_len as usize);
        pkt.extend_from_slice(&[0xAA; 6]);
        pkt.extend_from_slice(&[0xBB; 6]);
        pkt.extend_from_slice(&[0x08, 0x00]);
        pkt.extend_from_slice(&[0x45, 0x00]);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x09, 0x00, 0x00, 64, 1, 0x00, 0x00]);
        pkt.extend_from_slice(&[203, 0, 113, 1]);
        pkt.extend_from_slice(&[192, 0, 2, 10]);
        pkt.extend_from_slice(&icmp);

        let len = pkt.len();
        Ok(crate::capture::Packet::new(
            Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                .single()
                .ok_or("fixture timestamp")?,
            pkt,
            len,
            len,
            None,
            DLT_EN10MB,
        ))
    }

    /// File the fixture as evidence, through the parser every capture uses.
    ///
    /// The assertion is part of the fixture: an ICMP error that became a
    /// `ParsedPacket` would mean the packet was built wrong, and the tests
    /// downstream would then be asserting about an empty store.
    pub(crate) fn file_one_media_icmp_error() -> Result<(), TestError> {
        let pkt = icmp_error_quoting_rtp()?;
        assert!(
            crate::capture::parse::parse_packet(&pkt).is_err(),
            "an ICMP error is evidence, never a ParsedPacket"
        );
        Ok(())
    }
}

#[cfg(test)]
mod resolved_media_tests {
    use super::{
        IcmpMediaReport, MediaIcmpFinding, MediaMatch, QuotedMediaKind, ResolvedIcmpMedia,
    };

    type TestError = Box<dyn std::error::Error>;

    /// One finding at `matched`, naming `call_ids`.
    fn finding(matched: MediaMatch, call_ids: &[&str]) -> MediaIcmpFinding {
        MediaIcmpFinding {
            source: "192.0.2.1:40000".to_string(),
            unreachable_endpoint: "192.0.2.2:20000".to_string(),
            reported_by: "192.0.2.9".to_string(),
            transport: "UDP",
            description: "port unreachable".to_string(),
            icmp_type: 3,
            icmp_code: 3,
            errors: 4,
            payload: QuotedMediaKind::Rtp {
                ssrc: 0x0BAD_F00D,
                payload_type: 0,
            },
            matched,
            streams: 1,
            call_ids: call_ids.iter().map(|s| (*s).to_string()).collect(),
            hint: "hint".to_string(),
        }
    }

    /// Every tier renders to its own token, and no two share one.
    ///
    /// A collision here would let a consumer branching on the token treat a
    /// guess as a measurement, which is the whole reason the tier is carried.
    #[test]
    fn each_attribution_tier_renders_to_its_own_token() -> Result<(), TestError> {
        let tiers = [
            (MediaMatch::Flow, "flow"),
            (MediaMatch::Ssrc, "ssrc"),
            (MediaMatch::Endpoint, "endpoint"),
            (MediaMatch::SdpEndpoint, "sdp_endpoint"),
            (MediaMatch::None, "none"),
        ];
        for (matched, token) in tiers {
            assert_eq!(
                finding(matched, &[]).attribution_tier(),
                token,
                "{matched:?} must render as {token}"
            );
        }
        let mut seen: Vec<&str> = tiers.iter().map(|(_, t)| *t).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(
            seen.len(),
            tiers.len(),
            "two tiers share a token, so a consumer cannot tell them apart"
        );
        Ok(())
    }

    /// The payload kind is a separate fact from the tier.
    ///
    /// A quote can be unmistakably RTP and match nothing, or match a stream
    /// exactly with no payload left to read. Collapsing the two would lose
    /// which of them a reader is looking at.
    #[test]
    fn the_payload_kind_is_reported_separately_from_the_tier() -> Result<(), TestError> {
        let mut f = finding(MediaMatch::None, &[]);
        assert_eq!(f.payload_kind(), "rtp");
        assert_eq!(f.attribution_tier(), "none");
        f.payload = QuotedMediaKind::Rtcp {
            ssrc: 1,
            packet_type: 201,
        };
        assert_eq!(f.payload_kind(), "rtcp");
        f.payload = QuotedMediaKind::Unread;
        assert_eq!(f.payload_kind(), "unread");
        f.payload = QuotedMediaKind::NotMedia;
        assert_eq!(f.payload_kind(), "not_media");
        Ok(())
    }

    /// The index returns a dialog's findings and nobody else's.
    #[test]
    fn the_resolved_set_indexes_findings_by_the_calls_they_named() -> Result<(), TestError> {
        let report = IcmpMediaReport {
            errors: 12,
            flows: vec![
                finding(MediaMatch::Flow, &["a@example.com"]),
                finding(MediaMatch::Ssrc, &["a@example.com", "b@example.com"]),
                finding(MediaMatch::None, &[]),
            ],
            ..IcmpMediaReport::default()
        };
        let resolved = ResolvedIcmpMedia::new(report);

        assert_eq!(resolved.findings_for("a@example.com").len(), 2);
        assert_eq!(resolved.findings_for("b@example.com").len(), 1);
        assert!(resolved.findings_for("nobody@example.com").is_empty());
        Ok(())
    }

    /// A finding that named no call reaches the capture-wide ledger and no
    /// dialog.
    ///
    /// This is the majority case on real traffic — 205 of 514 errors on one
    /// corpus matched nothing the capture held — and it is why the ledger is
    /// capture-wide rather than assembled from the dialogs.
    #[test]
    fn a_finding_that_named_no_call_is_still_in_the_capture_wide_ledger() -> Result<(), TestError> {
        let report = IcmpMediaReport {
            errors: 4,
            unattributed: 4,
            flows: vec![finding(MediaMatch::None, &[])],
            ..IcmpMediaReport::default()
        };
        let resolved = ResolvedIcmpMedia::new(report);

        assert_eq!(
            resolved.report().flows.len(),
            1,
            "the ledger must hold a finding no dialog can claim"
        );
        assert!(resolved.findings_for("a@example.com").is_empty());
        Ok(())
    }

    /// Discarding the evidence discards the resolved answer about it.
    ///
    /// The resolved set is an answer ABOUT a store; leaving it behind would let
    /// the next capture's surfaces report the previous capture's flows.
    #[test]
    #[serial_test::serial(icmp_evidence)]
    fn resetting_the_evidence_drops_the_resolved_findings() -> Result<(), TestError> {
        let store = crate::rtp::stream_store::StreamStore::new(4);
        super::resolve_icmp_media(&store);
        assert!(
            super::with_resolved_media(|slot| slot.seen.load(std::sync::atomic::Ordering::Acquire)),
            "resolving must arm the fast path or no surface will look"
        );

        super::reset_icmp_evidence();

        assert!(
            !super::with_resolved_media(|slot| slot
                .seen
                .load(std::sync::atomic::Ordering::Acquire)),
            "a reset that leaves the resolved set armed serves stale findings"
        );
        assert_eq!(super::icmp_media_findings().report().errors, 0);
        Ok(())
    }

    /// A reset drops the recorded EVIDENCE, not only the answer about it.
    ///
    /// These are two stores and the reset clears both, which is what makes
    /// serializing the writers sufficient. If it cleared only the resolved
    /// set, the next `resolve_icmp_media` -- which every post-capture surface
    /// reaches through `select_dialogs` -- would rebuild the same findings out
    /// of the evidence that survived, and a run that asked for a clean slate
    /// would report the previous capture's flows anyway.
    ///
    /// Drop the media store's clear from `reset_icmp_evidence` and the second
    /// resolve below answers `1` again.
    #[test]
    #[serial_test::serial(icmp_evidence)]
    fn resetting_drops_the_recorded_media_evidence_not_just_the_answer() -> Result<(), TestError> {
        let store = crate::rtp::stream_store::StreamStore::new(4);
        super::reset_icmp_evidence();

        super::test_support::file_one_media_icmp_error()?;
        let filed = super::resolve_icmp_media(&store);
        assert_eq!(
            filed.report().errors,
            1,
            "the parser must file a non-SIP quote as media evidence"
        );

        super::reset_icmp_evidence();

        assert_eq!(
            super::resolve_icmp_media(&store).report().errors,
            0,
            "a resolve after a reset rebuilt findings from evidence the reset \
             was supposed to have discarded"
        );
        super::reset_icmp_evidence();
        Ok(())
    }

    /// Another test's media evidence and resolve do not reach this test.
    ///
    /// `publish_icmp_media_for_test` is how every surface test puts a KNOWN
    /// set where the surface will read it. `resolve_icmp_media` is what
    /// `select_dialogs` calls on the way to every post-capture surface, and the
    /// parser files media evidence for any ICMP error it meets. With one
    /// process-wide set and store, an unrelated test doing either replaced the
    /// findings this one was still asserting on, or put its own quote into this
    /// one's next resolve. The other thread here stands in for that test.
    ///
    /// Make `with_resolved_media` hand out one process-global slot in unit
    /// tests and the published set is replaced before it is read; do the same
    /// to `with_media_store` and this thread's own resolve counts the other
    /// thread's quote.
    #[test]
    #[serial_test::serial(icmp_evidence)]
    fn another_threads_media_evidence_and_resolve_do_not_reach_this_one() -> Result<(), TestError> {
        super::reset_icmp_evidence();
        super::publish_icmp_media_for_test(ResolvedIcmpMedia::new(IcmpMediaReport {
            errors: 7,
            unattributed: 7,
            flows: vec![finding(MediaMatch::None, &[])],
            ..IcmpMediaReport::default()
        }));

        let resolved = std::sync::Arc::new(std::sync::Barrier::new(2));
        let checked = std::sync::Arc::new(std::sync::Barrier::new(2));
        let other = {
            let resolved = std::sync::Arc::clone(&resolved);
            let checked = std::sync::Arc::clone(&checked);
            std::thread::spawn(move || -> Result<u64, String> {
                // What another test does on its way to rendering any surface.
                let filed =
                    super::test_support::file_one_media_icmp_error().map_err(|e| e.to_string());
                let errors =
                    super::resolve_icmp_media(&crate::rtp::stream_store::StreamStore::new(4))
                        .report()
                        .errors;
                resolved.wait();
                // Keep the quote filed until this test has resolved its own.
                checked.wait();
                super::reset_icmp_evidence();
                filed.map(|()| errors)
            })
        };

        resolved.wait();
        let published = super::icmp_media_findings().report().errors;
        let own = super::resolve_icmp_media(&crate::rtp::stream_store::StreamStore::new(4))
            .report()
            .errors;
        checked.wait();
        let elsewhere = other.join().map_err(|_| "the other thread panicked")??;
        super::reset_icmp_evidence();

        assert_eq!(
            elsewhere, 1,
            "the resolver still answers its own caller honestly about the \
             evidence its thread filed"
        );
        assert_eq!(
            published, 7,
            "another thread's resolve replaced the set this test published"
        );
        assert_eq!(
            own, 0,
            "this thread's resolve counted a quote another thread filed"
        );
        Ok(())
    }
}

/// rtpproxy's control plane on the capture path (RP-WIRE).
///
/// The relay is believed only on the socket the operator named, in both
/// directions: commands TO it and replies FROM it. Each test names its own
/// socket, because the pairing table is keyed by that socket and tests run in
/// parallel.
#[cfg(test)]
mod rtpproxy_control_tests {

    type TestError = Box<dyn std::error::Error>;

    /// Every packet the pipeline classifies returns a `PacketAction`, most of
    /// them `None` or an RTP packet, so the enum's size is paid on the hot
    /// path whatever the variant. The parsed SIP message is boxed so it does
    /// not set that size: clippy's `large_enum_variant` threshold is 200
    /// bytes, and this keeps the whole enum well under it.
    #[test]
    fn packet_action_stays_small() -> Result<(), TestError> {
        let size = std::mem::size_of::<super::PacketAction>();
        assert!(size <= 128, "PacketAction is {size} bytes");
        Ok(())
    }
    use super::{MediaDecrypt, PacketAction, PipelineOptions, classify_packet};
    use crate::capture::parse::{InputOrigin, ParsedPacket, TransportProto};
    use crate::relay::reconcile::RelayLink;
    use crate::rtp::heuristic::RtpHeuristic;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    const PROXY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    fn udp(src: SocketAddr, dst: SocketAddr, text: &str) -> ParsedPacket {
        ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::Utc::now(),
            src_addr: src.ip(),
            dst_addr: dst.ip(),
            src_port: src.port(),
            dst_port: dst.port(),
            transport: TransportProto::Udp,
            payload: text.as_bytes().to_vec().into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: InputOrigin::Wire,
            hep: None,
        }
    }

    fn classify(pp: &ParsedPacket, control: Option<SocketAddr>) -> PacketAction {
        let opts = PipelineOptions {
            rtpproxy_control: control,
            ..PipelineOptions::default()
        };
        classify_packet(
            pp,
            &mut RtpHeuristic::new(),
            &opts,
            &mut MediaDecrypt::default(),
        )
    }

    /// The links a `RelayControl` names, or `None` when it is not one.
    fn relay_links(action: PacketAction) -> Option<Vec<RelayLink>> {
        match action {
            PacketAction::RelayControl(message) => {
                assert_eq!(
                    message.implementation,
                    crate::relay::RelayImplementation::Rtpproxy
                );
                assert_eq!(
                    message.delivery,
                    crate::relay::ControlDelivery::BareDatagram
                );
                Some(message.relay_links)
            }
            _ => None,
        }
    }

    #[test]
    fn a_command_and_its_reply_on_the_named_socket_name_the_relays_media() -> Result<(), TestError>
    {
        let relay: SocketAddr = "10.0.0.40:7722".parse()?;
        let proxy = SocketAddr::new(PROXY, 5060);
        let command = udp(proxy, relay, "p2 U rp-cap-1 192.0.2.10 40000 ftag1\n");
        assert_eq!(
            relay_links(classify(&command, Some(relay))),
            Some(vec![]),
            "the command is control traffic, and names no port on its own"
        );
        let reply = udp(relay, proxy, "p2 49514 10.0.0.40\n");
        assert_eq!(
            relay_links(classify(&reply, Some(relay))),
            Some(vec![RelayLink {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 40)),
                port: 49514,
                call_id: "rp-cap-1".to_owned(),
            }])
        );
        Ok(())
    }

    #[test]
    fn without_a_named_socket_rtpproxy_traffic_is_not_believed() -> Result<(), TestError> {
        let relay: SocketAddr = "10.0.0.40:7723".parse()?;
        let proxy = SocketAddr::new(PROXY, 5060);
        let command = udp(proxy, relay, "p2 U rp-cap-2 192.0.2.10 40000 ftag1\n");
        let reply = udp(relay, proxy, "p2 49514 10.0.0.40\n");
        assert_eq!(relay_links(classify(&command, None)), None);
        assert_eq!(relay_links(classify(&reply, None)), None);
        Ok(())
    }

    #[test]
    fn the_same_port_on_another_host_is_not_the_named_relay() -> Result<(), TestError> {
        let named: SocketAddr = "10.0.0.40:7724".parse()?;
        let other: SocketAddr = "10.0.0.41:7724".parse()?;
        let proxy = SocketAddr::new(PROXY, 5060);
        let command = udp(proxy, other, "p2 U rp-cap-3 192.0.2.10 40000 ftag1\n");
        let reply = udp(other, proxy, "p2 49514 10.0.0.41\n");
        assert_eq!(relay_links(classify(&command, Some(named))), None);
        assert_eq!(relay_links(classify(&reply, Some(named))), None);
        Ok(())
    }

    #[test]
    fn a_named_link_attributes_the_media_that_arrives_afterwards() -> Result<(), TestError> {
        use crate::rtp::parser::RtpHeader;
        use crate::rtp::stream_store::{EndpointAssertion, StreamStore};

        let relay: SocketAddr = "10.0.0.40:7725".parse()?;
        let proxy = SocketAddr::new(PROXY, 5060);
        let mut store = StreamStore::new(1000);
        for pp in [
            udp(proxy, relay, "a1 U rp-cap-4 192.0.2.10 40000 ftag1\n"),
            udp(relay, proxy, "a1 49514 10.0.0.40\n"),
        ] {
            if let PacketAction::RelayControl(message) = classify(&pp, Some(relay)) {
                super::apply_relay_control(&mut store, &message, pp.input_origin, pp.timestamp);
            }
        }

        let mut media = udp("192.0.2.30:20000".parse()?, "10.0.0.40:49514".parse()?, "");
        media.payload = vec![0u8; 12 + 160].into();
        let rtp = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 160,
            ssrc: 0x0BAD_CAFE,
            payload_offset: 12,
        };
        store.process_rtp(&media, &rtp, media.timestamp);

        let named: Vec<_> = store.streams_for("rp-cap-4").collect();
        assert_eq!(named.len(), 1, "the relay's port names the call's media");
        assert_eq!(
            named[0].dialog_assertion,
            Some(EndpointAssertion::media_relay(
                crate::relay::RelayImplementation::Rtpproxy,
                crate::relay::ControlDelivery::BareDatagram,
            )),
            "rtpproxy asserted this over a bare datagram, and says so"
        );
        Ok(())
    }
}

#[cfg(test)]
mod sdp_links_of_tests {
    //! `sdp_links_of`: what a `--cores` worker learns from a copy of a
    //! packet another worker owns.

    use super::*;
    use crate::capture::parse::{ParsedPacket, TransportProto};
    use std::net::{IpAddr, Ipv4Addr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// An INVITE offering PCMU on 192.0.2.7:20000, as UDP between `port`s.
    fn invite(port: u16) -> ParsedPacket {
        let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.7\r\ns=-\r\nc=IN IP4 192.0.2.7\r\n\
                   t=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        let sip = format!(
            "INVITE sip:bob@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:{port};branch=z9hG4bKs1\r\n\
             From: <sip:alice@example.com>;tag=s1\r\nTo: <sip:bob@example.com>\r\n\
             Call-ID: links-of@test\r\nCSeq: 1 INVITE\r\n\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        );
        ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::Utc::now(),
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: port,
            dst_port: port,
            transport: TransportProto::Udp,
            payload: sip.into_bytes().into(),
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

    /// The options a `--cores` run with the default port range uses.
    fn opts() -> PipelineOptions {
        PipelineOptions {
            sip_portrange: Some((5060, 5061)),
            ..PipelineOptions::default()
        }
    }

    /// A copy yields exactly the links the full classifier derives from the
    /// same packet.
    #[test]
    fn a_copy_learns_the_links_the_classifier_derives() -> Result<(), TestError> {
        let pp = invite(5060);
        let links = sdp_links_of(&pp, &opts());
        assert_eq!(links.len(), 1, "one audio endpoint: {links:?}");
        assert_eq!(
            (links[0].0, links[0].1, links[0].2.as_str()),
            (
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                20000,
                "links-of@test"
            )
        );
        let mut heur = crate::rtp::heuristic::RtpHeuristic::new();
        let mut decrypt = MediaDecrypt::default();
        let PacketAction::Sip { sdp_links, .. } =
            classify_packet(&pp, &mut heur, &opts(), &mut decrypt)
        else {
            return Err("the classifier reads the INVITE as SIP".into());
        };
        // `SdpMedia` has no `PartialEq`; its `Debug` names every field.
        assert_eq!(format!("{links:?}"), format!("{sdp_links:?}"));
        Ok(())
    }

    /// A copy outside `--portrange` yields nothing and records nothing: the
    /// worker that owns the packet records the skip, once.
    #[test]
    #[serial_test::serial(portrange_skips)]
    fn a_copy_outside_the_port_range_learns_and_records_nothing() -> Result<(), TestError> {
        let before = portrange_skip_report();
        assert!(sdp_links_of(&invite(7060), &opts()).is_empty());
        assert_eq!(portrange_skip_report(), before, "no skip recorded");
        Ok(())
    }

    /// A uprobe read was chosen by the probe on a TLS library, not picked out
    /// of a capture holding everything, and the tracefs backend observes no
    /// socket, so its ports are 0. Under the default `--portrange` 5060-5061
    /// `sipnab -N --uprobe-tls` reported every message as SIP outside the
    /// range and analyzed nothing (0.5.299, run as root).
    #[test]
    #[serial_test::serial(portrange_skips)]
    fn a_uprobe_read_is_not_held_to_the_port_range() -> Result<(), TestError> {
        let mut pp = invite(0);
        pp.input_origin = crate::capture::parse::InputOrigin::Uprobe;
        let before = portrange_skip_report();
        let mut heur = crate::rtp::heuristic::RtpHeuristic::new();
        let mut decrypt = MediaDecrypt::default();
        let action = classify_packet(&pp, &mut heur, &opts(), &mut decrypt);
        assert!(
            matches!(action, PacketAction::Sip { .. }),
            "a uprobe INVITE on port 0 must be read as SIP under the default range"
        );
        assert_eq!(
            portrange_skip_report(),
            before,
            "and must not be counted as SIP outside --portrange"
        );
        Ok(())
    }

    /// `--no-dialog` links nothing, as the classifier links nothing.
    #[test]
    fn a_copy_under_no_dialog_learns_nothing() -> Result<(), TestError> {
        let o = PipelineOptions {
            no_dialog: true,
            ..opts()
        };
        assert!(sdp_links_of(&invite(5060), &o).is_empty());
        Ok(())
    }
}

/// DEF29: under `--hep-parse`, a relay claim read off a capture interface
/// must never take the HEP listener's trust.
///
/// The listener's posture (`--hep-auth-mode plain|hmac`) describes a check the
/// listener made on what was SENT to it. A HEP wrapper `--hep-parse` unwraps
/// off an interface or a pcap was on its way to another collector and reached
/// no listener on this run, so nothing checked it. The unwrap marks its
/// addressing `InputOrigin::Hep` (the sender asserted it), and that origin
/// alone must not decide the trust.
///
/// Both tests drive the real path: the sniffed wrapper through
/// [`apply_hep_parse`], [`classify_packet`] and [`apply_relay_control`] into a
/// store, and the delivered message through the network parser the listener
/// hands its packets to. The answer is read with the function
/// `explain_attribution` reports from.
#[cfg(all(test, feature = "hep", feature = "mcp"))]
mod hep_parse_trust_tests {
    use super::{
        MediaDecrypt, PacketAction, PipelineOptions, apply_hep_parse, apply_relay_control,
        classify_packet,
    };
    use crate::capture::parse::{InputOrigin, ParsedPacket, TransportProto};
    use crate::mcp::tools::relay::{DeliveryTrust, classify};
    use crate::rtp::heuristic::RtpHeuristic;
    use crate::rtp::stream_store::StreamStore;
    use std::net::{IpAddr, Ipv4Addr};

    type TestError = Box<dyn std::error::Error>;

    /// The media address the control message names.
    const MEDIA: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 40));
    /// The media port the control message names.
    const MEDIA_PORT: u16 = 38664;
    /// The correlation id naming the call.
    const CALL: &str = "def29-call";

    /// A relay control reply naming `MEDIA:MEDIA_PORT` in its SDP.
    fn control_body() -> Vec<u8> {
        let sdp = format!("v=0\r\nc=IN IP4 {MEDIA}\r\nm=audio {MEDIA_PORT} RTP/AVP 0");
        format!("ck d3:sdp{}:{sdp}6:result2:oke", sdp.len()).into_bytes()
    }

    /// A HEP v3 datagram mirroring `control_body()`, with a correlation id.
    fn hep_wrapper() -> Result<Vec<u8>, TestError> {
        let endpoint = crate::capture::hep::HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
            src_port: 40000,
            dst_port: 2223,
            transport: TransportProto::Udp,
        };
        let mut bytes = crate::capture::hep::build_hep_v3(
            &endpoint,
            chrono::Utc::now(),
            crate::capture::hep::HepProtocol::Unknown(crate::rtpengine::NG_HEP_CAPTURE_PROTO),
            2001,
            None,
            &control_body(),
        );
        // `build_hep_v3` writes no correlation chunk: append chunk 0x0011 and
        // grow the total-length field at offset 4 with it.
        let body = CALL.as_bytes();
        let len = u16::try_from(6 + body.len()).map_err(|e| format!("chunk fits: {e:?}"))?;
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0x0011u16.to_be_bytes());
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(body);
        let total = u16::try_from(bytes.len()).map_err(|e| format!("datagram fits: {e:?}"))?;
        bytes[4..6].copy_from_slice(&total.to_be_bytes());
        Ok(bytes)
    }

    /// Classify `pp`, apply its relay claim to a fresh store, and return what
    /// `explain_attribution` reports for the named endpoint under a listener
    /// configured as `configured`.
    fn trust_of(pp: &ParsedPacket, configured: DeliveryTrust) -> Result<DeliveryTrust, TestError> {
        let action = classify_packet(
            pp,
            &mut RtpHeuristic::new(),
            &PipelineOptions::default(),
            &mut MediaDecrypt::default(),
        );
        let PacketAction::RelayControl(message) = action else {
            return Err("positive control: the packet must read as relay control".into());
        };
        let mut store = StreamStore::new(64);
        apply_relay_control(&mut store, &message, pp.input_origin, pp.timestamp);
        let provenance = store
            .sdp_endpoint_provenance(MEDIA, MEDIA_PORT)
            .ok_or("positive control: the relay claim must reach the store")?;
        Ok(classify(
            provenance.asserted_by,
            provenance.origin,
            configured,
        ))
    }

    /// A wrapper sniffed on the HEP mirror port and unwrapped by
    /// `--hep-parse` is `port-gated-only` under every listener posture.
    #[test]
    fn a_relay_claim_hep_parse_unwrapped_off_an_interface_never_takes_the_listeners_trust()
    -> Result<(), TestError> {
        let sniffed = ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::Utc::now(),
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30)),
            src_port: 57661,
            dst_port: 9060,
            transport: TransportProto::Udp,
            payload: hep_wrapper()?.into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: InputOrigin::Wire,
            hep: None,
        };
        let inner = apply_hep_parse(&sniffed, true)
            .ok_or("a HEP wrapper with a UDP IP protocol unwraps")?
            .into_owned();
        assert!(
            inner
                .hep
                .as_ref()
                .is_some_and(|h| h.sniffed_on_port == Some(9060)),
            "positive control: the unwrap records the wrapper was sniffed"
        );
        for configured in [DeliveryTrust::HmacVerified, DeliveryTrust::PlainSecret] {
            assert_eq!(
                trust_of(&inner, configured)?,
                DeliveryTrust::PortGatedOnly,
                "a wrapper read off an interface under a {configured:?} listener: \
                 the listener never saw this datagram"
            );
        }
        Ok(())
    }

    /// The other half: a message the `--hep-listen` socket delivered keeps the
    /// posture the listener checked. Without it, a fix that downgraded every
    /// HEP claim would pass the test above.
    #[test]
    fn a_relay_claim_the_hep_listener_delivered_takes_its_trust() -> Result<(), TestError> {
        // The shape the listener hands the network parser (`hep_to_packet`):
        // the bare control body, the HEP-asserted addressing, and the
        // wrapper's metadata with no sniffed port.
        let packet = crate::capture::packet::Packet::with_pre_parsed(
            chrono::Utc::now(),
            control_body(),
            Some("hep:192.0.2.11".to_string()),
            crate::capture::packet::PreParsed {
                src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
                dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
                src_port: 40000,
                dst_port: 2223,
                ip_protocol: 17,
                hep: Some(crate::capture::packet::HepOrigin {
                    protocol: crate::rtpengine::NG_HEP_CAPTURE_PROTO,
                    correlation_id: Some(CALL.to_string()),
                    sniffed_on_port: None,
                    json_event: false,
                    capture_id: None,
                }),
                vcon: None,
            },
        );
        let delivered = crate::capture::parse::parse_packet(&packet)
            .map_err(|e| format!("the delivered packet parses: {e:?}"))?;
        assert_eq!(delivered.input_origin, InputOrigin::Hep, "positive control");
        for configured in [DeliveryTrust::HmacVerified, DeliveryTrust::PlainSecret] {
            assert_eq!(
                trust_of(&delivered, configured)?,
                configured,
                "a message the {configured:?} listener admitted is worth what it checked"
            );
        }
        Ok(())
    }
}

/// Which engine an `offer` or `delete` reached, read from each way sipnab
/// sees one: a captured request, a HEP copy the listener delivered, and a HEP
/// copy sniffed on its way to another collector.
#[cfg(all(test, feature = "hep"))]
mod engine_sighting_claim_tests {
    use super::*;
    use crate::capture::parse::InputOrigin;
    use crate::relay_vocab::{EngineIdentity, EngineSighting, EngineVerb};
    use std::net::SocketAddr;

    type TestError = Box<dyn std::error::Error>;

    const OFFER: &[u8] = b"c2 d7:call-id18:e1@example.invalid7:command5:offer8:from-tag2:fte";
    const DELETE: &[u8] = b"c7 d7:call-id18:e1@example.invalid7:command6:delete8:from-tag2:fte";
    const REPLY: &[u8] = b"c2 d3:sdp3:v=06:result2:oke";

    use crate::test_utils::udp_parsed as udp;

    /// What classifying `pp` says: `None` when it is not relay control, else
    /// the sighting it carries, if any.
    fn claim(pp: &ParsedPacket, port: Option<u16>) -> Option<Option<(String, EngineSighting)>> {
        let opts = PipelineOptions {
            ng_control_port: port,
            ..PipelineOptions::default()
        };
        match classify_packet(
            pp,
            &mut rtp::heuristic::RtpHeuristic::new(),
            &opts,
            &mut MediaDecrypt::default(),
        ) {
            PacketAction::RelayControl(m) => Some(m.engine_sighting.map(|seen| *seen)),
            _ => None,
        }
    }

    fn proxy() -> Result<SocketAddr, TestError> {
        Ok("192.0.2.30:40000".parse()?)
    }

    fn engine() -> Result<SocketAddr, TestError> {
        Ok("192.0.2.6:2223".parse()?)
    }

    /// A captured `offer` and `delete` on the `--rtpengine-control` port
    /// name the address they were sent to as the call's engine, whichever
    /// host that is.
    #[test]
    fn a_captured_request_on_the_control_port_names_the_engine_it_was_sent_to()
    -> Result<(), TestError> {
        let got = claim(&udp(proxy()?, engine()?, OFFER), Some(2223));
        assert_eq!(
            got,
            Some(Some((
                "e1@example.invalid".to_string(),
                EngineSighting {
                    at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
                    engine: EngineIdentity::ListenNg(engine()?),
                    verb: EngineVerb::Offer,
                    reported_listen_ng: None,
                    frame: None,
                }
            ))),
            "a captured offer names the engine it was sent to"
        );
        let got = claim(&udp(proxy()?, engine()?, DELETE), Some(2223));
        assert_eq!(
            got.flatten().map(|(_, s)| s.verb),
            Some(EngineVerb::Delete),
            "a captured delete is a sighting too"
        );
        Ok(())
    }

    /// The engine's reply on the control port is control traffic and names
    /// no engine; an `ng` request on another port, or with no control port
    /// named, is not believed at all.
    #[test]
    fn only_the_control_port_is_believed_and_a_reply_names_no_engine() -> Result<(), TestError> {
        assert_eq!(
            claim(&udp(engine()?, proxy()?, REPLY), Some(2223)),
            Some(None),
            "the reply is claimed as control and names no engine"
        );
        let elsewhere: SocketAddr = "192.0.2.6:2224".parse()?;
        assert_eq!(
            claim(&udp(proxy()?, elsewhere, OFFER), Some(2223)),
            None,
            "an offer on another port is not believed"
        );
        assert_eq!(
            claim(&udp(proxy()?, engine()?, OFFER), None),
            None,
            "with no control port named, a captured offer is not believed"
        );
        Ok(())
    }

    /// A HEP copy the listener delivered names its engine by the capture id,
    /// and carries the destination chunk as the reported `listen-ng`; a copy
    /// with no capture id names no engine.
    #[test]
    fn a_delivered_hep_copy_names_its_engine_by_capture_id() -> Result<(), TestError> {
        let reported: SocketAddr = "127.0.0.1:2223".parse()?;
        let mut pp = udp(proxy()?, reported, OFFER);
        pp.input_origin = InputOrigin::Hep;
        pp.hep = Some(crate::capture::packet::HepOrigin {
            protocol: crate::rtpengine::NG_HEP_CAPTURE_PROTO,
            correlation_id: Some("e1@example.invalid".to_string()),
            sniffed_on_port: None,
            json_event: false,
            capture_id: Some(2002),
        });
        let got = claim(&pp, None).flatten();
        assert_eq!(
            got.map(|(c, s)| (c, s.engine, s.reported_listen_ng)),
            Some((
                "e1@example.invalid".to_string(),
                EngineIdentity::HomerId(2002),
                Some(reported)
            )),
            "a delivered copy names its engine by capture id"
        );
        if let Some(hep) = pp.hep.as_mut() {
            hep.capture_id = None;
        }
        assert_eq!(
            claim(&pp, None),
            Some(None),
            "a copy with no capture id is control traffic naming no engine"
        );
        Ok(())
    }

    /// The live path records a captured offer's engine on the dialog store,
    /// where every relay surface reads a call's evidence; `--no-dialog` opts
    /// out, as it does for every other call association.
    #[test]
    fn the_live_path_records_the_engine_on_the_dialog_store() -> Result<(), TestError> {
        let run = |no_dialog: bool| -> Result<usize, TestError> {
            let ds = Arc::new(RwLock::new(DialogStore::new(16, false)));
            let ss = Arc::new(RwLock::new(StreamStore::new(16)));
            let opts = PipelineOptions {
                ng_control_port: Some(2223),
                no_dialog,
                ..PipelineOptions::default()
            };
            process_packet(
                &udp(proxy()?, engine()?, OFFER),
                &ds,
                &ss,
                &mut rtp::heuristic::RtpHeuristic::new(),
                &opts,
                &mut MediaDecrypt::default(),
                None,
            );
            let n = ds.read().engine_sightings("e1@example.invalid").len();
            Ok(n)
        };
        assert_eq!(run(false)?, 1, "the live path records the engine");
        assert_eq!(run(true)?, 0, "--no-dialog records none");
        Ok(())
    }

    /// A HEP copy sniffed on the HEP port names its engine; one sniffed off
    /// it is refused by the port gate and names none.
    #[test]
    fn a_sniffed_hep_copy_names_its_engine_only_on_the_hep_port() -> Result<(), TestError> {
        let ep = crate::capture::hep::HepEndpoint {
            src_addr: proxy()?.ip(),
            dst_addr: std::net::IpAddr::from([127, 0, 0, 1]),
            src_port: proxy()?.port(),
            dst_port: 2223,
            transport: TransportProto::Udp,
        };
        let datagram = crate::capture::hep::build_hep_v3_correlated(
            &ep,
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            crate::capture::hep::HepProtocol::Unknown(crate::rtpengine::NG_HEP_CAPTURE_PROTO),
            2003,
            None,
            Some(b"e1@example.invalid"),
            OFFER,
        );
        let collector: SocketAddr = "192.0.2.60:9060".parse()?;
        let got = claim(&udp(engine()?, collector, &datagram), None).flatten();
        assert_eq!(
            got.map(|(c, s)| (c, s.engine)),
            Some((
                "e1@example.invalid".to_string(),
                EngineIdentity::HomerId(2003)
            )),
            "a copy sniffed on the HEP port names its engine"
        );
        let off: SocketAddr = "192.0.2.60:9061".parse()?;
        assert_eq!(
            claim(&udp(engine()?, off, &datagram), None),
            Some(None),
            "a copy off the HEP port names no engine"
        );
        Ok(())
    }

    /// An IPv4 header and a UDP header around `payload`, from `src` to
    /// `dst`. sipnab does not verify the checksums it reads, so they are 0.
    fn ipv4_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, TestError> {
        let (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            return Err("IPv4 only".into());
        };
        let total = u16::try_from(20 + 8 + payload.len())?;
        let mut f = vec![0x45, 0];
        f.extend_from_slice(&total.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        f.extend_from_slice(&s.octets());
        f.extend_from_slice(&d.octets());
        f.extend_from_slice(&src.port().to_be_bytes());
        f.extend_from_slice(&dst.port().to_be_bytes());
        f.extend_from_slice(&u16::try_from(8 + payload.len())?.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);
        Ok(f)
    }

    /// `inner` inside GRE (RFC 2784, no options) inside IPv4 from `src` to
    /// `dst`: what the outer interface of a GRE tunnel carries.
    fn ipv4_gre(src: [u8; 4], dst: [u8; 4], inner: &[u8]) -> Result<Vec<u8>, TestError> {
        let total = u16::try_from(20 + 4 + inner.len())?;
        let mut f = vec![0x45, 0];
        f.extend_from_slice(&total.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0, 0, 64, 47, 0, 0]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&[0, 0, 0x08, 0x00]);
        f.extend_from_slice(inner);
        Ok(f)
    }

    /// A Linux cooked capture v2 header (`-d any`): the protocol, the index
    /// of the interface the frame crossed, and its ARPHRD type.
    fn sll2(ifindex: u32, arphrd: u16, ip: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&ifindex.to_be_bytes());
        f.extend_from_slice(&arphrd.to_be_bytes());
        f.push(4); // sent by this host
        f.push(0); // no link-layer address: a tunnel has none
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(ip);
        f
    }

    /// A Linux cooked capture v1 header, as older libpcap writes `-i any`.
    fn sll(arphrd: u16, ip: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&4u16.to_be_bytes()); // sent by this host
        f.extend_from_slice(&arphrd.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(ip);
        f
    }

    /// The engine a captured frame of `link_type` names, read the way a live
    /// capture reads it: `parse_packet`, then the classifier.
    fn engine_of(frame: Vec<u8>, link_type: i32) -> Result<Option<EngineIdentity>, TestError> {
        let len = frame.len();
        let pkt = crate::capture::packet::Packet::new(
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            frame,
            len,
            len,
            None,
            link_type,
        );
        let pp = crate::capture::parse::parse_packet(&pkt)?;
        Ok(claim(&pp, Some(2223)).flatten().map(|(_, s)| s.engine))
    }

    /// `-d any` on the proxy's host: one capture sees the requests the proxy
    /// sends to an engine on the LAN (eth0, ARPHRD_ETHER) and to an engine
    /// reached through a tunnel (ARPHRD_IPGRE, and ARPHRD_NONE as WireGuard
    /// and tun report), in SLL2 and SLL alike. Each request names the address
    /// it was sent to.
    #[test]
    fn any_interface_names_each_engine_by_the_address_the_proxy_sent_to() -> Result<(), TestError> {
        let lan: SocketAddr = "192.0.2.5:2223".parse()?;
        let remote: SocketAddr = "198.51.100.2:2223".parse()?;
        let to_lan = ipv4_udp(proxy()?, lan, OFFER)?;
        let to_remote = ipv4_udp("198.51.100.1:40000".parse()?, remote, OFFER)?;
        for (frame, link, what, want) in [
            (sll2(2, 1, &to_lan), 276, "SLL2 eth0", lan),
            (sll2(9, 778, &to_remote), 276, "SLL2 GRE tunnel", remote),
            (
                sll2(11, 0xFFFE, &to_remote),
                276,
                "SLL2 WireGuard or tun",
                remote,
            ),
            (sll(1, &to_lan), 113, "SLL eth0", lan),
            (sll(778, &to_remote), 113, "SLL GRE tunnel", remote),
        ] {
            assert_eq!(
                engine_of(frame, link)?,
                Some(EngineIdentity::ListenNg(want)),
                "{what}: the engine is the address the request was sent to"
            );
        }
        Ok(())
    }

    /// The outer interface of a GRE or IP-in-IP tunnel carries the same
    /// request inside the tunnel's header. sipnab opens it and names the
    /// inner destination, never the tunnel's far end, so `-d any`, which sees
    /// both copies, names one engine.
    #[test]
    fn a_request_inside_gre_names_the_inner_destination() -> Result<(), TestError> {
        let remote: SocketAddr = "198.51.100.2:2223".parse()?;
        let inner = ipv4_udp("198.51.100.1:40000".parse()?, remote, OFFER)?;
        let outer = ipv4_gre([203, 0, 113, 1], [203, 0, 113, 2], &inner)?;
        assert_eq!(
            engine_of(sll2(2, 1, &outer), 276)?,
            Some(EngineIdentity::ListenNg(remote)),
            "the inner destination, not 203.0.113.2"
        );
        // IP-in-IP (protocol 4): the inner packet follows the outer header.
        let total = u16::try_from(20 + inner.len())?;
        let mut ipip = vec![0x45, 0];
        ipip.extend_from_slice(&total.to_be_bytes());
        ipip.extend_from_slice(&[0, 0, 0, 0, 64, 4, 0, 0, 203, 0, 113, 1, 203, 0, 113, 2]);
        ipip.extend_from_slice(&inner);
        assert_eq!(
            engine_of(sll2(2, 1, &ipip), 276)?,
            Some(EngineIdentity::ListenNg(remote)),
            "IP-in-IP: the inner destination, not 203.0.113.2"
        );
        Ok(())
    }
}

/// A WebSocket data frame over the 64 KB limit on a WebSocket port is named
/// for counting rather than lost in silence (backlog IMPORT-V6
/// "WebSocket frame >64KB → drop and WARN").
#[cfg(test)]
mod ws_oversize_tests {
    use super::*;
    use crate::capture::parse::{ParsedPacket, TransportProto};
    use std::net::{IpAddr, Ipv4Addr};

    type TestError = Box<dyn std::error::Error>;

    /// A TCP packet 192.0.2.1:`src` -> 192.0.2.2:`dst` carrying `payload`.
    fn tcp(src: u16, dst: u16, payload: Vec<u8>) -> ParsedPacket {
        ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::DateTime::UNIX_EPOCH,
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: src,
            dst_port: dst,
            transport: TransportProto::Tcp,
            payload: payload.into(),
            ip_id: None,
            tcp_seq: Some(1),
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 6,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        }
    }

    /// The head of a text frame declaring `declared` bytes, then 64 bytes.
    fn oversized(declared: u64) -> Vec<u8> {
        let mut f = vec![0x81, 127];
        f.extend_from_slice(&declared.to_be_bytes());
        f.extend_from_slice(&[b'x'; 64]);
        f
    }

    /// A whole text frame carrying a SIP OPTIONS request.
    fn sip_frame() -> Vec<u8> {
        let sip = b"OPTIONS sip:a@example.com SIP/2.0\r\nCall-ID: ws@example.com\r\n\r\n";
        let mut f = vec![0x81, sip.len() as u8];
        f.extend_from_slice(sip);
        f
    }

    fn oversized_of(pp: &ParsedPacket) -> Option<u64> {
        match websocket_sip(pp) {
            Some(WebSocketSip::Oversized(n)) => Some(n),
            _ => None,
        }
    }

    macro_rules! port_case {
        ($name:ident, $src:expr, $dst:expr, $declared:expr, $want:expr) => {
            #[test]
            fn $name() -> Result<(), TestError> {
                let pp = tcp($src, $dst, oversized($declared));
                assert_eq!(oversized_of(&pp), $want, "{} -> {}", $src, $dst);
                Ok(())
            }
        };
    }

    // Success: on a WebSocket port, either direction.
    port_case!(to_port_8080, 50_000, 8080, 70_000, Some(70_000));
    port_case!(from_port_8080, 8080, 50_000, 70_000, Some(70_000));
    port_case!(to_port_443, 50_001, 443, 1 << 20, Some(1 << 20));
    port_case!(to_port_80, 50_002, 80, 65_537, Some(65_537));
    port_case!(to_port_8443, 50_003, 8443, 200_000, Some(200_000));

    // Failure: outside the port set, the bytes are not taken for WebSocket.
    port_case!(off_the_port_set, 50_000, 9999, 70_000, None);
    port_case!(sip_port_is_not_a_websocket_port, 5060, 5060, 70_000, None);
    port_case!(at_the_limit_is_not_oversized, 50_000, 8080, 65_536, None);

    macro_rules! frame_case {
        ($name:ident, $frame:expr, $want:expr) => {
            #[test]
            fn $name() -> Result<(), TestError> {
                let pp = tcp(50_100, 8080, $frame);
                assert_eq!(oversized_of(&pp), $want, "on port 8080");
                Ok(())
            }
        };
    }

    /// `oversized(n)` with its first byte replaced.
    fn with_byte0(byte0: u8, declared: u64) -> Vec<u8> {
        let mut f = oversized(declared);
        f[0] = byte0;
        f
    }

    /// `oversized(n)` with a mask bit and key.
    fn masked(declared: u64) -> Vec<u8> {
        let mut f = vec![0x81, 0x80 | 127];
        f.extend_from_slice(&declared.to_be_bytes());
        f.extend_from_slice(&[9, 9, 9, 9]);
        f
    }

    // Success: each data frame shape is named on a WebSocket port.
    frame_case!(
        binary_frame_on_the_port,
        with_byte0(0x82, 80_000),
        Some(80_000)
    );
    frame_case!(
        masked_client_frame_on_the_port,
        masked(90_000),
        Some(90_000)
    );
    frame_case!(
        unfinished_first_fragment_on_the_port,
        with_byte0(0x01, 70_000),
        Some(70_000)
    );
    frame_case!(
        a_gibibyte_frame_on_the_port,
        oversized(1 << 30),
        Some(1 << 30)
    );

    // Failure: a frame that is not an oversized data frame is not named.
    frame_case!(close_frame_on_the_port, with_byte0(0x88, 80_000), None);
    frame_case!(continuation_on_the_port, with_byte0(0x80, 80_000), None);
    frame_case!(rsv_bit_on_the_port, with_byte0(0xC1, 80_000), None);
    frame_case!(
        a_small_sip_frame_on_the_port_is_not_oversized,
        sip_frame(),
        None
    );

    // Edge: a head cut short, or nothing at all.
    frame_case!(
        a_head_cut_short_on_the_port,
        oversized(80_000)[..7].to_vec(),
        None
    );
    frame_case!(an_empty_payload_on_the_port, Vec::new(), None);

    /// UDP is never WebSocket.
    #[test]
    fn udp_is_never_oversized_websocket() -> Result<(), TestError> {
        let mut pp = tcp(50_000, 8080, oversized(70_000));
        pp.transport = TransportProto::Udp;
        assert_eq!(oversized_of(&pp), None, "UDP");
        Ok(())
    }

    /// A whole SIP frame on the port is still analyzed.
    #[test]
    fn a_normal_frame_is_still_unwrapped() -> Result<(), TestError> {
        let pp = tcp(50_000, 8080, sip_frame());
        assert!(
            matches!(websocket_sip(&pp), Some(WebSocketSip::OnPort(_))),
            "an ordinary SIP frame must unwrap"
        );
        Ok(())
    }

    /// The unwrap returns nothing for the oversized frame: it is dropped.
    #[test]
    fn the_unwrap_drops_the_oversized_frame() -> Result<(), TestError> {
        let pp = tcp(50_000, 8080, oversized(70_000));
        assert_eq!(
            crate::capture::untallied(|| try_websocket_unwrap(&pp)),
            None,
            "dropped"
        );
        Ok(())
    }

    /// The SDP link reader learns nothing from it.
    #[test]
    fn sdp_links_of_an_oversized_frame_are_empty() -> Result<(), TestError> {
        let pp = tcp(50_000, 8080, oversized(70_000));
        let opts = PipelineOptions::default();
        assert!(sdp_links_of(&pp, &opts).is_empty(), "no SDP");
        Ok(())
    }

    /// The warning names the declared size, the limit and the total.
    #[test]
    fn the_warning_names_size_limit_and_total() -> Result<(), TestError> {
        let text = ws_oversize_warning(70_000, 3);
        for needle in ["70000", "65536", "3 frame(s) dropped so far"] {
            assert!(text.contains(needle), "missing {needle:?}: {text}");
        }
        Ok(())
    }

    /// The warning says the SIP in the frame is not analyzed.
    #[test]
    fn the_warning_says_what_is_lost() -> Result<(), TestError> {
        let text = ws_oversize_warning(1 << 20, 1);
        assert!(text.contains("not analyzed"), "{text}");
        Ok(())
    }
}

/// A SIP message's SDP is parsed once on its way to the dialog store:
/// classification parses it for the media links and hands the result on in
/// [`ClassifiedPacket`], beside the public `PacketAction::Sip`, and the store's
/// SDP timeline takes it from there.
#[cfg(all(test, feature = "native"))]
mod sdp_once_tests {
    use super::*;
    use crate::capture::parse::{ParsedPacket, TransportProto};
    use crate::sip::sdp::{SdpRead, sdp_parses_during};
    use std::net::{IpAddr, Ipv4Addr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A UDP `ParsedPacket` from 10.0.0.1:5060 to 10.0.0.2:5060 carrying
    /// `payload`, at one fixed time so two runs build equal dialogs.
    fn packet(payload: &[u8]) -> ParsedPacket {
        ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap_or_default(),
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
            payload: payload.to_vec().into(),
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

    /// A SIP message with `body` as `content_type` (no header when `None`).
    fn message(start: &str, cseq: &str, content_type: Option<&str>, body: &str) -> Vec<u8> {
        let mut text = format!(
            "{start}\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-once\r\n\
             From: <sip:alice@example.com>;tag=a\r\n\
             To: <sip:bob@example.com>;tag=b\r\n\
             Call-ID: sdp-once@example.com\r\n\
             CSeq: {cseq}\r\n"
        );
        if let Some(ct) = content_type {
            text.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        text.into_bytes()
    }

    /// An audio offer or answer on `port`.
    fn sdp(port: u16, direction: &str) -> String {
        format!(
            "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na={direction}\r\n"
        )
    }

    /// The offer, the answer and a re-INVITE putting the call on hold.
    fn call() -> Vec<Vec<u8>> {
        vec![
            message(
                "INVITE sip:bob@example.com SIP/2.0",
                "1 INVITE",
                Some("application/sdp"),
                &sdp(40000, "sendrecv"),
            ),
            message(
                "SIP/2.0 200 OK",
                "1 INVITE",
                Some("application/sdp"),
                &sdp(40002, "sendrecv"),
            ),
            message(
                "INVITE sip:bob@example.com SIP/2.0",
                "2 INVITE",
                Some("application/sdp"),
                &sdp(40000, "sendonly"),
            ),
        ]
    }

    /// Classify every message of `messages` with `opts`, keeping the SDP.
    fn classify_all(messages: &[Vec<u8>], opts: &PipelineOptions) -> Vec<ClassifiedPacket> {
        let mut heur = rtp::heuristic::RtpHeuristic::new();
        messages
            .iter()
            .map(|m| {
                classify_packet_read(&packet(m), &mut heur, opts, &mut MediaDecrypt::default())
            })
            .collect()
    }

    /// Classify every message of `messages` with the public classifier.
    fn classify_all_public(messages: &[Vec<u8>], opts: &PipelineOptions) -> Vec<PacketAction> {
        let mut heur = rtp::heuristic::RtpHeuristic::new();
        messages
            .iter()
            .map(|m| classify_packet(&packet(m), &mut heur, opts, &mut MediaDecrypt::default()))
            .collect()
    }

    /// A `Sip` action's Call-ID and the `(address, port)` of each link.
    type SipSummary = (Option<String>, Vec<(IpAddr, u16)>);

    /// The Call-ID and link ends of a `Sip` action, for comparing two
    /// classifications; `None` for any other action.
    fn sip_summary(action: &PacketAction) -> Option<SipSummary> {
        match action {
            PacketAction::Sip { msg, sdp_links } => Some((
                msg.call_id().map(str::to_owned),
                sdp_links
                    .iter()
                    .map(|(ip, port, _, _)| (*ip, *port))
                    .collect(),
            )),
            _ => None,
        }
    }

    /// Feed `messages` through the live applier and return the dialog store.
    fn live_store(messages: &[Vec<u8>]) -> DialogStore {
        let dialogs = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let streams = Arc::new(RwLock::new(StreamStore::new(100)));
        let mut heur = rtp::heuristic::RtpHeuristic::new();
        let opts = PipelineOptions::default();
        for m in messages {
            process_packet(
                &packet(m),
                &dialogs,
                &streams,
                &mut heur,
                &opts,
                &mut MediaDecrypt::default(),
                None,
            );
        }
        std::mem::replace(&mut *dialogs.write(), DialogStore::new(1, false))
    }

    /// The dialog's SDP timeline, as text, for comparing two stores.
    fn timeline(store: &DialogStore) -> Result<String, TestError> {
        let d = store
            .get("sdp-once@example.com")
            .ok_or("the call opens a dialog")?;
        Ok(format!("{:?}", d.sdp_timeline))
    }

    #[test]
    fn the_live_path_parses_each_messages_sdp_once() {
        let messages = call();
        let (parses, _) = sdp_parses_during(|| live_store(&messages));
        assert_eq!(parses, 3, "three messages with SDP, each parsed once");
    }

    /// The SDP `classified` hands on, when it is a SIP message.
    fn sdp_of(classified: Option<&ClassifiedPacket>) -> Result<&SdpRead, TestError> {
        match classified {
            Some(ClassifiedPacket {
                action: PacketAction::Sip { .. },
                sdp,
            }) => Ok(sdp),
            _ => Err("the message classifies as SIP".into()),
        }
    }

    #[test]
    fn the_public_classifier_gives_the_action_the_internal_one_gives() -> Result<(), TestError> {
        let mut messages = call();
        messages.push(message(
            "BYE sip:bob@example.com SIP/2.0",
            "3 BYE",
            None,
            "",
        ));
        let opts = PipelineOptions::default();
        let internal: Vec<_> = classify_all(&messages, &opts)
            .iter()
            .map(|c| sip_summary(&c.action))
            .collect();
        let public: Vec<_> = classify_all_public(&messages, &opts)
            .iter()
            .map(sip_summary)
            .collect();
        assert_eq!(internal, public, "the same messages and links");
        assert_eq!(public.len(), 4, "four messages: {public:?}");
        assert!(
            public.iter().all(Option::is_some),
            "all four are SIP: {public:?}"
        );
        Ok(())
    }

    #[test]
    fn the_public_classifier_parses_each_sdp_once() {
        let messages = call();
        let (parses, actions) =
            sdp_parses_during(|| classify_all_public(&messages, &PipelineOptions::default()));
        assert_eq!(
            parses, 3,
            "one parse per message with SDP, as before the SDP was kept"
        );
        assert_eq!(actions.len(), 3, "three actions");
    }

    #[test]
    fn a_packet_that_is_not_sip_hands_on_no_sdp() -> Result<(), TestError> {
        let mut heur = rtp::heuristic::RtpHeuristic::new();
        let mut pp = packet(b"\x80\x00\x00\x01\x00\x00\x00\xa0\x00\x00\x12\x34payload");
        pp.src_port = 40000;
        pp.dst_port = 40002;
        let classified = classify_packet_read(
            &pp,
            &mut heur,
            &PipelineOptions::default(),
            &mut MediaDecrypt::default(),
        );
        assert!(
            !matches!(classified.action, PacketAction::Sip { .. }),
            "an RTP-shaped datagram is not SIP"
        );
        assert!(
            matches!(classified.sdp, SdpRead::Unread),
            "and carries no SDP: {:?}",
            classified.sdp
        );
        Ok(())
    }

    #[test]
    fn classification_hands_on_the_sdp_it_parsed() -> Result<(), TestError> {
        let actions = classify_all(&call()[..1], &PipelineOptions::default());
        let SdpRead::Read(Some(session)) = sdp_of(actions.first())? else {
            return Err(
                format!("the parsed SDP rides along: {:?}", sdp_of(actions.first())?).into(),
            );
        };
        assert_eq!(session.media[0].port, 40000, "the offer's own SDP");
        Ok(())
    }

    #[test]
    fn a_message_without_sdp_hands_on_that_it_has_none() -> Result<(), TestError> {
        let bye = message("BYE sip:bob@example.com SIP/2.0", "3 BYE", None, "");
        let actions = classify_all(&[bye], &PipelineOptions::default());
        let sdp = sdp_of(actions.first())?;
        assert!(
            matches!(sdp, SdpRead::Read(None)),
            "read, and empty: {sdp:?}"
        );
        Ok(())
    }

    #[test]
    fn sdp_that_does_not_parse_is_handed_on_as_none() -> Result<(), TestError> {
        let bad = message(
            "INVITE sip:bob@example.com SIP/2.0",
            "1 INVITE",
            Some("application/sdp"),
            "x=not sdp\r\n",
        );
        let (parses, actions) =
            sdp_parses_during(|| classify_all(&[bad], &PipelineOptions::default()));
        assert_eq!(parses, 1, "the body is tried once");
        let sdp = sdp_of(actions.first())?;
        assert!(
            matches!(sdp, SdpRead::Read(None)),
            "a body that fails to parse is no SDP: {sdp:?}"
        );
        Ok(())
    }

    #[test]
    fn no_dialog_leaves_the_sdp_unread() -> Result<(), TestError> {
        let opts = PipelineOptions {
            no_dialog: true,
            ..PipelineOptions::default()
        };
        let (parses, actions) = sdp_parses_during(|| classify_all(&call()[..1], &opts));
        assert_eq!(parses, 0, "--no-dialog parses no SDP");
        let sdp = sdp_of(actions.first())?;
        assert!(matches!(sdp, SdpRead::Unread), "nothing read it: {sdp:?}");
        Ok(())
    }

    #[test]
    fn the_timeline_from_the_handed_on_sdp_is_the_timeline_from_a_fresh_parse()
    -> Result<(), TestError> {
        let messages = call();
        let live = live_store(&messages);
        let mut fresh = DialogStore::new(100, false);
        for action in classify_all(&messages, &PipelineOptions::default()) {
            if let PacketAction::Sip { msg, .. } = action.action {
                fresh.process_message(*msg);
            }
        }
        assert_eq!(
            timeline(&live)?,
            timeline(&fresh)?,
            "the same offer, answer and hold"
        );
        assert!(
            timeline(&live)?.contains("Hold"),
            "the hold is detected: {}",
            timeline(&live)?
        );
        Ok(())
    }

    #[test]
    fn an_unread_sdp_is_parsed_by_the_store() -> Result<(), TestError> {
        let messages = call();
        let mut store = DialogStore::new(100, false);
        let (parses, ()) = sdp_parses_during(|| {
            for action in classify_all(
                &messages,
                &PipelineOptions {
                    no_dialog: true,
                    ..PipelineOptions::default()
                },
            ) {
                if let ClassifiedPacket {
                    action: PacketAction::Sip { msg, .. },
                    sdp,
                } = action
                {
                    store.process_message_read(*msg, &sdp);
                }
            }
        });
        assert_eq!(parses, 3, "the store parses what nobody read");
        let d = store
            .get("sdp-once@example.com")
            .ok_or("the call opens a dialog")?;
        assert_eq!(d.sdp_timeline.len(), 3, "every SDP is on the timeline");
        Ok(())
    }

    #[test]
    fn the_dialog_store_takes_a_read_sdp_without_parsing_again() -> Result<(), TestError> {
        let messages = call();
        let actions = classify_all(&messages, &PipelineOptions::default());
        let mut store = DialogStore::new(100, false);
        let (parses, ()) = sdp_parses_during(|| {
            for action in actions {
                if let ClassifiedPacket {
                    action: PacketAction::Sip { msg, .. },
                    sdp,
                } = action
                {
                    store.process_message_read(*msg, &sdp);
                }
            }
        });
        assert_eq!(parses, 0, "the store parses nothing it was handed");
        let d = store
            .get("sdp-once@example.com")
            .ok_or("the call opens a dialog")?;
        assert_eq!(d.sdp_timeline.len(), 3, "every SDP is on the timeline");
        Ok(())
    }
}
