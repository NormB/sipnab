// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The sessions answer joined to what sipnab saw: which SIP party each relay
//! tag is, what the capture saw beside what the relay counted, and which
//! verdicts an ask keeps.
//!
//! A relay knows a call by its Call-ID and each side by its SIP tag; sipnab's
//! dialog store holds the same Call-ID with its From-tag and To-tag. A relay
//! tag equal to the dialog's From-tag is the caller, one equal to its To-tag
//! (or to the To-tag of another fork that answered) is the callee, and any
//! other tag is `not_in_dialog`: an early media branch, or a fork sipnab did
//! not see answer. A Call-ID the store does not hold is `dialog_not_seen`.
//!
//! [`agreement`] sets the relay's packet count for a socket beside the
//! capture's for the same call and socket, as a word and never a
//! subtraction: the two tiers count from different moments and different
//! points on the path.
//!
//! [`verdict_filter`] is the one reading of `problems_only` and `verdict`
//! that REST, MCP and the CLI flags share.

use serde::Serialize;

use super::relay_capture::SocketCapture;
use super::relay_sessions::MediaVerdict;

/// Which party to the SIP dialog a relay tag is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub enum Party {
    /// The tag is the dialog's From-tag.
    Caller,
    /// The tag is the dialog's To-tag, or another answered fork's.
    Callee,
    /// sipnab holds the dialog and the tag is neither.
    NotInDialog,
    /// sipnab holds no dialog with this Call-ID.
    DialogNotSeen,
}

impl Party {
    /// The wire word.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Caller => "caller",
            Self::Callee => "callee",
            Self::NotInDialog => "not_in_dialog",
            Self::DialogNotSeen => "dialog_not_seen",
        }
    }
}

/// Whether the relay and the capture both counted media on one socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub enum Agreement {
    /// Both counted packets.
    BothCounted,
    /// The relay counted packets and the capture saw none for this call: the
    /// capture point is not on that path.
    RelayOnly,
    /// The capture saw packets sent to the socket and the relay counted none.
    CaptureOnly,
    /// Neither counted a packet.
    Neither,
}

impl Agreement {
    /// The wire word.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::BothCounted => "both_counted",
            Self::RelayOnly => "relay_only",
            Self::CaptureOnly => "capture_only",
            Self::Neither => "neither",
        }
    }
}

/// What the capture saw sent to one relay socket for one call: the streams
/// linked to the call whose destination is the socket, summed.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct CapturedMedia {
    /// RTP packets.
    pub packets: u64,
    /// Packets missing from the sequence numbers.
    pub lost_packets: u64,
    /// The highest interarrival jitter of those streams, in milliseconds.
    pub jitter_ms: f64,
    /// When the capture saw the newest of those packets, RFC 3339.
    pub last_seen: String,
}

impl CapturedMedia {
    /// The capture's view of a socket, or `None` when it holds no stream of
    /// the call there ("not captured", never 0).
    #[must_use]
    pub fn from_capture(c: &SocketCapture) -> Option<Self> {
        Some(Self {
            packets: c.linked?,
            lost_packets: c.linked_lost.unwrap_or(0),
            jitter_ms: c.linked_jitter_ms.unwrap_or(0.0),
            last_seen: c.linked_last_seen.map(|t| t.to_rfc3339())?,
        })
    }
}

/// What sipnab's dialog store holds for a Call-ID, for [`party_of`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SipParties {
    /// The From-tag.
    pub from_tag: Option<String>,
    /// The To-tag of the dialog, then those of other forks that answered.
    pub to_tags: Vec<String>,
    /// The user part of the From URI.
    pub from_user: Option<String>,
    /// The user part of the To URI.
    pub to_user: Option<String>,
    /// The dialog state, as the dialog surfaces name it.
    pub state: &'static str,
}

/// A Call-ID's SIP parties, `None` when sipnab holds no such dialog.
pub type SipLookup<'a> = dyn Fn(&str) -> Option<SipParties> + 'a;

/// What `store` holds for `call_id`: the one lookup every surface hands
/// [`super::relay_sessions::RelaySessions::attach_sip`].
#[must_use]
pub fn sip_parties(
    store: &crate::sip::dialog_store::DialogStore,
    call_id: &str,
) -> Option<SipParties> {
    let d = store.get(call_id)?;
    Some(SipParties {
        from_tag: d.from_tag.clone(),
        to_tags: d.to_tag.iter().chain(d.forked_answers()).cloned().collect(),
        from_user: d.from_user.clone(),
        to_user: d.to_user.clone(),
        state: d.state().as_str(),
    })
}

/// Which party `tag` is, and that party's SIP user where sipnab holds it.
///
/// The From-tag is checked first: a dialog whose To-tag equals its From-tag
/// (a call to itself through a relay) names the tag the caller.
#[must_use]
pub fn party_of(tag: &str, sip: Option<&SipParties>) -> (Party, Option<String>) {
    let Some(sip) = sip else {
        return (Party::DialogNotSeen, None);
    };
    if sip.from_tag.as_deref() == Some(tag) {
        (Party::Caller, sip.from_user.clone())
    } else if sip.to_tags.iter().any(|t| t == tag) {
        (Party::Callee, sip.to_user.clone())
    } else {
        (Party::NotInDialog, None)
    }
}

/// The agreement word for one socket: `relay` is the packets the relay
/// counted in, `captured` the packets the capture saw sent to it for the
/// call (`None` when it holds no such stream).
///
/// `None` when the relay did not report its count: there is nothing to set
/// the capture beside.
#[must_use]
pub const fn agreement(relay: Option<u64>, captured: Option<u64>) -> Option<Agreement> {
    let Some(relay) = relay else {
        return None;
    };
    let captured = matches!(captured, Some(n) if n > 0);
    Some(match (relay > 0, captured) {
        (true, true) => Agreement::BothCounted,
        (true, false) => Agreement::RelayOnly,
        (false, true) => Agreement::CaptureOnly,
        (false, false) => Agreement::Neither,
    })
}

/// The verdicts `problems_only` keeps: media that never arrived or stopped.
pub const PROBLEM_VERDICTS: [MediaVerdict; 2] =
    [MediaVerdict::NeverReceived, MediaVerdict::Stalled];

/// Every verdict, in the order the words are listed.
const ALL_VERDICTS: [MediaVerdict; 4] = [
    MediaVerdict::NeverReceived,
    MediaVerdict::Stalled,
    MediaVerdict::Flowing,
    MediaVerdict::NotReported,
];

/// The verdicts an ask keeps: those `verdict` names (comma-separated wire
/// words), those `problems_only` names, or both at once; `None` when the ask
/// names neither and every direction is kept.
///
/// # Errors
///
/// A word that is no verdict, a `verdict` naming none, or a `verdict` that
/// `problems_only` leaves nothing of, in words that name the accepted ones.
pub fn verdict_filter(
    problems_only: bool,
    verdict: Option<&str>,
) -> Result<Option<Vec<MediaVerdict>>, String> {
    let words = || {
        ALL_VERDICTS
            .iter()
            .map(|v| v.as_wire_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let named = match verdict {
        None => None,
        Some(text) => {
            let mut out: Vec<MediaVerdict> = Vec::new();
            for word in text.split(',').map(str::trim).filter(|w| !w.is_empty()) {
                let v = ALL_VERDICTS
                    .into_iter()
                    .find(|v| v.as_wire_str() == word)
                    .ok_or_else(|| format!("verdict: `{word}` is not one of {}", words()))?;
                if !out.contains(&v) {
                    out.push(v);
                }
            }
            if out.is_empty() {
                return Err(format!("verdict: name at least one of {}", words()));
            }
            Some(out)
        }
    };
    Ok(match (problems_only, named) {
        (false, named) => named,
        (true, None) => Some(PROBLEM_VERDICTS.to_vec()),
        (true, Some(named)) => {
            let kept: Vec<MediaVerdict> = named
                .into_iter()
                .filter(|v| PROBLEM_VERDICTS.contains(v))
                .collect();
            if kept.is_empty() {
                return Err(
                    "verdict: problems_only keeps only never_received and stalled, and \
                     verdict names neither"
                        .to_string(),
                );
            }
            Some(kept)
        }
    })
}

/// Calls and dialogs the join is tested with on every surface: RFC 5737
/// addresses, `example.invalid` Call-IDs.
#[cfg(test)]
pub(crate) mod fixtures {
    use crate::output::query::relay_sessions::{RelaySessions, SessionsAsk, relay_sessions};
    use crate::relay::reconcile::ReadOnlyRelay;
    use crate::relay::types::{
        CallView, ControlReply, Enumeration, RelayStream, RelayStreamFacts, RelayTag,
        StreamCounters,
    };
    use crate::security::transmit_guard::TransmitPermit;

    /// A relay that lists `calls`, `unanswered` and `extra_listed`, and
    /// answers a `query` with the call of that Call-ID, declining the rest.
    #[derive(Clone)]
    pub(crate) struct Holding {
        pub(crate) calls: Vec<CallView>,
        pub(crate) unanswered: Vec<String>,
        pub(crate) extra_listed: Vec<String>,
    }

    impl Holding {
        pub(crate) fn of(calls: Vec<CallView>) -> Self {
            Self {
                calls,
                unanswered: Vec::new(),
                extra_listed: Vec::new(),
            }
        }
    }

    impl ReadOnlyRelay for Holding {
        fn list(&self, _: &TransmitPermit, _: u32) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Calls(Enumeration {
                call_ids: self
                    .calls
                    .iter()
                    .map(|c| c.call_id.clone())
                    .chain(self.unanswered.iter().cloned())
                    .chain(self.extra_listed.iter().cloned())
                    .collect(),
                truncated: false,
            }))
        }
        fn query(&self, _: &TransmitPermit, call_id: &str) -> anyhow::Result<ControlReply> {
            self.calls
                .iter()
                .find(|c| c.call_id == call_id)
                .map(|c| ControlReply::Call(c.clone()))
                .ok_or_else(|| anyhow::anyhow!("no answer about {call_id}"))
        }
        fn statistics(&self, _: &TransmitPermit) -> anyhow::Result<ControlReply> {
            anyhow::bail!("a sessions snapshot never asks for statistics")
        }
        fn describe(&self) -> String {
            "holding at 192.0.2.11:22222".to_string()
        }
    }

    /// The permit a live source grants.
    pub(crate) fn permit() -> Result<TransmitPermit, String> {
        TransmitPermit::for_source(&crate::capture::CaptureSource::Live {
            device: "eth0".to_owned(),
        })
        .ok_or_else(|| "a live source grants a permit".to_string())
    }

    /// A scan of `relay` covering at most `cap` calls.
    pub(crate) fn scan(relay: &Holding, cap: u32) -> Result<RelaySessions, String> {
        let cap = crate::relay::scan_cap::ScanCap { cap, clamped: None };
        Ok(relay_sessions(
            relay,
            &permit()?,
            &SessionsAsk::capped(None, true, cap),
            &|_| false,
            &chrono::Utc::now,
        ))
    }

    /// The caller's tag in every fixture.
    pub(crate) const CALLER_TAG: &str = "caller-tag-1";
    /// The callee's tag in every fixture.
    pub(crate) const CALLEE_TAG: &str = "callee-tag-1";

    /// An RTP socket of the relay at 192.0.2.11:`port` that counted
    /// `packets` in, its last packet at `last` on the relay's clock.
    fn rtp_socket(port: u16, packets: u64, last: i64) -> RelayStream {
        let mut flags = vec!["RTP".to_string(), "filled".to_string()];
        if packets > 0 {
            flags.push("confirmed".to_string());
        }
        RelayStream {
            local_address: "192.0.2.11".to_string(),
            local_port: port,
            endpoint: Some("192.0.2.21:40000".to_string()),
            advertised_endpoint: None,
            is_rtcp: false,
            ssrcs: Vec::new(),
            facts: RelayStreamFacts {
                media_index: Some(1),
                ingress: StreamCounters {
                    packets: Some(packets),
                    bytes: Some(packets * 172),
                    errors: Some(0),
                },
                egress: StreamCounters::default(),
                last_packet: Some(last),
                flags: Some(flags),
            },
        }
    }

    /// A side of a call in an offer/answer dialog with `peer`.
    fn side(tag: &str, peer: &str, stream: RelayStream) -> RelayTag {
        RelayTag {
            tag: tag.to_string(),
            in_dialogue_with: vec![peer.to_string()],
            media_subscriptions: Vec::new(),
            codec: None,
            streams: vec![stream],
        }
    }

    /// A two-party call whose caller sent `caller` packets to
    /// 192.0.2.11:30000 and whose callee sent `callee` to :30002, each last
    /// at the given relay second.
    pub(crate) fn call(
        call_id: &str,
        (caller, caller_last): (u64, i64),
        (callee, callee_last): (u64, i64),
    ) -> CallView {
        CallView {
            call_id: call_id.to_string(),
            incarnation: None,
            tags: vec![
                side(
                    CALLER_TAG,
                    CALLEE_TAG,
                    rtp_socket(30000, caller, caller_last),
                ),
                side(
                    CALLEE_TAG,
                    CALLER_TAG,
                    rtp_socket(30002, callee, callee_last),
                ),
            ],
        }
    }

    /// The caller's media reaches the relay; the callee's never does.
    pub(crate) fn one_way(call_id: &str) -> CallView {
        call(call_id, (1000, 100), (0, 80))
    }

    /// Both parties' media reaches the relay.
    pub(crate) fn two_way(call_id: &str) -> CallView {
        call(call_id, (1000, 100), (990, 100))
    }

    /// The callee's media stopped 10 s before the caller's last packet.
    pub(crate) fn stalled(call_id: &str) -> CallView {
        call(call_id, (1000, 100), (500, 90))
    }

    /// One parsed message of `call_id`: alice (From tag [`CALLER_TAG`]) to
    /// bob, the To tag [`CALLEE_TAG`] on a response.
    fn message(first_line: &str, call_id: &str, ms: i64) -> Result<crate::sip::SipMessage, String> {
        let to = if first_line.starts_with("SIP/2.0") {
            format!("To: <sip:bob@example.com>;tag={CALLEE_TAG}")
        } else {
            "To: <sip:bob@example.com>".to_string()
        };
        let raw = crate::test_utils::build_sip_message(
            first_line,
            &[
                &format!("From: <sip:alice@example.com>;tag={CALLER_TAG}"),
                &to,
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        crate::sip::parser::parse_sip(
            &raw,
            chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_787_000_000 + ms),
            std::net::IpAddr::from([192, 0, 2, 21]),
            std::net::IpAddr::from([192, 0, 2, 1]),
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("parse: {e:?}"))
    }

    /// A dialog store holding each of `call_ids` answered: an INVITE from
    /// alice to bob and its 200 OK.
    pub(crate) fn answered_dialogs(
        call_ids: &[&str],
    ) -> Result<crate::sip::dialog_store::DialogStore, String> {
        let mut store = crate::sip::dialog_store::DialogStore::new(64, false);
        for (n, c) in (0_i64..).zip(call_ids) {
            store.process_message(message("INVITE sip:bob@example.com SIP/2.0", c, 2 * n)?);
            store.process_message(message("SIP/2.0 200 OK", c, 2 * n + 1)?);
        }
        Ok(store)
    }
}

/// The party rule, the agreement rule, the filter, and the joined snapshot,
/// against relays that answer in memory. Nothing here opens a socket.
#[cfg(test)]
mod tests {
    use super::fixtures::{
        CALLEE_TAG, CALLER_TAG, Holding, answered_dialogs, one_way, permit, scan, stalled, two_way,
    };
    use super::*;
    use crate::output::query::relay_sessions::{RelaySessions, SessionsAsk, relay_sessions};
    use crate::relay::reconcile::ReadOnlyRelay;
    use crate::relay::types::ControlReply;
    use crate::security::transmit_guard::TransmitPermit;

    type TestError = Box<dyn std::error::Error>;

    /// What the capture saw sent to every socket: `packets`, linked to the
    /// asked call.
    fn saw(packets: u64) -> impl Fn(&str, &str, u16) -> SocketCapture {
        move |_: &str, _: &str, _: u16| SocketCapture {
            linked: Some(packets),
            linked_bytes: Some(packets * 160),
            linked_lost: Some(3),
            linked_jitter_ms: Some(1.5),
            linked_last_seen: chrono::DateTime::from_timestamp(1_787_000_100, 0),
            unlinked: None,
        }
    }

    /// A capture that holds no stream of any call: Giovanni's deployment,
    /// where RTP does not pass the host sipnab runs on.
    fn saw_nothing(_: &str, _: &str, _: u16) -> SocketCapture {
        SocketCapture::default()
    }

    fn parties(from: &str, to: &[&str]) -> SipParties {
        SipParties {
            from_tag: Some(from.to_string()),
            to_tags: to.iter().map(|t| (*t).to_string()).collect(),
            from_user: Some("alice".to_string()),
            to_user: Some("bob".to_string()),
            state: "InCall",
        }
    }

    fn join(s: &mut RelaySessions, store: &crate::sip::dialog_store::DialogStore) {
        s.attach_sip(&|c: &str| sip_parties(store, c));
    }

    // ── The party rule ──────────────────────────────────────────────────

    #[test]
    fn success_the_from_tag_is_the_caller_with_the_from_user() {
        assert_eq!(
            party_of("a", Some(&parties("a", &["b"]))),
            (Party::Caller, Some("alice".to_string())),
            "the from tag is the caller with the from user",
        );
    }

    #[test]
    fn success_the_to_tag_is_the_callee_with_the_to_user() {
        assert_eq!(
            party_of("b", Some(&parties("a", &["b"]))),
            (Party::Callee, Some("bob".to_string())),
            "the to tag is the callee with the to user",
        );
    }

    #[test]
    fn success_another_answered_forks_to_tag_is_the_callee() {
        assert_eq!(
            party_of("fork-2", Some(&parties("a", &["b", "fork-2"]))).0,
            Party::Callee,
            "another answered forks to tag is the callee",
        );
    }

    #[test]
    fn failure_a_tag_in_neither_is_not_in_dialog_without_a_user() {
        assert_eq!(
            party_of("early-branch", Some(&parties("a", &["b"]))),
            (Party::NotInDialog, None),
            "a tag in neither is not in dialog without a user",
        );
    }

    #[test]
    fn failure_a_call_id_the_store_does_not_hold_is_dialog_not_seen() {
        assert_eq!(
            party_of("a", None),
            (Party::DialogNotSeen, None),
            "a call id the store does not hold is dialog not seen"
        );
    }

    #[test]
    fn edge_a_tag_that_is_both_from_and_to_is_the_caller() {
        assert_eq!(
            party_of("a", Some(&parties("a", &["a"]))).0,
            Party::Caller,
            "a tag that is both from and to is the caller"
        );
    }

    #[test]
    fn edge_a_dialog_without_a_from_tag_names_no_caller() {
        let mut p = parties("a", &["b"]);
        p.from_tag = None;
        assert_eq!(
            party_of("", Some(&p)).0,
            Party::NotInDialog,
            "a dialog without a from tag names no caller"
        );
        assert_eq!(
            party_of("a", Some(&p)).0,
            Party::NotInDialog,
            "a dialog without a from tag names no caller"
        );
    }

    #[test]
    fn edge_a_party_without_a_user_is_named_without_one() {
        let mut p = parties("a", &["b"]);
        p.from_user = None;
        assert_eq!(
            party_of("a", Some(&p)),
            (Party::Caller, None),
            "a party without a user is named without one"
        );
    }

    #[test]
    fn edge_tags_compare_exactly_not_by_case() {
        assert_eq!(
            party_of("A", Some(&parties("a", &["b"]))).0,
            Party::NotInDialog,
            "tags compare exactly not by case",
        );
    }

    // ── The agreement rule ──────────────────────────────────────────────

    #[test]
    fn success_both_counted_when_both_counted_packets() {
        assert_eq!(
            agreement(Some(5), Some(3)),
            Some(Agreement::BothCounted),
            "both counted when both counted packets"
        );
    }

    #[test]
    fn success_relay_only_when_the_capture_holds_no_stream() {
        assert_eq!(
            agreement(Some(5), None),
            Some(Agreement::RelayOnly),
            "relay only when the capture holds no stream"
        );
    }

    #[test]
    fn success_capture_only_when_the_relay_counted_none() {
        assert_eq!(
            agreement(Some(0), Some(7)),
            Some(Agreement::CaptureOnly),
            "capture only when the relay counted none"
        );
    }

    #[test]
    fn success_neither_when_nobody_counted() {
        assert_eq!(
            agreement(Some(0), None),
            Some(Agreement::Neither),
            "neither when nobody counted"
        );
    }

    #[test]
    fn failure_no_agreement_when_the_relay_reported_no_count() {
        assert_eq!(
            agreement(None, Some(7)),
            None,
            "no agreement when the relay reported no count"
        );
        assert_eq!(
            agreement(None, None),
            None,
            "no agreement when the relay reported no count"
        );
    }

    #[test]
    fn edge_a_captured_zero_is_not_a_capture() {
        assert_eq!(
            agreement(Some(5), Some(0)),
            Some(Agreement::RelayOnly),
            "a captured zero is not a capture"
        );
        assert_eq!(
            agreement(Some(0), Some(0)),
            Some(Agreement::Neither),
            "a captured zero is not a capture"
        );
    }

    #[test]
    fn edge_one_packet_each_way_is_both_counted() {
        assert_eq!(
            agreement(Some(1), Some(1)),
            Some(Agreement::BothCounted),
            "one packet each way is both counted"
        );
    }

    // ── The filter ──────────────────────────────────────────────────────

    #[test]
    fn success_no_filter_keeps_everything() -> Result<(), TestError> {
        assert_eq!(
            verdict_filter(false, None)?,
            None,
            "no filter keeps everything"
        );
        Ok(())
    }

    #[test]
    fn success_problems_only_keeps_never_received_and_stalled() -> Result<(), TestError> {
        assert_eq!(
            verdict_filter(true, None)?,
            Some(vec![MediaVerdict::NeverReceived, MediaVerdict::Stalled]),
            "problems only keeps never received and stalled",
        );
        Ok(())
    }

    #[test]
    fn success_verdict_keeps_the_named_words_once_in_order() -> Result<(), TestError> {
        assert_eq!(
            verdict_filter(false, Some(" flowing ,stalled,flowing"))?,
            Some(vec![MediaVerdict::Flowing, MediaVerdict::Stalled]),
            "verdict keeps the named words once in order",
        );
        Ok(())
    }

    #[test]
    fn success_both_keep_what_both_name() -> Result<(), TestError> {
        assert_eq!(
            verdict_filter(true, Some("stalled,flowing"))?,
            Some(vec![MediaVerdict::Stalled]),
            "both keep what both name",
        );
        Ok(())
    }

    #[test]
    fn failure_an_unknown_word_is_refused_with_the_words_accepted() {
        let e = verdict_filter(false, Some("stalled,silent"))
            .err()
            .unwrap_or_default();
        assert!(e.contains("`silent`"), "{e}");
        assert!(
            e.contains("never_received, stalled, flowing, not_reported"),
            "{e}"
        );
    }

    #[test]
    fn failure_a_verdict_naming_nothing_is_refused() {
        for empty in ["", " , ,"] {
            let e = verdict_filter(false, Some(empty)).err().unwrap_or_default();
            assert!(e.contains("name at least one"), "{empty:?}: {e}");
        }
    }

    #[test]
    fn failure_problems_only_with_only_other_verdicts_is_refused() {
        let e = verdict_filter(true, Some("flowing,not_reported"))
            .err()
            .unwrap_or_default();
        assert!(e.contains("problems_only"), "{e}");
    }

    #[test]
    fn edge_a_verdict_word_is_matched_exactly() {
        assert!(
            verdict_filter(false, Some("Stalled")).is_err(),
            "a verdict word is matched exactly"
        );
        assert!(
            verdict_filter(false, Some("never received")).is_err(),
            "a verdict word is matched exactly"
        );
    }

    // ── What the capture saw ────────────────────────────────────────────

    #[test]
    fn failure_no_stream_is_not_captured_never_zero() {
        assert_eq!(
            CapturedMedia::from_capture(&SocketCapture::default()),
            None,
            "no stream is not captured never zero"
        );
    }

    #[test]
    fn success_a_stream_gives_its_count_loss_jitter_and_time() {
        let c = saw(250)("c", "192.0.2.11", 30000);
        assert_eq!(
            CapturedMedia::from_capture(&c),
            Some(CapturedMedia {
                packets: 250,
                lost_packets: 3,
                jitter_ms: 1.5,
                last_seen: "2026-08-17T20:55:00+00:00".to_string(),
            }),
            "a stream gives its count loss jitter and time",
        );
    }

    // ── What the dialog store holds ─────────────────────────────────────

    #[test]
    fn success_an_answered_dialog_names_both_tags_users_and_state() -> Result<(), TestError> {
        let store = answered_dialogs(&["d-1@example.invalid"])?;
        let p = sip_parties(&store, "d-1@example.invalid").ok_or("the store holds it")?;
        assert_eq!(
            p.from_tag.as_deref(),
            Some(CALLER_TAG),
            "an answered dialog names both tags users and state"
        );
        assert!(p.to_tags.iter().any(|t| t == CALLEE_TAG), "{p:?}");
        assert_eq!(
            p.from_user.as_deref(),
            Some("alice"),
            "an answered dialog names both tags users and state"
        );
        assert_eq!(
            p.to_user.as_deref(),
            Some("bob"),
            "an answered dialog names both tags users and state"
        );
        assert_eq!(
            p.state, "InCall",
            "an answered dialog names both tags users and state"
        );
        Ok(())
    }

    #[test]
    fn failure_a_call_id_not_in_the_store_has_no_parties() -> Result<(), TestError> {
        let store = answered_dialogs(&["d-1@example.invalid"])?;
        assert_eq!(
            sip_parties(&store, "other@example.invalid"),
            None,
            "a call id not in the store has no parties"
        );
        Ok(())
    }

    // ── The joined snapshot ─────────────────────────────────────────────

    #[test]
    fn success_the_snapshot_names_caller_and_callee_and_the_dialog_state() -> Result<(), TestError>
    {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        join(&mut s, &answered_dialogs(&["j-1@example.invalid"])?);
        let call = &s.calls[0];
        assert_eq!(
            call.sip_state.as_deref(),
            Some("InCall"),
            "the snapshot names caller and callee and the dialog state"
        );
        let who: Vec<_> = call
            .directions
            .iter()
            .map(|d| (d.party, d.user.as_deref(), d.verdict))
            .collect();
        assert_eq!(
            who,
            [
                (Some(Party::Caller), Some("alice"), MediaVerdict::Flowing),
                (
                    Some(Party::Callee),
                    Some("bob"),
                    MediaVerdict::NeverReceived
                ),
            ],
            "the snapshot names caller and callee and the dialog state",
        );
        Ok(())
    }

    #[test]
    fn failure_a_call_sipnab_never_saw_is_dialog_not_seen_everywhere() -> Result<(), TestError> {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        join(&mut s, &answered_dialogs(&[])?);
        assert!(
            s.calls[0].sip_state.is_none(),
            "a call sipnab never saw is dialog not seen everywhere"
        );
        assert!(
            s.calls[0]
                .directions
                .iter()
                .all(|d| d.party == Some(Party::DialogNotSeen) && d.user.is_none()),
            "a call sipnab never saw is dialog not seen everywhere",
        );
        Ok(())
    }

    #[test]
    fn failure_a_call_the_relay_did_not_answer_about_gets_no_sip_state() -> Result<(), TestError> {
        let relay = Holding {
            unanswered: vec!["gone@example.invalid".to_string()],
            ..Holding::of(Vec::new())
        };
        let mut s = scan(&relay, 32)?;
        join(&mut s, &answered_dialogs(&["gone@example.invalid"])?);
        assert_ne!(
            s.calls[0].outcome, "ok",
            "a call the relay did not answer about gets no sip state"
        );
        assert!(
            s.calls[0].sip_state.is_none(),
            "a call the relay did not answer about gets no sip state"
        );
        Ok(())
    }

    #[test]
    fn success_the_capture_beside_the_relay_on_each_direction() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        s.attach_capture(
            &mut crate::relay::rate::RateMemories::default(),
            Some(&saw(250)),
            crate::relay::rate::monotonic_now(),
        );
        for d in &s.calls[0].directions {
            assert_eq!(d.agreement, Some(Agreement::BothCounted), "{d:?}");
            assert_eq!(d.captured.as_ref().map(|c| c.packets), Some(250), "{d:?}");
        }
        Ok(())
    }

    #[test]
    fn failure_an_empty_capture_reads_relay_only_not_zero() -> Result<(), TestError> {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        s.attach_capture(
            &mut crate::relay::rate::RateMemories::default(),
            Some(&saw_nothing),
            crate::relay::rate::monotonic_now(),
        );
        let words: Vec<_> = s.calls[0]
            .directions
            .iter()
            .map(|d| (d.captured.is_none(), d.agreement))
            .collect();
        assert_eq!(
            words,
            [
                (true, Some(Agreement::RelayOnly)),
                (true, Some(Agreement::Neither))
            ],
            "an empty capture reads relay only not zero",
        );
        Ok(())
    }

    #[test]
    fn edge_the_capture_saw_media_the_relay_never_counted() -> Result<(), TestError> {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        s.attach_capture(
            &mut crate::relay::rate::RateMemories::default(),
            Some(&saw(40)),
            crate::relay::rate::monotonic_now(),
        );
        assert_eq!(
            s.calls[0].directions[1].agreement,
            Some(Agreement::CaptureOnly),
            "the callee's media reached the capture point and not the relay"
        );
        Ok(())
    }

    #[test]
    fn edge_a_surface_that_reads_no_media_joins_no_capture() -> Result<(), TestError> {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        s.attach_capture(
            &mut crate::relay::rate::RateMemories::default(),
            None,
            crate::relay::rate::monotonic_now(),
        );
        assert!(
            s.calls[0]
                .directions
                .iter()
                .all(|d| d.captured.is_none() && d.agreement.is_none()),
            "a surface that reads no media joins no capture",
        );
        Ok(())
    }

    #[test]
    fn success_problems_only_keeps_the_silent_direction_alone() -> Result<(), TestError> {
        let relay = Holding::of(vec![
            one_way("one-way@example.invalid"),
            two_way("two-way@example.invalid"),
        ]);
        let mut s = scan(&relay, 32)?;
        join(
            &mut s,
            &answered_dialogs(&["one-way@example.invalid", "two-way@example.invalid"])?,
        );
        s.apply_filter(&PROBLEM_VERDICTS);
        assert_eq!(s.calls.len(), 1, "{s:?}");
        let call = &s.calls[0];
        assert_eq!(
            call.call_id, "one-way@example.invalid",
            "problems only keeps the silent direction alone"
        );
        assert_eq!(
            call.directions.len(),
            1,
            "problems only keeps the silent direction alone"
        );
        assert_eq!(
            call.directions[0].party,
            Some(Party::Callee),
            "problems only keeps the silent direction alone"
        );
        assert_eq!(
            call.directions[0].verdict,
            MediaVerdict::NeverReceived,
            "problems only keeps the silent direction alone"
        );
        assert!(
            call.tags.is_empty(),
            "the compact answer carries no sockets"
        );
        assert_eq!(
            s.filter,
            Some(crate::output::query::relay_sessions::SessionsFilter {
                verdicts: PROBLEM_VERDICTS.to_vec(),
                calls_left_out: 1,
                not_queried: 0,
            }),
            "problems only keeps the silent direction alone",
        );
        Ok(())
    }

    #[test]
    fn success_a_stalled_direction_is_a_problem() -> Result<(), TestError> {
        let relay = Holding::of(vec![stalled("s-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        s.apply_filter(&PROBLEM_VERDICTS);
        assert_eq!(
            s.calls[0].directions.len(),
            1,
            "a stalled direction is a problem"
        );
        assert_eq!(
            s.calls[0].directions[0].no_packet_for_s,
            Some(10),
            "a stalled direction is a problem"
        );
        Ok(())
    }

    #[test]
    fn success_a_verdict_filter_can_ask_for_flowing() -> Result<(), TestError> {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        s.apply_filter(&[MediaVerdict::Flowing]);
        assert_eq!(
            s.calls[0].directions.len(),
            1,
            "a verdict filter can ask for flowing"
        );
        assert_eq!(
            s.calls[0].directions[0].from_tag, CALLER_TAG,
            "a verdict filter can ask for flowing"
        );
        Ok(())
    }

    #[test]
    fn failure_a_call_the_relay_did_not_answer_about_stays_in_a_filtered_answer()
    -> Result<(), TestError> {
        let relay = Holding {
            unanswered: vec!["gone@example.invalid".to_string()],
            ..Holding::of(vec![two_way("two-way@example.invalid")])
        };
        let mut s = scan(&relay, 32)?;
        s.apply_filter(&PROBLEM_VERDICTS);
        let kept: Vec<_> = s.calls.iter().map(|c| c.call_id.as_str()).collect();
        assert_eq!(kept, ["gone@example.invalid"], "it could not be judged");
        assert!(
            s.calls[0].detail.is_some(),
            "a call the relay did not answer about stays in a filtered answer"
        );
        Ok(())
    }

    #[test]
    fn edge_calls_not_queried_are_counted_not_named() -> Result<(), TestError> {
        let relay = Holding {
            extra_listed: vec!["z-1@example.invalid".into(), "z-2@example.invalid".into()],
            ..Holding::of(vec![one_way("a-1@example.invalid")])
        };
        let mut s = scan(&relay, 1)?;
        assert_eq!(
            s.not_queried.len(),
            2,
            "calls not queried are counted not named"
        );
        s.apply_filter(&PROBLEM_VERDICTS);
        assert!(
            s.not_queried.is_empty(),
            "calls not queried are counted not named"
        );
        assert_eq!(
            s.filter.as_ref().map(|f| f.not_queried),
            Some(2),
            "calls not queried are counted not named"
        );
        assert!(
            s.render_status().contains("queried 1 of 3 (scan)"),
            "{}",
            s.render_status()
        );
        Ok(())
    }

    #[test]
    fn edge_an_early_media_call_is_left_out_and_counted() -> Result<(), TestError> {
        let mut view = two_way("fork@example.invalid");
        let mut branch = view.tags[1].clone();
        branch.tag = "early-branch".to_string();
        view.tags.push(branch);
        let relay = Holding::of(vec![view]);
        let mut s = scan(&relay, 32)?;
        assert!(
            s.calls[0].unjudged.is_some(),
            "an early media call is left out and counted"
        );
        s.apply_filter(&PROBLEM_VERDICTS);
        assert!(
            s.calls.is_empty(),
            "an early media call is left out and counted"
        );
        assert_eq!(
            s.filter.as_ref().map(|f| f.calls_left_out),
            Some(1),
            "an early media call is left out and counted"
        );
        Ok(())
    }

    #[test]
    fn edge_a_filter_on_an_unanswered_list_changes_nothing() -> Result<(), TestError> {
        struct Silent;
        impl ReadOnlyRelay for Silent {
            fn list(&self, _: &TransmitPermit, _: u32) -> anyhow::Result<ControlReply> {
                anyhow::bail!("timed out")
            }
            fn query(&self, _: &TransmitPermit, _: &str) -> anyhow::Result<ControlReply> {
                anyhow::bail!("never asked")
            }
            fn statistics(&self, _: &TransmitPermit) -> anyhow::Result<ControlReply> {
                anyhow::bail!("never asked")
            }
            fn describe(&self) -> String {
                "silent at 192.0.2.11:22222".to_string()
            }
        }
        let cap = crate::relay::scan_cap::ScanCap {
            cap: 32,
            clamped: None,
        };
        let mut s = relay_sessions(
            &Silent,
            &permit()?,
            &SessionsAsk::capped(None, true, cap),
            &|_| false,
            &chrono::Utc::now,
        );
        s.apply_filter(&PROBLEM_VERDICTS);
        assert!(s.filter.is_none(), "describe");
        assert!(!s.answered(), "describe");
        Ok(())
    }

    #[test]
    fn success_problem_rows_sort_first() -> Result<(), TestError> {
        let relay = Holding {
            unanswered: vec!["b-gone@example.invalid".to_string()],
            ..Holding::of(vec![
                two_way("a-fine@example.invalid"),
                stalled("c-stalled@example.invalid"),
                one_way("d-silent@example.invalid"),
            ])
        };
        let s = scan(&relay, 32)?;
        assert_eq!(
            s.rows(),
            [
                "d-silent@example.invalid",
                "c-stalled@example.invalid",
                "b-gone@example.invalid",
                "a-fine@example.invalid",
            ],
            "problem rows sort first",
        );
        Ok(())
    }

    #[test]
    fn edge_rows_matching_the_problems_hides_the_rest_and_the_unqueried() -> Result<(), TestError> {
        let relay = Holding {
            extra_listed: vec!["z-1@example.invalid".into()],
            ..Holding::of(vec![
                two_way("a-fine@example.invalid"),
                one_way("d-silent@example.invalid"),
            ])
        };
        let s = scan(&relay, 2)?;
        assert_eq!(
            s.rows_matching(Some(&PROBLEM_VERDICTS)),
            ["d-silent@example.invalid"],
            "rows matching the problems hides the rest and the unqueried",
        );
        assert_eq!(
            s.rows().len(),
            3,
            "rows matching the problems hides the rest and the unqueried"
        );
        Ok(())
    }

    #[test]
    fn edge_no_problem_says_so_rather_than_no_calls() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("a-fine@example.invalid")]);
        let s = scan(&relay, 32)?;
        assert_eq!(
            s.render_rows_matching(None, Some(&PROBLEM_VERDICTS)),
            "No queried call has a direction that is never_received or stalled.\n",
            "no problem says so rather than no calls",
        );
        Ok(())
    }

    #[test]
    fn success_the_text_names_the_party_the_user_and_the_capture() -> Result<(), TestError> {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        s.attach_capture(
            &mut crate::relay::rate::RateMemories::default(),
            Some(&saw_nothing),
            crate::relay::rate::monotonic_now(),
        );
        join(&mut s, &answered_dialogs(&["j-1@example.invalid"])?);
        let text = s.calls[0].render();
        assert!(text.contains("SIP dialog state: InCall."), "{text}");
        assert!(
            text.contains(
                "from callee bob (tag callee-tag-1) to 192.0.2.11:30002: never received; \
                 capture not captured (neither)"
            ),
            "{text}"
        );
        assert!(
            s.calls[0]
                .summary()
                .starts_with("from caller alice (tag caller-tag-1): flowing"),
            "{}",
            s.calls[0].summary()
        );
        Ok(())
    }

    #[test]
    fn success_the_status_line_says_what_the_filter_left_out() -> Result<(), TestError> {
        let relay = Holding::of(vec![
            one_way("one-way@example.invalid"),
            two_way("two-way@example.invalid"),
        ]);
        let mut s = scan(&relay, 32)?;
        s.apply_filter(&PROBLEM_VERDICTS);
        let status = s.render_status();
        assert!(
            status.contains(
                "Showing only calls with a direction that is never_received or stalled; \
                 left out 1 answered call with none and 0 not queried."
            ),
            "{status}"
        );
        assert!(status.contains("queried 2 of 2 (scan)"), "{status}");
        Ok(())
    }

    #[test]
    fn edge_a_user_with_control_characters_is_cleaned_in_text() -> Result<(), TestError> {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        let evil = SipParties {
            from_user: Some("al\u{1b}[31mice".to_string()),
            ..parties(CALLER_TAG, &[CALLEE_TAG])
        };
        s.attach_sip(&|_: &str| Some(evil.clone()));
        let text = s.calls[0].summary();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        Ok(())
    }

    #[test]
    fn success_the_json_carries_each_joined_field_under_its_wire_word() -> Result<(), TestError> {
        let relay = Holding::of(vec![one_way("j-1@example.invalid")]);
        let mut s = scan(&relay, 32)?;
        s.attach_capture(
            &mut crate::relay::rate::RateMemories::default(),
            Some(&saw(250)),
            crate::relay::rate::monotonic_now(),
        );
        join(&mut s, &answered_dialogs(&["j-1@example.invalid"])?);
        s.apply_filter(&PROBLEM_VERDICTS);
        let body = s.body();
        let d = &body["calls"][0]["directions"][0];
        assert_eq!(d["party"], "callee", "{body}");
        assert_eq!(d["user"], "bob", "{body}");
        assert_eq!(d["agreement"], "capture_only", "{body}");
        assert_eq!(d["captured"]["packets"], 250, "{body}");
        assert_eq!(body["calls"][0]["sip_state"], "InCall", "{body}");
        assert_eq!(
            body["filter"],
            serde_json::json!({
                "verdicts": ["never_received", "stalled"],
                "calls_left_out": 0,
                "not_queried": 0
            }),
            "{body}"
        );
        // MCP serializes the direction through a JSON value too, so its
        // bytes are the bytes REST and the CLI print.
        assert_eq!(
            serde_json::to_value(&s.calls[0].directions[0])?.to_string(),
            d.to_string(),
            "the json carries each joined field under its wire word",
        );
        Ok(())
    }

    #[test]
    fn edge_rates_are_sampled_for_every_socket_before_a_filter_drops_them() -> Result<(), TestError>
    {
        let relay = Holding::of(vec![two_way("j-1@example.invalid")]);
        let mut memory = crate::relay::rate::RateMemories::default();
        let mut first = scan(&relay, 32)?;
        first.attach_capture(&mut memory, None, crate::relay::rate::monotonic_now());
        first.apply_filter(&PROBLEM_VERDICTS);
        assert!(
            first.calls.is_empty(),
            "rates are sampled for every socket before a filter drops them"
        );
        let mut second = scan(&relay, 32)?;
        second.attach_capture(&mut memory, None, crate::relay::rate::monotonic_now());
        let rate = second.calls[0].tags[0].sockets[0]
            .ingress_rate
            .as_ref()
            .ok_or("a rate")?;
        assert_ne!(
            serde_json::to_value(rate)?["state"],
            "no_rate_yet",
            "the filtered first ask still sampled the socket"
        );
        Ok(())
    }
}
