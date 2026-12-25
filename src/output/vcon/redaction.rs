// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Redaction of the JSON bodies inside a container, member by member.
//!
//! Each body has a table of its members. A member that is not in the table is
//! removed, and so is a body with no table: a member added later is absent
//! from a redacted container until somebody has said what may stay of it.

use serde_json::{Map, Value};

use super::{
    ANALYSIS_VENDOR, Analysis, Attachment, CALL_LEGS_PURPOSE, COMPLETENESS_PURPOSE,
    MESSAGE_TRACE_PURPOSE, RELATED_LEGS_PURPOSE, STIR_REPORT_PURPOSE, TAGS_PURPOSE, base_millis,
    node_name, uuid_domain, uuid_v8,
};
use crate::output::redact::Redactor;
use crate::output::redact::allow::{Keep, METHODS, VERSTAT};
use crate::output::redact::sdp::CODECS;
use crate::output::vcon_siprec::SIPREC_STREAMS_PURPOSE;

/// How one member of a body is redacted. A `null` stays with any of them.
enum Member {
    /// A number or `true`/`false`. Any other value is removed.
    Plain,
    /// Text sipnab wrote from its own words, with nothing of the call in it.
    Fixed,
    /// Text sipnab wrote with the name of this node in it.
    Note,
    /// An RFC 3339 time.
    Time,
    /// A string, and what may stay of it.
    Is(Keep),
    /// A header value, redacted as the header of this name is.
    Header(&'static str),
    /// A `CSeq` as text.
    CSeq,
    /// A sequence number.
    Sequence,
    /// The SSRC of an RTP stream.
    Ssrc,
    /// An SDP body.
    Sdp,
    /// Every header of a message, by name.
    Headers,
    /// The reasons a message is malformed.
    Malformed,
    /// A pointer to a frame of the capture.
    Frame,
    /// A container uuid.
    Uuid,
    /// An array of one kind.
    List(&'static Member),
    /// An object.
    Object(Members),
}

/// The members of an object that stay.
type Members = &'static [(&'static str, Member)];

/// Numbers in a list.
const NUMBERS: Member = Member::List(&Member::Plain);

/// The body of the message trace.
const TRACE: Members = &[
    ("version", Member::Fixed),
    ("call_id", Member::Is(Keep::CallId)),
    ("schema_version", Member::Plain),
    ("sip_call_id", Member::Is(Keep::CallId)),
    ("messages", Member::List(&Member::Object(MESSAGE))),
];

/// One message of the trace. `body` and `body_encoding` are absent on
/// purpose: a body can be the conversation (a `MESSAGE`), a secret (a digit
/// in an `INFO`) or a place (a PIDF-LO). SDP stays, redacted, in `sdp`.
const MESSAGE: Members = &[
    ("schema_version", Member::Plain),
    ("timestamp", Member::Time),
    ("src", Member::Is(Keep::Host)),
    ("src_port", Member::Plain),
    ("dst", Member::Is(Keep::Host)),
    ("dst_port", Member::Plain),
    ("transport", Member::Fixed),
    ("is_request", Member::Plain),
    ("method", Member::Is(Keep::Word(METHODS))),
    ("status_code", Member::Plain),
    ("reason", Member::Is(Keep::Phrase)),
    ("call_id", Member::Is(Keep::CallId)),
    ("from", Member::Header("From")),
    ("to", Member::Header("To")),
    ("contact", Member::Header("Contact")),
    ("ua", Member::Is(Keep::Product)),
    ("has_sdp", Member::Plain),
    ("sdp", Member::Sdp),
    (
        "cseq",
        Member::Object(&[
            ("number", Member::Sequence),
            ("method", Member::Is(Keep::Word(METHODS))),
        ]),
    ),
    ("response_context", Member::CSeq),
    ("malformed", Member::Malformed),
    ("frame", Member::Frame),
    ("dscp", Member::Plain),
    ("input_origin", Member::Fixed),
    ("headers", Member::Headers),
    ("direction", Member::Fixed),
    ("party", Member::Plain),
    ("status_text", Member::Is(Keep::Phrase)),
];

/// The capture completeness. `media_note` is absent: its text quotes streams.
const COMPLETENESS: Members = &[
    ("note", Member::Note),
    ("node", Member::Is(Keep::Host)),
    ("sipnab_version", Member::Fixed),
    ("content_withheld", Member::Plain),
    ("frames_read", Member::Plain),
    ("undecodable_frames", Member::Plain),
    ("sip_discarded_by_port_gate", Member::Plain),
    ("sip_discarded_by_websocket_gate", Member::Plain),
    ("messages_evicted", Member::Plain),
    ("dialogs_refused", Member::Plain),
    ("dialogs_rotated", Member::Plain),
    ("streams_rotated", Member::Plain),
    ("gate_closed_during_run", Member::Plain),
    ("dialogs_suppressed_by_deny", Member::Plain),
    ("headers_dropped_oversize", Member::Plain),
    ("call_ended", Member::Plain),
    (
        "blind_spots",
        Member::List(&Member::Object(&[
            ("kind", Member::Fixed),
            ("title", Member::Fixed),
            ("occurrences", Member::Plain),
            ("unit", Member::Fixed),
        ])),
    ),
    ("media", Member::Fixed),
    (
        "replaces",
        Member::Object(&[("written_at", Member::Time), ("because", Member::Fixed)]),
    ),
    ("in_progress", Member::Plain),
    (
        "sip_messages_refused",
        Member::List(&Member::Object(&[
            ("purpose", Member::Fixed),
            ("bytes", Member::Plain),
        ])),
    ),
];

/// The STIR report. `orig_tn` and `dest_tn` are absent: they are the numbers
/// of the PASSporT, which redaction removes from the party.
const STIR_REPORT: Members = &[
    ("timestamp", Member::Time),
    ("result", Member::Fixed),
    ("attestation", Member::Fixed),
    ("reason", Member::Fixed),
    ("verstat", Member::Is(Keep::Word(VERSTAT))),
    ("verstat_header", Member::Fixed),
];

/// The related legs.
const RELATED_LEGS: Members = &[(
    "legs",
    Member::List(&Member::Object(&[
        ("uuid", Member::Uuid),
        ("strategy", Member::Fixed),
        ("method", Member::Fixed),
        ("identifier_match", Member::Plain),
        ("score", Member::Plain),
    ])),
)];

/// The legs of a call container.
const CALL_LEGS: Members = &[
    (
        "legs",
        Member::List(&Member::Object(&[("dialog", Member::Plain)])),
    ),
    (
        "ties",
        Member::List(&Member::Object(&[
            ("dialogs", NUMBERS),
            ("strategy", Member::Fixed),
            ("identifier_match", Member::Plain),
            ("score", Member::Plain),
        ])),
    ),
    ("truncated", Member::Plain),
];

/// The streams of a SIPREC session.
const SIPREC_STREAMS: Members = &[(
    "streams",
    Member::List(&Member::Object(&[
        ("label", Member::Is(Keep::Tag)),
        ("stream_id", Member::Is(Keep::Tag)),
        ("party", Member::Plain),
    ])),
)];

/// sipnab's own report.
const REPORT: Members = &[
    ("schema_version", Member::Plain),
    ("sip_call_id", Member::Is(Keep::CallId)),
    ("capture_completeness", Member::Object(COMPLETENESS)),
    ("final_status_code", Member::Plain),
    ("signaling_diagnosis", Member::Object(DIAGNOSIS)),
    (
        "media_quality",
        Member::List(&Member::Object(&[
            ("ssrc", Member::Ssrc),
            ("codec", Member::Is(Keep::Word(CODECS))),
            ("packets", Member::Plain),
            ("jitter_ms", Member::Plain),
            ("loss_pct", Member::Plain),
            ("mos", Member::Plain),
            ("r_factor", Member::Plain),
            ("mos_grounded", Member::Plain),
            ("mos_grounding", Member::Fixed),
            ("mos_wideband", Member::Plain),
            ("mos_wideband_context", Member::Fixed),
            ("mos_wideband_unavailable", Member::Fixed),
        ])),
    ),
];

/// The signaling diagnosis. `hints` is absent, and so is each `summary`:
/// their text quotes the headers and addresses of the call. The members
/// beside them say the same in values.
const DIAGNOSIS: Members = &[
    (
        "final_failure",
        Member::Object(&[
            ("code", Member::Plain),
            ("reason_phrase", Member::Is(Keep::Phrase)),
            ("reason_header", Member::Header("Reason")),
            ("warning", Member::Header("Warning")),
            ("evidence", NUMBERS),
        ]),
    ),
    (
        "auth_loop",
        Member::Object(&[
            ("kind", Member::Fixed),
            ("challenges", Member::Plain),
            ("evidence", NUMBERS),
        ]),
    ),
    (
        "retransmissions",
        Member::Object(&[
            ("method", Member::Is(Keep::Word(METHODS))),
            ("count", Member::Plain),
            ("span_sec", Member::Plain),
            ("evidence", NUMBERS),
            ("icmp_cause", Member::Fixed),
        ]),
    ),
    (
        "ack_missing",
        Member::Object(&[
            ("waited_sec", Member::Plain),
            ("answer_transmissions", Member::Plain),
            ("evidence", NUMBERS),
        ]),
    ),
    (
        "abandoned",
        Member::Object(&[
            ("kind", Member::Fixed),
            ("elapsed_sec", Member::Plain),
            ("evidence", NUMBERS),
        ]),
    ),
    (
        "post_dial_delay",
        Member::Object(&[
            ("delay_sec", Member::Plain),
            ("threshold_sec", Member::Plain),
            ("responded_with", Member::Plain),
            ("evidence", NUMBERS),
        ]),
    ),
    (
        "registration_failure",
        Member::Object(&[
            ("kind", Member::Fixed),
            ("code", Member::Plain),
            ("requested_expiry_sec", Member::Plain),
            ("granted_expiry_sec", Member::Plain),
            ("evidence", NUMBERS),
        ]),
    ),
    (
        "icmp_unreachable",
        Member::Object(&[
            ("description", Member::Fixed),
            ("icmp_type", Member::Plain),
            ("icmp_code", Member::Plain),
            ("unreachable_endpoint", Member::Is(Keep::Host)),
            ("reported_by", Member::Is(Keep::Host)),
            ("method", Member::Is(Keep::Word(METHODS))),
            ("errors", Member::Plain),
            ("truncated", Member::Plain),
            ("evidence", NUMBERS),
        ]),
    ),
    (
        "source_disagreement",
        Member::Object(&[
            ("agreed", Member::Plain),
            (
                "mirror_only",
                Member::List(&Member::Object(&[("index", Member::Plain)])),
            ),
            (
                "wire_only",
                Member::List(&Member::Object(&[("index", Member::Plain)])),
            ),
            (
                "sdp_differs",
                Member::List(&Member::Object(&[
                    ("mirror_index", Member::Plain),
                    ("wire_index", Member::Plain),
                ])),
            ),
            ("evidence", NUMBERS),
        ]),
    ),
];

impl Member {
    /// What is written in place of `value`, or `None` when the member goes.
    fn redact(&self, value: Value, r: &Redactor<'_>) -> Option<Value> {
        if value.is_null() {
            return Some(value);
        }
        match (self, value) {
            (Self::Plain, value @ (Value::Number(_) | Value::Bool(_))) => Some(value),
            (Self::Sequence, Value::Number(number)) => {
                let number = u32::try_from(number.as_u64()?).ok()?;
                Some(r.sequence(number).into())
            }
            (Self::Fixed, value @ Value::String(_)) => Some(value),
            (Self::List(each), Value::Array(items)) => Some(Value::Array(
                items
                    .into_iter()
                    .filter_map(|item| each.redact(item, r))
                    .collect(),
            )),
            (Self::Malformed, Value::Array(items)) => Some(Value::Array(
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|reason| malformed(reason, r).into())
                    .collect(),
            )),
            (Self::Object(members), Value::Object(map)) => {
                Some(Value::Object(redact_members(map, members, r)))
            }
            (Self::Headers, Value::Object(map)) => Some(Value::Object(headers(map, r))),
            (_, Value::String(text)) => self.text(&text, r).map(Value::String),
            _ => None,
        }
    }

    /// [`Self::redact`] of a string.
    fn text(&self, text: &str, r: &Redactor<'_>) -> Option<String> {
        Some(match self {
            Self::Note => note(text, r),
            Self::Time => chrono::DateTime::parse_from_rfc3339(text)
                .ok()?
                .to_rfc3339(),
            Self::Is(keep) => r.value(*keep, text),
            Self::Header(name) => r.header(name, text)?.1,
            Self::CSeq => r.cseq(text),
            Self::Ssrc => r.ssrc(text),
            Self::Sdp => r.sdp(text),
            Self::Frame => frame(text, r),
            Self::Uuid => uuid(text, r),
            Self::Plain
            | Self::Sequence
            | Self::Fixed
            | Self::Headers
            | Self::Malformed
            | Self::List(_)
            | Self::Object(_) => return None,
        })
    }
}

/// The members of `map` that `members` names, redacted, in the order of
/// `map`.
fn redact_members(
    map: Map<String, Value>,
    members: Members,
    r: &Redactor<'_>,
) -> Map<String, Value> {
    if let Some(call_id) = map.get("call_id").and_then(Value::as_str) {
        r.begin_call(call_id);
    }
    map.into_iter()
        .filter_map(|(name, value)| {
            let (_, member) = members.iter().find(|(known, _)| *known == name)?;
            Some((name, member.redact(value, r)?))
        })
        .collect()
}

/// The headers of one message. Two spellings of one name share an entry, as
/// do all headers that are written under one name because sipnab does not
/// know theirs.
fn headers(map: Map<String, Value>, r: &Redactor<'_>) -> Map<String, Value> {
    let mut out: Map<String, Value> = Map::new();
    for (name, values) in &map {
        for value in values.as_array().into_iter().flatten() {
            let Some((name, value)) = value.as_str().and_then(|v| r.header(name, v)) else {
                continue;
            };
            if let Some(list) = out
                .entry(name)
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
            {
                list.push(value.into());
            }
        }
    }
    out
}

/// One reason a message is malformed: a header name in it is the sender's
/// text, and so is a declared length.
fn malformed(reason: &str, r: &Redactor<'_>) -> String {
    const LENGTH: &str = "content-length mismatch";
    if reason.starts_with(LENGTH) {
        return LENGTH.to_owned();
    }
    match reason.split_once(" header: ") {
        Some((what, name)) => format!("{what} header: {}", r.header_name(name)),
        None if reason.starts_with("malformed CSeq header") => reason.to_owned(),
        None => r.token(reason),
    }
}

/// Text of sipnab with this node's name replaced.
pub(super) fn note(text: &str, r: &Redactor<'_>) -> String {
    let node = node_name();
    if node.is_empty() {
        return text.to_owned();
    }
    text.replace(&format!("node {node}"), &format!("node {}", r.host(node)))
}

/// A frame pointer, `<source>#<ordinal>@<digest>`.
///
/// The source is a file path, which can name a customer. The digest is a hash
/// of the frame with no key, so somebody who guesses the frame can check the
/// guess.
fn frame(pointer: &str, r: &Redactor<'_>) -> String {
    let parts = pointer
        .rsplit_once('@')
        .and_then(|(rest, digest)| Some((rest.rsplit_once('#')?, digest)));
    match parts {
        Some(((source, ordinal), digest)) if ordinal.parse::<u64>().is_ok() => {
            format!("{}#{ordinal}@{}", r.token(source), r.token(digest))
        }
        _ => r.token(pointer),
    }
}

/// The uuid a redacted container has in place of `original`.
///
/// `original` is a hash of the Call-ID, the node and the capture with no key,
/// so somebody who guesses a Call-ID can check the guess. The time of the call
/// in its first 48 bits stays, as `start` does. Under `[vcon] uuid_domain` the
/// last 62 bits say whose uuid it is and stay, and the 12 before them are
/// combined with a keyed number, so two uuids that differ still do.
pub(crate) fn uuid(original: &str, r: &Redactor<'_>) -> String {
    let millis = base_millis(original);
    let hex: String = original.chars().filter(|c| *c != '-').collect();
    let low = u64::from_str_radix(hex.get(16..).unwrap_or_default(), 16).unwrap_or(0);
    let rand_a = u16::from_str_radix(hex.get(13..16).unwrap_or_default(), 16).unwrap_or(0);
    let rand_b = low & 0x3FFF_FFFF_FFFF_FFFF;
    let redacted = if uuid_domain().is_some_and(|domain| domain.custom_c == rand_b) {
        let pad = r.uuid_bits(&millis.to_be_bytes());
        uuid_v8(
            millis,
            rand_a ^ u16::from_be_bytes([pad[0], pad[1]]),
            rand_b,
        )
    } else {
        let bits = r.uuid_bits(original.as_bytes());
        let mut top = [0u8; 8];
        top.copy_from_slice(&bits[2..10]);
        uuid_v8(
            millis,
            u16::from_be_bytes([bits[0], bits[1]]),
            u64::from_be_bytes(top),
        )
    };
    r.remember(&redacted, original);
    redacted
}

/// Redact the body of `attachment`. `false` when it has no table and the
/// container must drop the attachment.
pub(super) fn attachment(attachment: &mut Attachment, r: &Redactor<'_>) -> bool {
    let member = match attachment.purpose {
        MESSAGE_TRACE_PURPOSE => Member::Object(TRACE),
        COMPLETENESS_PURPOSE => Member::Object(COMPLETENESS),
        STIR_REPORT_PURPOSE => Member::Object(STIR_REPORT),
        RELATED_LEGS_PURPOSE => Member::Object(RELATED_LEGS),
        CALL_LEGS_PURPOSE => Member::Object(CALL_LEGS),
        SIPREC_STREAMS_PURPOSE => Member::Object(SIPREC_STREAMS),
        // The names of the operator's own rules and filters, and of sipnab's
        // detections.
        TAGS_PURPOSE => Member::List(&Member::Fixed),
        _ => return false,
    };
    let body = member.redact(std::mem::take(&mut attachment.body), r);
    attachment.body = body.unwrap_or_default();
    !attachment.body.is_null()
}

/// Redact the body of `analysis`. It is null afterwards when `analysis` is not
/// sipnab's own report.
pub(super) fn analysis(analysis: &mut Analysis, r: &Redactor<'_>) {
    let own = analysis.kind == "report" && analysis.vendor == ANALYSIS_VENDOR;
    let body = std::mem::take(&mut analysis.body);
    if own {
        analysis.body = Member::Object(REPORT).redact(body, r).unwrap_or_default();
    }
}
