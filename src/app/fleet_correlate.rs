// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The identifiers a pushed call record carries, so the fleet center can
//! find the other legs of a call that crossed members.
//!
//! A call through an SBC on one member and a PBX on another is two dialogs
//! on two hosts. Each member's record is its REST dialog answer, which names
//! no identifier but the Call-ID, and a B2BUA changes the Call-ID. So a
//! member sends, beside the answer, the values the correlation strategies of
//! [`crate::sip::dialog_store::DialogStore::find_correlated_scored`] compare:
//! [`CallKeys`], built by [`CallKeys::of`] from the same headers and SDP the
//! member reads for its own correlation.
//!
//! What is not sent, and why:
//! - **Endpoint addresses and creation time for the timing heuristic.** Two
//!   hosts' clocks are not one clock, so a guess by timing across members
//!   would join unrelated calls. Across members, only identifiers join.
//! - **The OpenSIPS topology-hiding decode and mapping.** They need the
//!   member's secret or its event stream, and the two legs of a hidden call
//!   pass through the one proxy that hides them, so the member that holds
//!   the secret sees both.
//!
//! # The join
//!
//! The center joins legs ([`legs`]) among the call records it holds, by the
//! member's own strategies in their order and at their scores
//! ([`strongest`]): Session-ID, a configured header, `related-icid`, the SDP
//! origin (by the rule of [`crate::sip::sdp_origin`], over every record that
//! carries it), `icid-value` and the Via branch. A candidate's lifetime
//! must come within [`MAX_CLOCK_SKEW_SECS`] of the source's. A record
//! without keys is counted, never guessed at.
//!
//! # Bounds
//!
//! A list holds at most [`MAX_KEY_VALUES`] values of at most
//! [`MAX_KEY_BYTES`] bytes each. A longer value is left out whole, never
//! cut, because a cut value could equal another call's; what is left out is
//! counted in [`CallKeys::left_out`]. The center refuses keys over the
//! bounds ([`CallKeys::check`]).

use std::collections::BTreeSet;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::sip::SipMethod;
use crate::sip::dialog::SipDialog;
use crate::sip::dialog_store::CorrelationReason;

/// The most values one list of [`CallKeys`] holds.
pub const MAX_KEY_VALUES: usize = 16;

/// The longest value one list of [`CallKeys`] holds, in bytes.
pub const MAX_KEY_BYTES: usize = 256;

/// Where a dialog's first message went: the hop of the SDP origin rule
/// ([`crate::sip::sdp_origin::OriginCarrier::hop`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hop {
    /// Sending address.
    pub src: IpAddr,
    /// Receiving address.
    pub dst: IpAddr,
    /// Receiving port.
    pub dst_port: u16,
}

/// The identifiers of one call, as a member saw them.
///
/// Every list is sorted, holds each value once and is left out of the JSON
/// when empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallKeys {
    /// Time of the dialog's oldest message, on the member's clock.
    pub first_at: DateTime<Utc>,
    /// Time of the dialog's newest message, on the member's clock.
    pub last_at: DateTime<Utc>,
    /// The hop of the dialog's first message.
    pub hop: Hop,
    /// The RFC 7989 `Session-ID` UUIDs usable for correlation: well formed
    /// and not nil, both halves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_ids: Vec<String>,
    /// The values of the headers named in `[sip] xcid_headers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub x_call_ids: Vec<String>,
    /// The RFC 7315 `icid-value`s of `P-Charging-Vector`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub icids: Vec<String>,
    /// The RFC 7315 `related-icid`s of `P-Charging-Vector`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_icids: Vec<String>,
    /// The RFC 8866 origin tuples of the dialog's SDP: username, sess-id,
    /// nettype, addrtype and unicast address, separated by one space.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sdp_origins: Vec<String>,
    /// The `branch` parameters of the Via headers of the dialog's INVITEs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via_branches: Vec<String>,
    /// Values left out: over [`MAX_KEY_BYTES`], or past [`MAX_KEY_VALUES`]
    /// in their list.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub left_out: u64,
}

/// Whether `n` is zero, for serde.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl CallKeys {
    /// The keys of `dialog`, with the values of the headers `xcid_headers`
    /// (the member's `[sip] xcid_headers`).
    #[must_use]
    pub fn of(dialog: &SipDialog, xcid_headers: &[String]) -> Self {
        let mut left_out = 0;
        let messages = &dialog.messages;
        let session_ids = bounded(
            messages
                .iter()
                .filter_map(|m| m.header("Session-ID"))
                .filter_map(crate::sip::session_id::SessionId::parse)
                .flat_map(|id| {
                    id.correlatable()
                        .into_iter()
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                }),
            &mut left_out,
        );
        let x_call_ids = bounded(
            messages.iter().flat_map(|m| {
                xcid_headers
                    .iter()
                    .filter_map(move |h| m.header(h).map(str::to_string))
            }),
            &mut left_out,
        );
        let icids = bounded(
            messages.iter().flat_map(|m| {
                crate::sip::charging_vector::message_icids(m)
                    .into_iter()
                    .map(std::borrow::Cow::into_owned)
            }),
            &mut left_out,
        );
        let related_icids = bounded(
            messages.iter().flat_map(|m| {
                crate::sip::charging_vector::message_related_icids(m)
                    .into_iter()
                    .map(std::borrow::Cow::into_owned)
            }),
            &mut left_out,
        );
        let sdp_origins = bounded(
            crate::sip::dialog_store::dialog_origin_keys(dialog)
                .into_iter()
                .map(|k| {
                    format!(
                        "{} {} {} {} {}",
                        k.username, k.sess_id, k.nettype, k.addrtype, k.unicast_address
                    )
                }),
            &mut left_out,
        );
        let via_branches = bounded(
            messages
                .iter()
                .filter(|m| m.is_request && m.method.as_ref() == Some(&SipMethod::Invite))
                .flat_map(|m| m.via_headers())
                .filter_map(crate::sip::dialog_store::extract_via_branch)
                .map(str::to_string),
            &mut left_out,
        );
        let carrier = crate::sip::sdp_origin::OriginCarrier::of(dialog);
        Self {
            first_at: carrier.start,
            last_at: carrier.end,
            hop: Hop {
                src: carrier.src,
                dst: carrier.dst,
                dst_port: carrier.dst_port,
            },
            session_ids,
            x_call_ids,
            icids,
            related_icids,
            sdp_origins,
            via_branches,
            left_out,
        }
    }

    /// Keys with no identifier, of a call from 192.0.2.10 to
    /// 192.0.2.20:5060 that lasted from `first_at` to one second later.
    #[cfg(test)]
    pub(crate) fn bare(first_at: DateTime<Utc>) -> Self {
        Self {
            first_at,
            last_at: first_at + chrono::TimeDelta::seconds(1),
            hop: Hop {
                src: IpAddr::from([192, 0, 2, 10]),
                dst: IpAddr::from([192, 0, 2, 20]),
                dst_port: 5060,
            },
            session_ids: Vec::new(),
            x_call_ids: Vec::new(),
            icids: Vec::new(),
            related_icids: Vec::new(),
            sdp_origins: Vec::new(),
            via_branches: Vec::new(),
            left_out: 0,
        }
    }

    /// The lists, each with its name, in the order of the JSON.
    fn lists(&self) -> [(&'static str, &[String]); 6] {
        [
            ("session_ids", &self.session_ids),
            ("x_call_ids", &self.x_call_ids),
            ("icids", &self.icids),
            ("related_icids", &self.related_icids),
            ("sdp_origins", &self.sdp_origins),
            ("via_branches", &self.via_branches),
        ]
    }

    /// Check keys a member sent: the bounds of [`CallKeys::of`], and a last
    /// message no earlier than the first.
    ///
    /// # Errors
    ///
    /// A list holds more than [`MAX_KEY_VALUES`] values, or an empty value,
    /// one over [`MAX_KEY_BYTES`] or one holding a control character; or
    /// `last_at` is before `first_at`. The message names the list.
    pub fn check(&self) -> Result<(), String> {
        if self.last_at < self.first_at {
            return Err("last_at is before first_at".to_string());
        }
        for (name, values) in self.lists() {
            if values.len() > MAX_KEY_VALUES {
                return Err(format!(
                    "{name} holds {} values; at most {MAX_KEY_VALUES}",
                    values.len()
                ));
            }
            if values
                .iter()
                .any(|v| v.is_empty() || v.len() > MAX_KEY_BYTES)
            {
                return Err(format!(
                    "{name} holds a value that is empty or over {MAX_KEY_BYTES} bytes"
                ));
            }
            // A reader's terminal or agent is shown these values; a member
            // sends U+FFFD in their place ([`bounded`]).
            if values.iter().any(|v| v.contains(char::is_control)) {
                return Err(format!("{name} holds a value with a control character"));
            }
        }
        Ok(())
    }
}

/// `values` sorted, each once, without the empty ones, at most
/// [`MAX_KEY_VALUES`] of at most [`MAX_KEY_BYTES`] bytes; each value left out
/// for a bound is added to `left_out`. Each control character becomes
/// U+FFFD first, so two members that saw the same bytes hold the same key.
fn bounded(values: impl Iterator<Item = String>, left_out: &mut u64) -> Vec<String> {
    let mut set = BTreeSet::new();
    for value in values {
        let value = if value.contains(char::is_control) {
            crate::output::query::clean(&value)
        } else {
            value
        };
        if value.len() > MAX_KEY_BYTES {
            *left_out = left_out.saturating_add(1);
        } else if !value.is_empty() {
            set.insert(value);
        }
    }
    let over = set.len().saturating_sub(MAX_KEY_VALUES);
    *left_out = left_out.saturating_add(u64::try_from(over).unwrap_or(u64::MAX));
    set.into_iter().take(MAX_KEY_VALUES).collect()
}

/// The longest time, in seconds, that two members' clocks may disagree by
/// for their legs of one call to be joined: a candidate's lifetime must
/// come within this of the source's (`within_skew`).
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;

/// The receive-time window searched on each side of the source's receipt,
/// in seconds, when a question gives none.
pub const DEFAULT_WINDOW_SECS: i64 = 3600;

/// The narrowest and the widest `window_secs` a question may give.
pub const WINDOW_SECS_RANGE: std::ops::RangeInclusive<i64> = 60..=86_400;

/// The most legs one answer lists, the strongest first.
pub const MAX_LEGS: usize = 100;

/// One call record the center holds, as a join reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Held {
    /// The member that pushed it.
    pub member: String,
    /// The call's Call-ID on that member.
    pub call_id: String,
    /// When the center received it.
    pub received_at: DateTime<Utc>,
    /// What selected it on the member.
    pub selected_by: String,
    /// Its keys; `None` from a member of release 0.5.299 or earlier.
    pub keys: Option<CallKeys>,
}

/// One other leg of the source's call, and the strategy that joined it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Leg {
    /// The member that holds the leg.
    pub member: String,
    /// The leg's Call-ID on that member.
    pub call_id: String,
    /// When the center received the leg's record.
    pub received_at: DateTime<Utc>,
    /// What selected the leg on its member.
    pub selected_by: String,
    /// The strategy's confidence, as the member's own correlation scores it.
    pub score: u8,
    /// The strategy, by the name `GET /v1/dialogs/{call_id}/correlated`
    /// gives it.
    pub strategy: &'static str,
}

/// What a join found among the records a question read.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Found {
    /// The legs, strongest first, then the earliest received, at most
    /// [`MAX_LEGS`].
    pub legs: Vec<Leg>,
    /// How many legs were joined before the cap.
    pub matched: usize,
    /// Records read that carry keys, the source's own left out.
    pub keyed: usize,
    /// Records read that carry none, so could not be joined.
    pub unkeyed: usize,
}

/// Whether `a` and `b` came within [`MAX_CLOCK_SKEW_SECS`] of each other.
fn within_skew(a: &CallKeys, b: &CallKeys) -> bool {
    let skew = chrono::TimeDelta::seconds(MAX_CLOCK_SKEW_SECS);
    a.first_at - skew <= b.last_at && b.first_at - skew <= a.last_at
}

/// The carrier facts of the SDP origin rule for `keys`.
fn carrier(keys: &CallKeys) -> crate::sip::sdp_origin::OriginCarrier {
    crate::sip::sdp_origin::OriginCarrier {
        src: keys.hop.src,
        dst: keys.hop.dst,
        dst_port: keys.hop.dst_port,
        start: keys.first_at,
        end: keys.last_at,
    }
}

/// Whether `a` and `b` share a value.
fn share(a: &[String], b: &[String]) -> bool {
    a.iter().any(|v| b.contains(v))
}

/// The strongest strategy that joins the leg `candidate` (Call-ID
/// `candidate_id`) to the source `source` (Call-ID `source_id`), in the
/// order of the member's own correlation, with the timing guess and the
/// topology-hiding strategies left out; `None` when none does.
/// `origin_joins` is the SDP origin rule's answer for the pair.
#[must_use]
pub fn strongest(
    source_id: &str,
    source: &CallKeys,
    candidate_id: &str,
    candidate: &CallKeys,
    origin_joins: bool,
) -> Option<CorrelationReason> {
    // RFC 7989: set intersection of the correlatable UUIDs.
    if share(&source.session_ids, &candidate.session_ids) {
        return Some(CorrelationReason::SessionId);
    }
    if source.x_call_ids.iter().any(|v| v == candidate_id)
        || candidate.x_call_ids.iter().any(|v| v == source_id)
    {
        return Some(CorrelationReason::XCallId);
    }
    if share(&source.related_icids, &candidate.icids)
        || share(&source.icids, &candidate.related_icids)
    {
        return Some(CorrelationReason::ChargingVectorRelatedIcid);
    }
    if origin_joins {
        return Some(CorrelationReason::SdpOrigin);
    }
    if share(&source.icids, &candidate.icids) {
        return Some(CorrelationReason::ChargingVectorIcid);
    }
    if share(&source.via_branches, &candidate.via_branches) {
        return Some(CorrelationReason::ViaBranch);
    }
    None
}

/// The legs among `held` that join `source`: each other record with keys
/// whose lifetime comes within [`MAX_CLOCK_SKEW_SECS`] of the source's and
/// that [`strongest`] joins. A member's record of one call held twice (it
/// changed after it was pushed) counts once, its newest. The source's own
/// records are left out. A shared SDP origin joins only by the rule of
/// [`crate::sip::sdp_origin`] over every record in `held` that carries it.
#[must_use]
pub fn legs(source_id: &str, source_member: &str, source: &CallKeys, held: &[Held]) -> Found {
    use std::collections::BTreeMap;
    let mut newest: BTreeMap<(&str, &str), &Held> = BTreeMap::new();
    for record in held {
        let key = (record.member.as_str(), record.call_id.as_str());
        if key == (source_member, source_id) {
            continue;
        }
        let keep = newest
            .get(&key)
            .is_none_or(|kept| kept.received_at < record.received_at);
        if keep {
            newest.insert(key, record);
        }
    }
    let mut found = Found::default();
    let keyed: Vec<(&Held, &CallKeys)> = newest
        .values()
        .filter_map(|record| match &record.keys {
            Some(keys) => Some((*record, keys)),
            None => {
                found.unkeyed += 1;
                None
            }
        })
        .collect();
    found.keyed = keyed.len();
    // The origins of the source that the rule lets join: not reused among
    // every keyed record and the source.
    let joinable: Vec<&String> = source
        .sdp_origins
        .iter()
        .filter(|origin| {
            let carriers: Vec<_> = std::iter::once(source)
                .chain(keyed.iter().map(|(_, keys)| *keys))
                .filter(|keys| keys.sdp_origins.contains(origin))
                .map(carrier)
                .collect();
            !crate::sip::sdp_origin::origin_reused(&carriers)
        })
        .collect();
    let mut legs: Vec<Leg> = keyed
        .into_iter()
        .filter(|(_, keys)| within_skew(source, keys))
        .filter_map(|(record, keys)| {
            let origin_joins = joinable.iter().any(|o| keys.sdp_origins.contains(o))
                && crate::sip::sdp_origin::lifetimes_overlap(&carrier(source), &carrier(keys));
            let reason = strongest(source_id, source, &record.call_id, keys, origin_joins)?;
            Some(Leg {
                member: record.member.clone(),
                call_id: record.call_id.clone(),
                received_at: record.received_at,
                selected_by: record.selected_by.clone(),
                score: reason.score(),
                strategy: reason.strategy().0,
            })
        })
        .collect();
    crate::sort::sort_by_dyn(&mut legs, &mut |a, b| {
        (
            std::cmp::Reverse(a.score),
            a.received_at,
            &a.member,
            &a.call_id,
        )
            .cmp(&(
                std::cmp::Reverse(b.score),
                b.received_at,
                &b.member,
                &b.call_id,
            ))
    });
    found.matched = legs.len();
    legs.truncate(MAX_LEGS);
    found.legs = legs;
    found
}

/// What `GET /v1/fleet/correlated` asks: the source record, by its member
/// and its Call-ID, and the receive-time window searched around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegQuery {
    /// `member`: the member that pushed the source record.
    pub member: String,
    /// `call_id`: the source's Call-ID on that member.
    pub call_id: String,
    /// `window_secs`: searched on each side of the source's receipt.
    pub window_secs: i64,
}

impl LegQuery {
    /// The question the query string's `pairs` ask.
    ///
    /// # Errors
    ///
    /// `member` or `call_id` is missing or empty, `call_id` is longer than
    /// [`super::fleet_history::MAX_CALL_ID_BYTES`] bytes, `window_secs` is
    /// not a number in [`WINDOW_SECS_RANGE`], or a parameter is another or
    /// given twice. The message names the parameter.
    pub fn parse(pairs: &[(String, String)], max_call_id_bytes: usize) -> Result<Self, String> {
        let mut member = None;
        let mut call_id = None;
        let mut window_secs = None;
        for (name, value) in pairs {
            let slot = match name.as_str() {
                "member" => &mut member,
                "call_id" => &mut call_id,
                "window_secs" => &mut window_secs,
                other => {
                    return Err(format!(
                        "unknown parameter {other:?}; this route reads member, call_id and window_secs"
                    ));
                }
            };
            if slot.replace(value.clone()).is_some() {
                return Err(format!("{name} is given more than once"));
            }
        }
        let member = member
            .filter(|m| !m.is_empty())
            .ok_or("member is required: the member that pushed the call")?;
        let call_id = call_id
            .filter(|c| !c.is_empty())
            .ok_or("call_id is required: the call's Call-ID on that member")?;
        if call_id.len() > max_call_id_bytes {
            return Err(format!("call_id is longer than {max_call_id_bytes} bytes"));
        }
        let window_secs = match window_secs {
            None => DEFAULT_WINDOW_SECS,
            Some(text) => text
                .parse::<i64>()
                .ok()
                .filter(|secs| WINDOW_SECS_RANGE.contains(secs))
                .ok_or_else(|| {
                    format!(
                        "window_secs must be a number of seconds from {} to {}",
                        WINDOW_SECS_RANGE.start(),
                        WINDOW_SECS_RANGE.end()
                    )
                })?,
        };
        Ok(Self {
            member,
            call_id,
            window_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a test returns.
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// `2027-01-15T08:00:00Z` plus `secs` seconds.
    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_799_999_000 + secs, 0).unwrap_or_default()
    }

    /// One SIP message of `call_id` with `extra` headers and `body`, seen at
    /// `seen`, sent from 192.0.2.10 to 192.0.2.20:5060.
    fn sip(
        first_line: &str,
        call_id: &str,
        cseq: &str,
        extra: &[&str],
        body: &str,
        seen: DateTime<Utc>,
    ) -> crate::sip::SipMessage {
        let via = format!("Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{call_id}");
        let call_id_header = format!("Call-ID: {call_id}");
        let cseq_header = format!("CSeq: {cseq}");
        let length = format!("Content-Length: {}", body.len());
        let mut headers = vec![
            via.as_str(),
            "From: <sip:+12025550101@example.com>;tag=a",
            "To: <sip:+12025550102@example.com>",
            call_id_header.as_str(),
            cseq_header.as_str(),
        ];
        headers.extend_from_slice(extra);
        if !body.is_empty() {
            headers.push("Content-Type: application/sdp");
        }
        headers.push(length.as_str());
        let raw = crate::test_utils::build_sip_message(first_line, &headers, body.as_bytes());
        crate::sip::parser::parse_sip(
            &raw,
            seen,
            IpAddr::from([192, 0, 2, 10]),
            IpAddr::from([192, 0, 2, 20]),
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .unwrap_or_else(|e| panic!("the test's own message parses: {e:?}"))
    }

    /// An SDP body with the origin `origin`.
    fn sdp(origin: &str) -> String {
        format!(
            "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
             m=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        )
    }

    /// The keys, with the header names `xcid`, of the dialog `call_id` of an
    /// INVITE with `extra` headers and `body` at `at(0)` and a 486 at
    /// `at(2)`.
    fn keys_of(
        call_id: &str,
        extra: &[&str],
        body: &str,
        xcid: &[String],
    ) -> Result<CallKeys, String> {
        let mut store = crate::sip::dialog_store::DialogStore::new(10, false);
        let invite = "INVITE sip:+12025550102@example.com SIP/2.0";
        store.process_message(sip(invite, call_id, "1 INVITE", extra, body, at(0)));
        store.process_message(sip(
            "SIP/2.0 486 Busy Here",
            call_id,
            "1 INVITE",
            extra,
            "",
            at(2),
        ));
        let dialog = store.get(call_id).ok_or_else(|| "the dialog".to_string())?;
        Ok(CallKeys::of(dialog, xcid))
    }

    const SESSION: &str =
        "Session-ID: ab30317f1a784dc48ff824d0d3715d86;remote=47755a9de7794ba387653f2099600ef2";

    #[test]
    fn success_the_keys_of_a_call_name_each_identifier_the_strategies_compare() -> TestResult {
        let extra = [
            SESSION,
            "X-CID: leg-a@example.com",
            "P-Charging-Vector: icid-value=1234bc9876e;related-icid=5678;orig-ioi=home1.net",
        ];
        let got = keys_of(
            "a@example.com",
            &extra,
            &sdp("- 2890844526 1 IN IP4 192.0.2.10"),
            &["X-CID".to_string()],
        )?;
        assert_eq!(
            got.session_ids,
            [
                "47755a9de7794ba387653f2099600ef2",
                "ab30317f1a784dc48ff824d0d3715d86"
            ],
            "both halves of the Session-ID"
        );
        assert_eq!(
            got.x_call_ids,
            ["leg-a@example.com"],
            "the xcid header value"
        );
        assert_eq!(got.icids, ["1234bc9876e"], "the icid-value");
        assert_eq!(got.related_icids, ["5678"], "the related-icid");
        assert_eq!(
            got.sdp_origins,
            ["- 2890844526 IN IP4 192.0.2.10"],
            "the origin tuple without sess-version"
        );
        assert_eq!(
            got.via_branches,
            ["z9hG4bKa@example.com"],
            "the INVITE's branch"
        );
        assert_eq!(got.left_out, 0, "nothing left out");
        Ok(())
    }

    #[test]
    fn success_the_keys_carry_the_lifetime_and_hop_of_the_origin_rule() -> TestResult {
        let got = keys_of("a@example.com", &[], "", &[])?;
        assert_eq!(
            (got.first_at, got.last_at),
            (at(0), at(2)),
            "first and last message"
        );
        assert_eq!(
            got.hop,
            Hop {
                src: IpAddr::from([192, 0, 2, 10]),
                dst: IpAddr::from([192, 0, 2, 20]),
                dst_port: 5060
            },
            "the first message's hop"
        );
        Ok(())
    }

    #[test]
    fn success_keys_read_back_from_their_json() -> TestResult {
        let keys = keys_of(
            "a@example.com",
            &[SESSION],
            &sdp("u 1 1 IN IP4 192.0.2.10"),
            &[],
        )?;
        let back: CallKeys = serde_json::from_str(&serde_json::to_string(&keys)?)?;
        assert_eq!(back, keys, "keys read back equal");
        assert_eq!(
            back.check(),
            Ok(()),
            "keys a member built pass the center's check"
        );
        Ok(())
    }

    #[test]
    fn failure_a_header_not_named_in_xcid_headers_is_not_a_key() -> TestResult {
        let got = keys_of("a@example.com", &["X-CID: leg-a"], "", &[])?;
        assert!(
            got.x_call_ids.is_empty(),
            "no xcid header configured: {got:?}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_nil_or_malformed_session_id_is_not_a_key() -> TestResult {
        let nil = "Session-ID: 00000000000000000000000000000000";
        assert!(
            keys_of("a@example.com", &[nil], "", &[])?
                .session_ids
                .is_empty(),
            "a nil Session-ID ties nothing"
        );
        let bad = "Session-ID: not-a-uuid";
        assert!(
            keys_of("b@example.com", &[bad], "", &[])?
                .session_ids
                .is_empty(),
            "a malformed Session-ID ties nothing"
        );
        Ok(())
    }

    #[test]
    fn failure_the_center_refuses_keys_over_a_bound() {
        let base = CallKeys::bare(at(0));
        let mut many = base.clone();
        many.icids = (0..=MAX_KEY_VALUES).map(|i| format!("i{i}")).collect();
        assert_eq!(
            many.check(),
            Err("icids holds 17 values; at most 16".to_string()),
            "too many values"
        );
        let mut long = base.clone();
        long.via_branches = vec!["b".repeat(MAX_KEY_BYTES + 1)];
        assert_eq!(
            long.check(),
            Err("via_branches holds a value that is empty or over 256 bytes".to_string()),
            "a long value"
        );
        let mut empty = base.clone();
        empty.session_ids = vec![String::new()];
        assert!(empty.check().is_err(), "an empty value");
        let mut backwards = base;
        backwards.last_at = at(-1);
        assert_eq!(
            backwards.check(),
            Err("last_at is before first_at".to_string()),
            "a lifetime that ends before it starts"
        );
    }

    /// A key holding a C0 or C1 control character is refused at the
    /// center, and a member never sends one: it cleans each value first,
    /// so two members that saw the same bytes still hold the same key.
    #[test]
    fn failure_a_control_character_in_a_key_is_refused() {
        let mut keys = CallKeys::bare(at(0));
        keys.x_call_ids = vec!["a\u{1b}[2J".to_string()];
        assert_eq!(
            keys.check(),
            Err("x_call_ids holds a value with a control character".to_string()),
            "a C0 escape is refused"
        );
        keys.x_call_ids = vec!["a\u{9b}b".to_string()];
        assert!(keys.check().is_err(), "a C1 escape is refused");
        let mut left_out = 0;
        assert_eq!(
            bounded(["a\u{1b}[2J".to_string()].into_iter(), &mut left_out),
            ["a\u{FFFD}[2J"],
            "the member keeps the value with U+FFFD in place of the escape"
        );
        assert_eq!(left_out, 0, "nothing is left out");
    }

    #[test]
    fn edge_a_value_over_the_byte_bound_is_left_out_whole_and_counted() {
        let mut left_out = 0;
        let long = "x".repeat(MAX_KEY_BYTES + 1);
        let fits = "y".repeat(MAX_KEY_BYTES);
        let got = bounded([long, fits.clone()].into_iter(), &mut left_out);
        assert_eq!(got, [fits], "the long value is not cut to fit");
        assert_eq!(left_out, 1, "and it is counted");
    }

    #[test]
    fn edge_values_past_the_count_bound_are_counted_and_the_rest_sorted_once() {
        let mut left_out = 0;
        let values = (0..20).rev().chain(0..20).map(|i| format!("v{i:02}"));
        let got = bounded(values, &mut left_out);
        assert_eq!(got.len(), MAX_KEY_VALUES, "the count bound");
        assert_eq!(got.first().map(String::as_str), Some("v00"), "sorted");
        assert_eq!(left_out, 4, "20 distinct values, 16 kept");
    }

    // ----- the join -----

    const U1: &str = "ab30317f1a784dc48ff824d0d3715d86";
    const U2: &str = "47755a9de7794ba387653f2099600ef2";

    /// The record `call_id` of `member`, received at `at(secs)`.
    fn held(member: &str, call_id: &str, secs: i64, keys: Option<CallKeys>) -> Held {
        Held {
            member: member.to_string(),
            call_id: call_id.to_string(),
            received_at: at(secs),
            selected_by: "failed".to_string(),
            keys,
        }
    }

    /// Keys of a call open from `at(start)` to a second later, with `set`
    /// applied.
    fn keys(start: i64, set: impl Fn(&mut CallKeys)) -> CallKeys {
        let mut keys = CallKeys::bare(at(start));
        set(&mut keys);
        keys
    }

    /// `values` as owned strings.
    fn owned(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_string()).collect()
    }

    /// The (member, Call-ID, strategy, score) of each leg of `found`.
    fn named(found: &Found) -> Vec<(&str, &str, &str, u8)> {
        found
            .legs
            .iter()
            .map(|l| (l.member.as_str(), l.call_id.as_str(), l.strategy, l.score))
            .collect()
    }

    #[test]
    fn success_a_shared_session_id_joins_a_leg_on_another_member() {
        let source = keys(0, |k| k.session_ids = owned(&[U1, U2]));
        let held = [
            held("sbc", "a@sbc", 5, Some(source.clone())),
            held(
                "pbx",
                "b@pbx",
                6,
                Some(keys(0, |k| k.session_ids = owned(&[U2]))),
            ),
        ];
        let found = legs("a@sbc", "sbc", &source, &held);
        assert_eq!(
            named(&found),
            [("pbx", "b@pbx", "session_id", 100)],
            "the PBX's leg, by the strategy the member names"
        );
        assert_eq!((found.keyed, found.unkeyed), (1, 0), "one record compared");
    }

    #[test]
    fn failure_a_decoy_with_similar_timing_and_no_shared_identifier_is_not_joined() {
        let source = keys(0, |k| {
            k.session_ids = owned(&[U1]);
            k.via_branches = owned(&["z9hG4bKa"]);
        });
        let decoy = keys(0, |k| {
            k.session_ids = owned(&[U2]);
            k.via_branches = owned(&["z9hG4bKd"]);
        });
        let found = legs(
            "a@sbc",
            "sbc",
            &source,
            &[held("pbx", "d@pbx", 0, Some(decoy))],
        );
        assert!(
            found.legs.is_empty(),
            "the same second is not evidence: {found:?}"
        );
        assert_eq!(found.keyed, 1, "the decoy was compared");
    }

    #[test]
    fn success_each_identifier_joins_at_the_score_the_member_gives_it() {
        let cases: [(&str, CallKeys, CallKeys); 5] = [
            (
                "x_call_id",
                keys(0, |k| k.x_call_ids = owned(&["b@pbx"])),
                keys(0, |_| {}),
            ),
            (
                "x_call_id",
                keys(0, |_| {}),
                keys(0, |k| k.x_call_ids = owned(&["a@sbc"])),
            ),
            (
                "charging_vector_related_icid",
                keys(0, |k| k.icids = owned(&["i1"])),
                keys(0, |k| k.related_icids = owned(&["i1"])),
            ),
            (
                "charging_vector_icid",
                keys(0, |k| k.icids = owned(&["i1"])),
                keys(0, |k| k.icids = owned(&["i1"])),
            ),
            (
                "via_branch",
                keys(0, |k| k.via_branches = owned(&["z9hG4bK1"])),
                keys(0, |k| k.via_branches = owned(&["z9hG4bK1"])),
            ),
        ];
        let scores = [100, 100, 95, 85, 80];
        for ((strategy, source, other), score) in cases.into_iter().zip(scores) {
            let found = legs(
                "a@sbc",
                "sbc",
                &source,
                &[held("pbx", "b@pbx", 1, Some(other))],
            );
            assert_eq!(
                named(&found),
                [("pbx", "b@pbx", strategy, score)],
                "{strategy} joins at {score}"
            );
        }
    }

    #[test]
    fn success_the_strongest_shared_identifier_names_the_leg() {
        let source = keys(0, |k| {
            k.icids = owned(&["i1"]);
            k.via_branches = owned(&["z9hG4bK1"]);
            k.session_ids = owned(&[U1]);
        });
        let found = legs(
            "a",
            "sbc",
            &source,
            &[held("pbx", "b", 1, Some(source.clone()))],
        );
        assert_eq!(
            named(&found),
            [("pbx", "b", "session_id", 100)],
            "Session-ID first"
        );
    }

    /// Keys carrying the origin `o` on the hop to `dst`, open from `at(start)`.
    fn origin(start: i64, dst: [u8; 4], o: &str) -> CallKeys {
        keys(start, |k| {
            k.sdp_origins = owned(&[o]);
            k.hop.dst = IpAddr::from(dst);
        })
    }

    const ORIGIN: &str = "- 2890844526 IN IP4 192.0.2.10";

    #[test]
    fn success_an_sdp_origin_joins_overlapping_legs_on_two_hops() {
        let source = origin(0, [192, 0, 2, 20], ORIGIN);
        let other = origin(0, [192, 0, 2, 30], ORIGIN);
        let found = legs("a", "sbc", &source, &[held("pbx", "b", 1, Some(other))]);
        assert_eq!(
            named(&found),
            [("pbx", "b", "sdp_origin", 90)],
            "one session, two hops"
        );
    }

    #[test]
    fn failure_an_sdp_origin_reused_on_one_hop_joins_nothing() {
        let source = origin(0, [192, 0, 2, 20], ORIGIN);
        let held = [
            held("pbx", "b", 1, Some(origin(0, [192, 0, 2, 30], ORIGIN))),
            held("pbx", "c", 1, Some(origin(0, [192, 0, 2, 30], ORIGIN))),
        ];
        let found = legs("a", "sbc", &source, &held);
        assert!(
            found.legs.is_empty(),
            "two calls on one hop reuse the origin: {found:?}"
        );
    }

    #[test]
    fn failure_an_sdp_origin_on_legs_that_do_not_overlap_joins_nothing() {
        let source = origin(0, [192, 0, 2, 20], ORIGIN);
        let later = origin(10, [192, 0, 2, 30], ORIGIN);
        let found = legs("a", "sbc", &source, &[held("pbx", "b", 11, Some(later))]);
        assert!(
            found.legs.is_empty(),
            "one after the other is two calls: {found:?}"
        );
    }

    #[test]
    fn failure_a_leg_past_the_clock_skew_is_not_joined() {
        let source = keys(0, |k| k.session_ids = owned(&[U1]));
        // The source ends at at(1); this one starts one second past the bound.
        let late = keys(1 + MAX_CLOCK_SKEW_SECS + 1, |k| {
            k.session_ids = owned(&[U1])
        });
        let found = legs("a", "sbc", &source, &[held("pbx", "b", 400, Some(late))]);
        assert!(found.legs.is_empty(), "past the skew: {found:?}");
    }

    #[test]
    fn edge_a_leg_at_the_clock_skew_bound_is_joined() {
        let source = keys(0, |k| k.session_ids = owned(&[U1]));
        let late = keys(1 + MAX_CLOCK_SKEW_SECS, |k| k.session_ids = owned(&[U1]));
        let found = legs("a", "sbc", &source, &[held("pbx", "b", 400, Some(late))]);
        assert_eq!(found.legs.len(), 1, "at the bound: {found:?}");
    }

    #[test]
    fn edge_records_without_keys_are_counted_and_never_joined() {
        let source = keys(0, |k| k.session_ids = owned(&[U1]));
        let found = legs("a", "sbc", &source, &[held("pbx", "b", 1, None)]);
        assert_eq!(
            (found.legs.len(), found.keyed, found.unkeyed),
            (0, 0, 1),
            "counted as unkeyed"
        );
    }

    #[test]
    fn edge_the_source_is_left_out_and_a_leg_held_twice_counts_once_its_newest() {
        let source = keys(0, |k| k.session_ids = owned(&[U1]));
        let held = [
            held("sbc", "a", 1, Some(source.clone())),
            held("sbc", "a", 9, Some(source.clone())),
            held("pbx", "b", 2, Some(source.clone())),
            held("pbx", "b", 7, Some(source.clone())),
        ];
        let found = legs("a", "sbc", &source, &held);
        assert_eq!(named(&found), [("pbx", "b", "session_id", 100)], "one leg");
        assert_eq!(
            found.legs.first().map(|l| l.received_at),
            Some(at(7)),
            "its newest record"
        );
        assert_eq!(found.keyed, 1, "the source's own records are not compared");
    }

    #[test]
    fn edge_legs_past_the_cap_are_counted() {
        let source = keys(0, |k| k.session_ids = owned(&[U1]));
        let held: Vec<Held> = (0..=MAX_LEGS)
            .map(|i| held("pbx", &format!("b{i:03}"), 1, Some(source.clone())))
            .collect();
        let found = legs("a", "sbc", &source, &held);
        assert_eq!(
            (found.legs.len(), found.matched),
            (MAX_LEGS, MAX_LEGS + 1),
            "the cap and the count"
        );
    }

    #[test]
    fn success_keys_join_as_the_members_own_correlation_does() -> TestResult {
        let invite = "INVITE sip:+12025550102@example.com SIP/2.0";
        let pairs = [
            (
                format!("Session-ID: {U1};remote={U2}"),
                format!("Session-ID: {U2};remote={U1}"),
            ),
            (
                "P-Charging-Vector: icid-value=leg-1".to_string(),
                "P-Charging-Vector: icid-value=leg-2;related-icid=leg-1".to_string(),
            ),
        ];
        for (n, (a, b)) in pairs.iter().enumerate() {
            let mut store = crate::sip::dialog_store::DialogStore::new(10, false);
            let (id_a, id_b) = (format!("a{n}@example.com"), format!("b{n}@example.com"));
            store.process_message(sip(invite, &id_a, "1 INVITE", &[a.as_str()], "", at(0)));
            store.process_message(sip(invite, &id_b, "1 INVITE", &[b.as_str()], "", at(0)));
            let local = store.find_correlated_scored(&id_a);
            let local: Vec<(&str, u8)> = local
                .iter()
                .map(|r| (r.reason.strategy().0, r.score))
                .collect();
            let source = CallKeys::of(store.get(&id_a).ok_or("a")?, &[]);
            let other = CallKeys::of(store.get(&id_b).ok_or("b")?, &[]);
            let found = legs(&id_a, "m", &source, &[held("m", &id_b, 0, Some(other))]);
            let center: Vec<(&str, u8)> =
                found.legs.iter().map(|l| (l.strategy, l.score)).collect();
            assert_eq!(
                center, local,
                "pair {n}: the center joins as the member does"
            );
        }
        Ok(())
    }

    // ----- the question -----

    /// `pairs` as a query string's pairs.
    fn pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn success_a_question_names_the_call_and_takes_the_default_window() -> TestResult {
        let ask = LegQuery::parse(&pairs(&[("member", "sbc"), ("call_id", "a@x")]), 1024)?;
        assert_eq!(
            ask,
            LegQuery {
                member: "sbc".to_string(),
                call_id: "a@x".to_string(),
                window_secs: DEFAULT_WINDOW_SECS
            },
            "the default window"
        );
        Ok(())
    }

    #[test]
    fn failure_a_question_without_its_call_or_with_another_parameter_is_refused() {
        let refused = |p: &[(&str, &str)]| LegQuery::parse(&pairs(p), 8).err().unwrap_or_default();
        assert!(
            refused(&[("call_id", "a")]).starts_with("member is required"),
            "member"
        );
        assert!(
            refused(&[("member", "m")]).starts_with("call_id is required"),
            "call_id"
        );
        assert!(
            refused(&[("member", "m"), ("call_id", "a"), ("limit", "1")])
                .starts_with("unknown parameter \"limit\""),
            "another parameter"
        );
        assert_eq!(
            refused(&[("member", "m"), ("member", "n"), ("call_id", "a")]),
            "member is given more than once",
            "twice"
        );
        assert_eq!(
            refused(&[("member", "m"), ("call_id", "123456789")]),
            "call_id is longer than 8 bytes",
            "a long Call-ID"
        );
        for window in ["59", "86401", "x", "-60"] {
            assert!(
                refused(&[("member", "m"), ("call_id", "a"), ("window_secs", window)])
                    .starts_with("window_secs must be"),
                "window {window}"
            );
        }
    }

    #[test]
    fn edge_the_narrowest_and_widest_windows_are_taken() -> TestResult {
        for window in ["60", "86400"] {
            let ask = LegQuery::parse(
                &pairs(&[("member", "m"), ("call_id", "a"), ("window_secs", window)]),
                8,
            )?;
            assert_eq!(ask.window_secs.to_string(), window, "window {window}");
        }
        Ok(())
    }

    #[test]
    fn edge_empty_lists_and_a_zero_count_are_left_out_of_the_json() -> TestResult {
        let keys = keys_of("a@example.com", &[], "", &[])?;
        let json = serde_json::to_value(&keys)?;
        let names: Vec<&str> = json
            .as_object()
            .ok_or("an object")?
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            names,
            ["first_at", "hop", "last_at", "via_branches"],
            "only what the call has"
        );
        Ok(())
    }
}
