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
    /// or one over [`MAX_KEY_BYTES`]; or `last_at` is before `first_at`.
    /// The message names the list.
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
        }
        Ok(())
    }
}

/// `values` sorted, each once, without the empty ones, at most
/// [`MAX_KEY_VALUES`] of at most [`MAX_KEY_BYTES`] bytes; each value left out
/// for a bound is added to `left_out`.
fn bounded(values: impl Iterator<Item = String>, left_out: &mut u64) -> Vec<String> {
    let mut set = BTreeSet::new();
    for value in values {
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
        let call_id_header = format!("Call-ID: {call_id}");
        let cseq_header = format!("CSeq: {cseq}");
        let length = format!("Content-Length: {}", body.len());
        let mut headers = vec![
            "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKleg1",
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
        assert_eq!(got.via_branches, ["z9hG4bKleg1"], "the INVITE's branch");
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
