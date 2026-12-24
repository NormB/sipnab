// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Where an endpoint came from, and whether that path could be trusted.
//!
//! # Why this exists
//!
//! An agent that reports "media anchored at `<addr>`" cannot today say whether
//! that address came from SDP the two parties exchanged, from a relay sipnab
//! asked directly, or from a mirrored datagram anybody on the network could
//! have sent. Those three carry very different weight in an incident review and
//! every surface renders them identically.
//!
//! The distinction is not academic. Sniffed relay control is gated on the
//! destination port, and the SOURCE is still not authenticated -- a residual
//! `a_mirror_from_any_source_is_still_believed_on_the_hep_port` pins on
//! purpose. So "the relay told us" and "something claiming to be the relay told
//! us" are both a media-relay assertion in the store, and only the delivery
//! path separates them.
//!
//! # Where the authentication answer comes from
//!
//! From the run's configuration, not from a per-packet record, and that is
//! correct rather than a shortcut: a datagram that failed authentication was
//! REJECTED at ingest, so every assertion the HEP listener delivered arrived
//! under whatever posture was configured. Recording a bit per packet would
//! restate the configuration once per packet and let the two drift.
//!
//! The posture is the HEP listener's and covers only what the listener
//! delivered. An assertion read off a capture interface never reached the
//! listener, so [`classify`] reports it as `PortGatedOnly` on every run.
//!
//! # Relay-agnostic on purpose
//!
//! Nothing here names rtpengine. RP2 moved the vocabulary into `crate::relay`
//! precisely so a second control decoder needs no second tool, and
//! `relay_seam_test::no_mcp_tool_is_named_after_a_relay_vendor` refuses one.

use crate::mcp::errors::{self, Reason};
use crate::mcp::schema::{schema_for_input, schema_for_output};
use crate::mcp::server::{SipnabMcp, stream_identity};
use crate::relay::types::{ReplyKind, Unanswered};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars::JsonSchema;
use rmcp::{tool, tool_router};
use serde::{Deserialize, Serialize};

/// How a relay-asserted endpoint reached this process, and what that is worth.
///
/// Ordered from strongest to weakest, which is the order an incident review
/// cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "kebab-case")]
pub enum DeliveryTrust {
    /// sipnab asked the relay directly over its control socket.
    ///
    /// The strongest: no third party was in a position to answer.
    Asked,
    /// Delivered over HEP with an authenticated token.
    HmacVerified,
    /// Delivered over HEP with a shared secret compared byte for byte.
    ///
    /// Weaker than HMAC: the token does not cover the datagram, so an on-path
    /// attacker who has seen one packet can reuse the secret.
    PlainSecret,
    /// Accepted because it arrived on the expected port, and for no other
    /// reason.
    ///
    /// The source was not authenticated. Anyone who can reach that port can
    /// assert an endpoint, which is the residual sipnab pins rather than
    /// pretends away.
    PortGatedOnly,
    /// The endpoint is the parties' own claim in SDP, not a relay's.
    NotRelayAsserted,
}

impl DeliveryTrust {
    /// One sentence an operator can act on.
    #[must_use]
    pub fn explain(self) -> &'static str {
        match self {
            Self::Asked => {
                "sipnab asked the relay over its control socket; no third party could answer"
            }
            Self::HmacVerified => {
                "delivered over HEP and authenticated with an HMAC token covering the datagram"
            }
            Self::PlainSecret => {
                "delivered over HEP with a shared secret; the token does not cover the \
                 datagram, so a captured one can be reused"
            }
            Self::PortGatedOnly => {
                "accepted because it arrived on the expected port and for no other reason -- \
                 the source is NOT authenticated, so anyone who can reach that port can \
                 assert this endpoint"
            }
            Self::NotRelayAsserted => {
                "the parties' own claim in SDP, not a relay's statement about its allocation"
            }
        }
    }
}

/// One endpoint, and the provenance behind it.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct EndpointProvenance {
    /// The address this row is about.
    pub address: String,
    /// The port.
    pub port: u16,
    /// `signaled` or `media-relay`.
    pub asserted_by: String,
    /// Which capture source carried it, when one did.
    ///
    /// `None` means sipnab ASKED rather than captured -- there is no source to
    /// name, and that absence is itself the strongest provenance available.
    pub input_origin: Option<String>,
    /// When the assertion was learned.
    pub observed_at: Option<String>,
    /// How much the delivery path is worth.
    pub delivery_trust: DeliveryTrust,
    /// That verdict in a sentence.
    pub delivery_note: &'static str,
}

/// What `explain_attribution` answers with.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct AttributionExplanation {
    /// The call this is about.
    pub call_id: String,
    /// One row per endpoint the call's streams touch.
    pub endpoints: Vec<EndpointProvenance>,
    /// How many rows rest on a path whose source was never authenticated.
    ///
    /// Surfaced as its own number because it is the one an incident review
    /// acts on, and a reader should not have to count rows to find it.
    pub unauthenticated_endpoints: usize,
    /// Whether this capture holds the call's SIP dialog.
    ///
    /// `false` on a media-relay host, which sees the RTP and the relay's
    /// control traffic and never the signaling: the endpoints above are then
    /// the call's streams, found by the Call-ID the relay named.
    pub dialog_seen: bool,
    /// Why no dialog explains this call's media, present only when
    /// `dialog_seen` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialog_absent: Option<DialogAbsence>,
    /// Schema version for this payload.
    pub schema_version: u32,
    /// Which capture answered, and at which store revision.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// Arguments for `explain_attribution`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ExplainAttributionParams {
    /// Call-ID to explain, as returned by `list_dialogs`.
    pub call_id: String,
}

/// Why one stream has no dialog, as far as this process can honestly say.
///
/// Deliberately NOT a re-spelling of [`crate::relay::reconcile::Unattributed`].
/// That vocabulary answers "the relay was asked and said X", and this server
/// holds no live reconciler -- it reads stores another part of the process
/// filled. Reporting `RelayDoesNotHoldIt` here would assert an answer nobody
/// received, which is the exact failure `Unattributed` was written to prevent:
/// "no attribution" and "could not ask" are different facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "kebab-case")]
pub enum OrphanReason {
    /// A relay named this endpoint, but no dialog in this capture claims it.
    ///
    /// The signaling for this call is missing rather than the media being
    /// unexplained -- most often one leg of a call whose other leg was never
    /// captured.
    RelayAssertedButNoDialog,
    /// Something in SDP named this endpoint, and still no dialog holds it.
    ///
    /// Usually a dialog the capture dropped, or one whose SDP was in a message
    /// that arrived before capture started.
    SignaledButNoDialog,
    /// Nothing in this capture ever named this endpoint.
    ///
    /// Media with no signaling behind it at all. A relay could answer this, and
    /// none was asked.
    NeverNamed,
}

impl OrphanReason {
    /// What an operator should do about it.
    #[must_use]
    pub fn explain(self) -> &'static str {
        match self {
            Self::RelayAssertedButNoDialog => {
                "a relay named this endpoint but no captured dialog claims it -- the \
                 signaling is missing, not the media"
            }
            Self::SignaledButNoDialog => {
                "an SDP body named this endpoint but no dialog holds it -- the dialog was \
                 dropped, or its SDP arrived before capture started"
            }
            Self::NeverNamed => {
                "nothing in this capture named this endpoint. A relay could answer it and \
                 none was asked: that is an absence of evidence, not evidence of absence"
            }
        }
    }
}

/// Which reason an unexplained stream carries, from what named its endpoint.
///
/// A free function for the reason [`classify`] is one: the handler that calls
/// it needs a server, a store and a capture, and none of that is needed to
/// state which reason belongs to which assertion. Extracted from the match
/// inside `reconcile_orphans`, so the rule lives in one place -- a second copy
/// would agree today and drift the first time a variant is added.
#[must_use]
pub fn orphan_reason(named: Option<crate::rtp::stream_store::EndpointAssertion>) -> OrphanReason {
    use crate::rtp::stream_store::EndpointAssertion;
    match named {
        Some(EndpointAssertion::MediaRelay { .. }) => OrphanReason::RelayAssertedButNoDialog,
        Some(EndpointAssertion::Signaled) => OrphanReason::SignaledButNoDialog,
        None => OrphanReason::NeverNamed,
    }
}

/// Which of a stream's two endpoints, if either, something named -- and what
/// named it.
///
/// Both ends are asked: a relay allocation is the midpoint of a leg, so the
/// named side is as often the destination as the source. Shared by
/// `reconcile_orphans` and [`dialog_absence`], so "what named this media" is
/// one rule.
fn named_endpoint(
    ss: &crate::rtp::stream_store::StreamStore,
    stream: &crate::rtp::stream::RtpStream,
) -> Option<(
    std::net::SocketAddr,
    crate::rtp::stream_store::EndpointAssertion,
)> {
    [stream.key.src, stream.key.dst].into_iter().find_map(|a| {
        ss.sdp_endpoint_provenance(a.ip(), a.port())
            .map(|p| (a, p.asserted_by))
    })
}

/// Why a Call-ID that some RTP carries has no SIP dialog in this capture.
///
/// The answer a media tool gives beside `dialog_seen: false` when it answered
/// from the streams alone -- a media-relay host sees RTP and the relay's
/// control traffic, never the SIP. The verdict is the [`OrphanReason`] that
/// `reconcile_orphans` gives the same media, not a second vocabulary for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct DialogAbsence {
    /// What named this call's media, when no dialog did.
    pub reason: OrphanReason,
    /// The verdict in a sentence.
    pub note: &'static str,
}

/// The [`DialogAbsence`] for a call's streams.
///
/// A relay's assertion on ANY stream wins: it is the positive evidence that
/// this host is a relay and the signaling ran elsewhere. Otherwise the first
/// SDP naming, otherwise nothing named it.
#[must_use]
pub fn dialog_absence(
    ss: &crate::rtp::stream_store::StreamStore,
    streams: &[&crate::rtp::stream::RtpStream],
) -> DialogAbsence {
    use crate::rtp::stream_store::EndpointAssertion;
    let named: Vec<EndpointAssertion> = streams
        .iter()
        .filter_map(|s| named_endpoint(ss, s).map(|(_, asserted)| asserted))
        .collect();
    let strongest = named
        .iter()
        .find(|a| matches!(a, EndpointAssertion::MediaRelay { .. }))
        .or_else(|| named.first())
        .copied();
    let reason = orphan_reason(strongest);
    DialogAbsence {
        reason,
        note: reason.explain(),
    }
}

/// The two fields every media tool adds when it may answer without a dialog:
/// `dialog_seen`, and when it is false, `dialog_absent`.
///
/// Inserted into an existing JSON object so each tool keeps its own shape.
pub(crate) fn mark_dialog_seen(payload: &mut serde_json::Value, absence: Option<DialogAbsence>) {
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    obj.insert("dialog_seen".into(), absence.is_none().into());
    if let Some(a) = absence {
        obj.insert(
            "dialog_absent".into(),
            serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
        );
    }
}

/// One unexplained stream.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct OrphanRow {
    /// The RTP synchronization source.
    pub ssrc: u32,
    /// Sender address.
    pub src: String,
    /// Receiver address.
    pub dst: String,
    /// Which endpoint, if either, anything ever named.
    pub named_endpoint: Option<String>,
    /// What produced that name, when something did.
    pub asserted_by: Option<String>,
    /// The verdict.
    pub reason: OrphanReason,
    /// The verdict in a sentence.
    pub note: &'static str,
}

/// One relay control socket's retried commands, as the capture saw them (RP4).
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayControlRow {
    /// The relay's control socket, `address:port`.
    pub relay: String,
    /// Which relay's protocol it speaks: `rtpproxy`.
    pub implementation: &'static str,
    /// Command datagrams seen, retries included.
    pub commands: u64,
    /// Commands that repeated a cookie already seen: the proxy sent the same
    /// command again because it did not hear an answer in time.
    pub retried_commands: u64,
    /// Of those, retries sent after the relay's answer was already on the
    /// wire: the answer was lost or late on its way back to the proxy. The
    /// rest went out before any answer was seen.
    pub retried_after_answer: u64,
}

/// What `reconcile_orphans` answers with.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct OrphanReconciliation {
    /// One row per orphaned stream, oldest first: by first packet, ties
    /// broken by `0xSSRC@src>dst`, the order the `rtp_stats` sweep pages in.
    pub orphans: Vec<OrphanRow>,
    /// Rows in `orphans`, so counting the array is never necessary.
    pub returned: usize,
    /// How many orphans this capture holds in total.
    pub total_orphans: usize,
    /// Whether orphans remain after this page.
    pub truncated: bool,
    /// Which bound cut this page short: `rows` (the row limit) or `bytes`
    /// (the response byte budget). Absent when nothing was cut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_by: Option<String>,
    /// Cursor (`<RFC 3339 first packet>|0xSSRC@src>dst` of the last row) to
    /// pass back for the next page. Null on the final page.
    pub next_cursor: Option<String>,
    /// Whether a relay was ever asked about any of this.
    ///
    /// `false` means every `never-named` verdict below is "nobody asked",
    /// which is a weaker statement than "asked and told no" and must not be
    /// read as the stronger one.
    pub relay_was_consulted: bool,
    /// Retried commands per relay control socket this capture read (RP4).
    /// A control channel losing answers shows on the SIP side only as a
    /// proxy that is sometimes slow. Empty when no control socket was read.
    pub relay_control: Vec<RelayControlRow>,
    /// Schema version for this payload.
    pub schema_version: u32,
    /// Which capture answered, and at which store revision.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// Arguments for `reconcile_orphans`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ReconcileOrphansParams {
    /// Maximum rows to return. Default 50.
    pub limit: Option<u32>,
    /// Cursor: pass back the previous response's `next_cursor` verbatim.
    /// Omit on the first call.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Byte ceiling for the whole response, at most `--mcp-max-response-bytes`.
    /// Past it whole rows are dropped and `truncated_by` is `bytes`.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

#[tool_router(router = relay_router, vis = "pub(crate)")]
impl SipnabMcp {
    /// How each of this call's endpoints was learned, and whether that path
    /// was authenticated.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when neither a dialog nor any stream carries
    /// `call_id`. A media-relay host holds the streams and never the dialog,
    /// and is answered from them with `dialog_seen: false`.
    #[tool(
        name = "explain_attribution",
        description = "For one call, report where each media endpoint came \
                       from and how much that path is worth: whether sipnab \
                       ASKED a relay, or a relay's statement arrived over an \
                       authenticated HEP path, or it was accepted only because \
                       it landed on the expected port with the source \
                       unauthenticated, or it is simply the parties' own SDP \
                       claim. 'The relay told us' and 'something claiming to \
                       be the relay told us' are the same assertion in the \
                       store and differ only in delivery.",
        input_schema = schema_for_input::<ExplainAttributionParams>(),
        output_schema = schema_for_output::<AttributionExplanation>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn explain_attribution(
        &self,
        Parameters(params): Parameters<ExplainAttributionParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let trust = self.relay_delivery_trust();

        let (rows, identity, absence) = {
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let streams: Vec<&crate::rtp::stream::RtpStream> =
                ss.streams_for(&params.call_id).collect();
            // The endpoints are the streams'. A relay host holds them and never
            // the dialog, and is where attribution matters most.
            let dialog_seen = ds.get(&params.call_id).is_some();
            if !dialog_seen && streams.is_empty() {
                return Err(errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    crate::rtp::stream_store::call_not_carried(&params.call_id),
                ));
            }
            let absence = (!dialog_seen).then(|| dialog_absence(&ss, &streams));
            let identity = state.identity.etag(ds.generation(), ss.generation());
            let mut seen = std::collections::BTreeSet::new();
            let mut rows = Vec::new();
            for stream in &streams {
                for sock in [stream.key.src, stream.key.dst] {
                    if !seen.insert((sock.ip(), sock.port())) {
                        continue;
                    }
                    let p = ss.sdp_endpoint_provenance(sock.ip(), sock.port());
                    let asserted = p
                        .as_ref()
                        .map_or(crate::rtp::stream_store::EndpointAssertion::Signaled, |p| {
                            p.asserted_by
                        });
                    let origin = p.as_ref().and_then(|p| p.origin);
                    rows.push(EndpointProvenance {
                        address: sock.ip().to_string(),
                        port: sock.port(),
                        asserted_by: asserted.as_str().to_string(),
                        input_origin: origin.map(|o| o.as_str().to_string()),
                        observed_at: p
                            .as_ref()
                            .and_then(|p| p.observed_at)
                            .map(|t| t.to_rfc3339()),
                        delivery_trust: classify(asserted, origin, trust),
                        delivery_note: classify(asserted, origin, trust).explain(),
                    });
                }
            }
            (rows, identity, absence)
        };

        let unauthenticated = rows
            .iter()
            .filter(|r| r.delivery_trust == DeliveryTrust::PortGatedOnly)
            .count();
        let payload = AttributionExplanation {
            call_id: params.call_id,
            endpoints: rows,
            unauthenticated_endpoints: unauthenticated,
            dialog_seen: absence.is_none(),
            dialog_absent: absence,
            schema_version: 1,
            capture_identity: identity,
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(
            serde_json::to_value(&payload).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("serialization failed: {e}"), None)
            })?,
        )?]))
    }
    /// Why each unexplained stream is unexplained.
    ///
    /// # Errors
    ///
    /// Does not fail on an empty capture: no orphans is an answer.
    #[tool(
        name = "reconcile_orphans",
        description = "For every RTP stream with no dialog, say WHY rather \
                       than only that it is orphaned: whether a relay named \
                       the endpoint and the signaling is missing, whether SDP \
                       named it and the dialog was dropped, or whether nothing \
                       in the capture ever named it. Reports whether a relay \
                       was consulted at all, because 'nobody asked' is a \
                       weaker statement than 'asked and told no' and must not \
                       be read as the stronger one.",
        input_schema = schema_for_input::<ReconcileOrphansParams>(),
        output_schema = schema_for_output::<OrphanReconciliation>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn reconcile_orphans(
        &self,
        Parameters(params): Parameters<ReconcileOrphansParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // 0 is read as one row rather than the default, so a page always makes
        // progress; the operator's row cap bounds it as it bounds every other
        // list tool.
        let limit = crate::mcp::shape::resolve_limit_with_cap(params.limit, self.row_cap);
        let cursor = match params.cursor.as_deref() {
            Some(raw) => Some(
                crate::mcp::shape::parse_cursor(raw)
                    .map_err(|e| errors::refuse_param(Reason::InvalidValue, "cursor", e))?,
            ),
            None => None,
        };
        let (rows, row_cursors, total, consulted, identity, relay_control) = {
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let identity = state.identity.etag(ds.generation(), ss.generation());
            let mut consulted = false;
            let mut orphans: Vec<&crate::rtp::stream::RtpStream> = Vec::new();
            for stream in ss.iter().filter(|s| s.orphaned()) {
                // Accumulated over EVERY orphan, not only those that fit under
                // `limit` or past the cursor. Read off the truncated page, a
                // small limit would report "nobody asked" about a capture
                // whose sixtieth orphan is a relay assertion -- turning an
                // absence of evidence into evidence of absence, which is the
                // one reading this field exists to prevent.
                let named = named_endpoint(&ss, stream);
                consulted |= orphan_reason(named.map(|(_, asserted)| asserted))
                    == OrphanReason::RelayAssertedButNoDialog;
                orphans.push(stream);
            }
            let total = orphans.len();
            // Sorted on the cursor's own key before the cursor filter and the
            // cut, as the `rtp_stats` sweep is: store order is insertion order,
            // and cutting it first would let `next_cursor` skip rows.
            crate::sort::sort_by_dyn(&mut orphans, &mut |a, b| {
                a.first_seen
                    .cmp(&b.first_seen)
                    .then_with(|| stream_identity(a).cmp(&stream_identity(b)))
            });
            let mut rows = Vec::new();
            let mut row_cursors = Vec::new();
            for stream in orphans.into_iter().filter(|s| {
                cursor
                    .as_ref()
                    .is_none_or(|c| c.precedes(s.first_seen, &stream_identity(s)))
            }) {
                if rows.len() > limit {
                    break;
                }
                let named = named_endpoint(&ss, stream);
                let reason = orphan_reason(named.map(|(_, asserted)| asserted));
                let (endpoint, asserted) = match named {
                    Some((a, crate::rtp::stream_store::EndpointAssertion::MediaRelay { .. })) => {
                        (Some(a.to_string()), Some("media-relay".to_string()))
                    }
                    Some((a, crate::rtp::stream_store::EndpointAssertion::Signaled)) => {
                        (Some(a.to_string()), Some("signaled".to_string()))
                    }
                    None => (None, None),
                };
                row_cursors.push(crate::mcp::shape::format_cursor(
                    stream.first_seen,
                    &stream_identity(stream),
                ));
                rows.push(OrphanRow {
                    ssrc: stream.key.ssrc,
                    src: stream.key.src.to_string(),
                    dst: stream.key.dst.to_string(),
                    named_endpoint: endpoint,
                    asserted_by: asserted,
                    reason,
                    note: reason.explain(),
                });
            }
            let relay_control = ss
                .relay_control_summary()
                .into_iter()
                .map(|c| RelayControlRow {
                    relay: c.relay.to_string(),
                    implementation: c.implementation.as_str(),
                    commands: c.commands,
                    retried_commands: c.retried_commands,
                    retried_after_answer: c.retried_after_answer,
                })
                .collect();
            (rows, row_cursors, total, consulted, identity, relay_control)
        };

        // One row past `limit` was read to learn whether any remain.
        let mut rows = rows;
        let mut row_cursors = row_cursors;
        let truncated = rows.len() > limit;
        rows.truncate(limit);
        row_cursors.truncate(limit);
        let payload = OrphanReconciliation {
            returned: rows.len(),
            truncated,
            truncated_by: truncated.then(|| crate::mcp::budget::TRUNCATED_BY_ROWS.to_string()),
            next_cursor: truncated.then(|| row_cursors.last().cloned()).flatten(),
            total_orphans: total,
            orphans: rows,
            relay_was_consulted: consulted,
            relay_control,
            schema_version: 1,
            capture_identity: identity,
        };
        let mut payload = serde_json::to_value(&payload).map_err(|e| {
            rmcp::ErrorData::internal_error(format!("serialization failed: {e}"), None)
        })?;
        self.fit_to_budget(
            &mut payload,
            "orphans",
            &row_cursors,
            params.max_response_bytes,
            false,
        )?;
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Decode one captured relay control message.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `frame_ref` is blank. A pointer that
    /// cannot be followed is a result with `status: "unresolvable"`, never a
    /// call failure -- the reason is the answer, exactly as in
    /// `decode_evidence`.
    #[tool(
        name = "decode_ng",
        description = "Follows one frame pointer back to a captured relay \
                       control message and decodes it: the command, the \
                       call it names, whether it carries SDP, and -- the part \
                       no other surface reports -- which delivery path carried \
                       it. The frame comes from a capture file no HEP \
                       listener on this run checked, so every decoded \
                       message, HEP or bare, is `port-gated-only`: believed \
                       for the port it landed on and nothing else. Status is \
                       `verified`, `unverified` \
                       or `unresolvable`, as in decode_evidence. Sources are \
                       confined to --mcp-file-root.",
        input_schema = schema_for_input::<DecodeNgParams>(),
        output_schema = schema_for_output::<NgDecode>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn decode_ng(
        &self,
        Parameters(params): Parameters<DecodeNgParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let pointer = params.frame_ref.trim();
        if pointer.is_empty() {
            return Err(errors::refuse_param(
                Reason::InvalidValue,
                "frame_ref",
                "frame_ref must name one frame pointer, in the \
                 <source>#<ordinal>@<digest> form the query tools emit. A blank \
                 string names no frame, and an empty decode would read as 'this \
                 frame holds no control message'"
                    .to_string(),
            ));
        }
        let payload = decode_ng_one(self, pointer);
        Ok(CallToolResult::success(vec![
            ContentBlock::json(serde_json::to_value(&payload).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("serialization failed: {e}"), None)
            })?)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }

    /// Ask the live relay what it is holding.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when the run cannot or may not ask, naming
    /// which of the three reasons applies: the opt-in is off, no relay address
    /// was configured, or this run reads a file and can obtain no transmit
    /// permit. Three separate messages rather than one, because the operator
    /// action differs for each. `internal_error` (-32603) when the relay was
    /// asked and nothing came back (`unreachable`). A reply that arrived and
    /// could not be trusted is a success with `outcome: "suspect"`, and a
    /// relay that declined is a success with `outcome: "refused"`.
    #[tool(
        name = "query_relay",
        description = "Asks the configured relay what it is \
                       holding right now: every Call-ID it knows, or the ports \
                       and tags for one call. This TRANSMITS to the relay, as \
                       relay_stats and relay_compare do; every other tool \
                       answers from bytes sipnab already has. It closes the gap a passive decoder cannot: \
                       a call already in progress when sipnab started has no \
                       control exchange left to read, which is exactly the case \
                       during incident response. sessions: true returns each \
                       call's per-direction media verdict instead (scan: true \
                       for every held call). Off unless \
                       --mcp-allow-relay-query is given, refused on a run \
                       reading a file, and the destination comes from operator \
                       configuration only -- never from an argument.",
        input_schema = schema_for_input::<QueryRelayParams>(),
        output_schema = schema_for_output::<RelayAnswer>(),
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    pub async fn query_relay(
        &self,
        Parameters(params): Parameters<QueryRelayParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let Some(access) = self.relay_query_access() else {
            return Err(errors::refuse(
                Reason::NotEnabled,
                format!(
                    "query_relay is not available on this server. It transmits, \
                     so it needs three things: --mcp-allow-relay-query to enable \
                     it, {} <addr:port> to say which relay to ask, and a live \
                     source. A run reading a capture file can obtain no transmit \
                     permit, so an analyst opening somebody else's pcap cannot \
                     make sipnab talk to the addresses inside it.",
                    crate::cli::RELAY_CONTROL_FLAG
                ),
            ));
        };

        // Handed in by the composition root. This layer asks a relay a
        // question; which relay, and what speaks to it, is not its business.
        // A question about one call goes to the engine its SDP names when an
        // engine rule is configured.
        let (client, relay_addr, engine) = match params.call_id.as_deref() {
            Some(call_id) if params.sessions != Some(true) => {
                match self.engine_for(&access, call_id) {
                    Ok(target) => target,
                    Err(unknown) => {
                        return answer_json(&RelayAnswer::not_configured(
                            "query",
                            access.addr,
                            format!("call {call_id}: {unknown}"),
                        ));
                    }
                }
            }
            _ => (std::sync::Arc::clone(&access.relay), access.addr, None),
        };
        if params.sessions == Some(true) {
            let payload = self.relay_sessions_answer(&access, &params)?;
            return Ok(CallToolResult::success(vec![
                ContentBlock::json(serde_json::to_value(&payload).map_err(|e| {
                    rmcp::ErrorData::internal_error(format!("serialization failed: {e}"), None)
                })?)?,
                ContentBlock::text(crate::mcp::shape::untrusted_note()),
            ]));
        }
        let asked = if params.call_id.is_some() {
            ReplyKind::CallView
        } else {
            ReplyKind::CallList
        };
        // The one cap rule: only an enumeration takes `max_calls`, so a
        // query about one call is not refused for it.
        let cap = match params.call_id.as_deref() {
            None => mcp_cap(params.max_calls, &access)?,
            Some(_) => crate::relay::scan_cap::ScanCap {
                cap: crate::relay::reconcile::DEFAULT_LIST_LIMIT,
                clamped: None,
            },
        };
        let max_calls = cap.cap;
        if params.call_id.is_none()
            && let Some(routing) = access.routing.as_deref()
        {
            // Which calls are held is asked of every engine the operator named.
            let holdings = crate::output::query::relay_holdings::ask_engines(
                client.as_ref(),
                Some(routing),
                &access.permit,
                max_calls,
                chrono::Utc::now(),
            );
            return answer_json(&RelayAnswer {
                cap_clamped: cap.clamped,
                ..RelayAnswer::from_holdings(access.addr, &holdings)?
            });
        }
        let reply = match params.call_id.as_deref() {
            Some(call_id) => client.query(&access.permit, call_id),
            None => client.list(&access.permit, max_calls),
        };
        let payload = match reply {
            Ok(reply) => RelayAnswer {
                engine,
                cap_clamped: cap.clamped,
                ..RelayAnswer::from_reply(asked, relay_addr, &reply)
            },
            Err(e) => {
                let detail = suspect_or_unreachable(
                    &relay_label(client.as_ref()),
                    &e,
                    "about what it holds; this is not an answer that it holds nothing",
                )?;
                RelayAnswer {
                    engine,
                    ..RelayAnswer::suspect(RelayAnswer::asked_word(asked), relay_addr, detail)
                }
            }
        };
        Ok(CallToolResult::success(vec![
            ContentBlock::json(serde_json::to_value(&payload).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("serialization failed: {e}"), None)
            })?)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }

    /// Ask the relay for its own statistics counters (C1/C2/C3).
    ///
    /// A global ask returns the relay's own counters; a `call_id` scopes them to
    /// one call; `names_only` returns the names the relay knows rather than their
    /// values, for "what can I even ask for". Tiered `relay_reported` throughout:
    /// these are the relay's claims about itself, never blended with what sipnab
    /// measured -- that comparison is `relay_compare`.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when the run cannot or may not ask -- the opt-in
    /// is off, no relay address was configured, or this run reads a file and can
    /// obtain no transmit permit. `internal_error` (-32603) when the relay was
    /// asked and nothing came back: nothing is known, which is not the same as
    /// the relay reporting nothing. A relay that answered but declined the ask
    /// (a Call-ID it does not hold) is a success carrying `outcome: "refused"`
    /// with the relay's own words -- the relay answered, it just said no.
    #[tool(
        name = "relay_stats",
        description = "Asks the configured relay for the statistics it keeps \
                       about ITSELF: its global counters, the counters for one \
                       Call-ID, or -- with names_only -- the names it knows so \
                       an agent learns what it can ask for, since the key set is \
                       version-specific. Every figure is tiered relay_reported, \
                       never blended with what sipnab measured. Like query_relay \
                       this TRANSMITS, so it is off unless --mcp-allow-relay-query \
                       is given, refused on a run reading a file, and the \
                       destination comes from operator configuration only.",
        input_schema = schema_for_input::<RelayStatsParams>(),
        output_schema = schema_for_output::<RelayStatsAnswer>(),
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    pub async fn relay_stats(
        &self,
        Parameters(params): Parameters<RelayStatsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let Some(access) = self.relay_query_access() else {
            return Err(errors::refuse(
                Reason::NotEnabled,
                format!(
                    "relay_stats is not available on this server. It transmits, \
                     so it needs three things: --mcp-allow-relay-query to enable \
                     it, {} <addr:port> to say which relay to ask, and a live \
                     source. A run reading a capture file can obtain no transmit \
                     permit.",
                    crate::cli::RELAY_CONTROL_FLAG
                ),
            ));
        };

        let call_id = params.call_id.as_deref();
        // A question about one call goes to the engine its SDP names when an
        // engine rule is configured; the relay's own counters go to the one
        // relay the run names.
        let (client, relay_addr, engine) = match call_id {
            Some(cid) => match self.engine_for(&access, cid) {
                Ok(target) => target,
                Err(unknown) => {
                    return answer_json(&RelayStatsAnswer {
                        detail: Some(format!("call {cid}: {unknown}")),
                        ..RelayStatsAnswer::base(access.addr, "not_configured")
                    });
                }
            },
            None => (std::sync::Arc::clone(&access.relay), access.addr, None),
        };
        // names_only is a global concept -- "what can I even ask for" -- so it is
        // honored only without a call_id, matching the REST names route.
        let names_only = params.names_only.unwrap_or(false) && call_id.is_none();
        // The relay's own counters come from every listed engine: the top
        // level is `--rtpengine-control`'s answer and `engines` holds each
        // engine's own. A call's counters and the name list ask one engine.
        let payload = match access.routing.as_deref() {
            Some(routing) if call_id.is_none() && !names_only => {
                // Every engine at once: an engine that does not answer costs
                // one control timeout, not one per engine, and `engines` stays
                // in the engines' order. An engine that did not answer is an
                // answer of its own here, not the tool's failure: the other
                // engines answered.
                let each: Vec<RelayStatsAnswer> = crate::relay::fan_out::ask_each(
                    crate::relay::engines::listed_relays(&access.relay, access.addr, Some(routing)),
                    |(addr, engine)| {
                        relay_stats_answer(engine.as_ref(), addr, &access.permit, None, false, None)
                            .unwrap_or_else(|e| RelayStatsAnswer {
                                detail: Some(e.message.to_string()),
                                ..RelayStatsAnswer::base(addr, "unreachable")
                            })
                    },
                );
                let mut top = each
                    .first()
                    .cloned()
                    .unwrap_or_else(|| RelayStatsAnswer::base(access.addr, "suspect"));
                if each.len() > 1 {
                    top.engines = Some(each);
                }
                top
            }
            _ => relay_stats_answer(
                client.as_ref(),
                relay_addr,
                &access.permit,
                call_id,
                names_only,
                engine,
            )?,
        };
        Ok(CallToolResult::success(vec![
            ContentBlock::json(serde_json::to_value(&payload).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("serialization failed: {e}"), None)
            })?)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }

    /// The newest reading this run's own `--relay-stats-interval` poll
    /// obtained (C5).
    ///
    /// Reads [`crate::output::relay_polled::PolledStore::answer`], the answer
    /// `GET /v1/relay/stats/polled` returns. It sends the relay nothing, so it
    /// is not behind `--mcp-allow-relay-query`, and it starts no poll: a
    /// standing instruction to transmit stays the operator's, on the CLI.
    ///
    /// # Errors
    ///
    /// Only if the answer fails to serialize, which a struct of strings and
    /// integers cannot.
    #[tool(
        name = "relay_stats_polled",
        description = "Returns the newest reading of the relay's global \
                       counters that this run's own --relay-stats-interval poll \
                       obtained, tiered relay_reported, with when the relay \
                       answered, the interval and its age in seconds. Sends \
                       nothing to the relay and starts no poll, so it needs no \
                       --mcp-allow-relay-query. outcome is ok, no_reading_yet \
                       or not_polling; last_poll names a newer attempt that \
                       failed. Same fields as GET /v1/relay/stats/polled.",
        output_schema = schema_for_output::<crate::output::relay_polled::PolledAnswer>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn relay_stats_polled(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        let answer = self.relay_polled().map_or_else(
            || crate::output::relay_polled::PolledStore::default().answer(chrono::Utc::now()),
            |store| store.answer(chrono::Utc::now()),
        );
        Ok(CallToolResult::success(vec![
            ContentBlock::json(answer)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }

    /// Compare the relay's per-call RTP count against this capture's (C4).
    ///
    /// A comparison, never a sum: both figures travel with their tiers, the
    /// verdict is a word, and a note explains that an ordinary gap is not a
    /// relay fault -- the two count different sockets over different windows. A
    /// side that produced nothing is reported absent, never coerced to zero, so
    /// "the relay does not hold this call" never reads as a gap the relay must
    /// answer for.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when the run cannot or may not ask, or when
    /// `call_id` is blank. `internal_error` (-32603) when the relay was asked
    /// and nothing came back. A relay that answered is a success whose `outcome`
    /// says what was found: `compared`, `sipnab_has_no_rtp`,
    /// `relay_does_not_hold_call`, `neither`, `refused`, or `suspect`.
    #[tool(
        name = "relay_compare",
        description = "Compares the relay's reported RTP packet count for one \
                       call against the count sipnab measured from the packets \
                       it captured. Shows both figures with their tiers \
                       (relay_reported and sipnab_measured) and a word verdict; \
                       it never sums or subtracts them, because the two count \
                       different sockets over different windows. Like query_relay \
                       this TRANSMITS: off unless --mcp-allow-relay-query is \
                       given, refused on a run reading a file, destination from \
                       operator configuration only.",
        input_schema = schema_for_input::<RelayCompareParams>(),
        output_schema = schema_for_output::<RelayCompareAnswer>(),
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    pub async fn relay_compare(
        &self,
        Parameters(params): Parameters<RelayCompareParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let Some(access) = self.relay_query_access() else {
            return Err(errors::refuse(
                Reason::NotEnabled,
                format!(
                    "relay_compare is not available on this server. It transmits, \
                     so it needs three things: --mcp-allow-relay-query to enable \
                     it, {} <addr:port> to say which relay to ask, and a live \
                     source. A run reading a capture file can obtain no transmit \
                     permit.",
                    crate::cli::RELAY_CONTROL_FLAG
                ),
            ));
        };

        let call_id = params.call_id.trim();
        if call_id.is_empty() {
            return Err(errors::refuse_param(
                Reason::InvalidValue,
                "call_id",
                "relay_compare needs a call_id to compare; a blank string names \
                 no call, and comparing nothing has no answer."
                    .to_string(),
            ));
        }

        // sipnab's own side first: no linked stream is ABSENT, not a measured
        // zero, so a call sipnab never saw is not rendered as `0` against the
        // relay. Held only long enough to read.
        let sipnab_side = {
            let ss = self.stream_store.read();
            if ss.streams_for(call_id).next().is_some() {
                Some(ss.measured_packet_count_for(call_id))
            } else {
                None
            }
        };

        // The engine this call's SDP names, when an engine rule is configured.
        let (client, relay_addr, engine) = match self.engine_for(&access, call_id) {
            Ok(target) => target,
            Err(unknown) => {
                return answer_json(&RelayCompareAnswer {
                    detail: Some(format!("call {call_id}: {unknown}")),
                    ..RelayCompareAnswer::base(access.addr, call_id, "not_configured")
                });
            }
        };
        let reply = client.call_statistics(&access.permit, call_id);

        use crate::relay::types::ControlReply;
        use crate::stats_vocab::{
            RelayCompareValue, ready_comparison, relay_compare_value, relay_reply_refusal,
            relay_reported,
        };
        let payload = match reply {
            Err(e) => {
                let detail = suspect_or_unreachable(
                    &format!("{}, call {call_id}", relay_label(client.as_ref())),
                    &e,
                    "about this call; this is not an answer that it holds nothing",
                )?;
                RelayCompareAnswer {
                    detail: Some(detail),
                    ..RelayCompareAnswer::suspect(relay_addr, call_id)
                }
            }
            Ok(ControlReply::Statistics(pairs)) => {
                if let Some(reason) = relay_reply_refusal(&pairs) {
                    RelayCompareAnswer::refused(relay_addr, call_id, reason)
                } else {
                    let tiered = relay_reported(&pairs);
                    // ST-S4 condition 11: an oversized per-call total is a suspect
                    // answer carrying its digits, not an absent side.
                    match relay_compare_value(&tiered, "totals.RTP.packets") {
                        RelayCompareValue::Overflow(digits) => {
                            RelayCompareAnswer::overflow(relay_addr, call_id, digits)
                        }
                        resolved => {
                            let relay_side = if let RelayCompareValue::Counted(n) = resolved {
                                Some(n)
                            } else {
                                None
                            };
                            RelayCompareAnswer::from_outcome(
                                relay_addr,
                                call_id,
                                ready_comparison(relay_side, sipnab_side),
                            )
                        }
                    }
                }
            }
            Ok(other) => match other.unanswered(ReplyKind::Statistics) {
                Some(Unanswered::Refused(reason)) => {
                    RelayCompareAnswer::refused(relay_addr, call_id, reason.to_string())
                }
                _ => RelayCompareAnswer::suspect(relay_addr, call_id),
            },
        };
        let payload = RelayCompareAnswer { engine, ..payload };
        Ok(CallToolResult::success(vec![
            ContentBlock::json(serde_json::to_value(&payload).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("serialization failed: {e}"), None)
            })?)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }
}

/// One relay's `relay_stats` answer: its counters, a call's counters, or its
/// name list, or why there is none.
///
/// # Errors
///
/// `internal_error` when the relay did not answer, as every relay tool does
/// when nothing is known.
fn relay_stats_answer(
    client: &(dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync),
    relay_addr: std::net::SocketAddr,
    permit: &crate::security::transmit_guard::TransmitPermit,
    call_id: Option<&str>,
    names_only: bool,
    engine: Option<String>,
) -> Result<RelayStatsAnswer, rmcp::ErrorData> {
    let reply = match call_id {
        Some(cid) => client.call_statistics(permit, cid),
        None => client.statistics(permit),
    };
    Ok(match reply {
        Ok(reply) => RelayStatsAnswer {
            engine,
            ..RelayStatsAnswer::from_reply(relay_addr, &reply, call_id, names_only)
        },
        Err(e) => {
            let label = relay_label(client);
            let label = match call_id {
                Some(cid) => format!("{label}, call {cid}"),
                None => label,
            };
            let detail = suspect_or_unreachable(
                &label,
                &e,
                "about its statistics; this is not an answer that it has none",
            )?;
            RelayStatsAnswer {
                detail: Some(detail),
                engine,
                ..RelayStatsAnswer::base(relay_addr, "suspect")
            }
        }
    })
}

/// Decide what one endpoint's delivery path is worth.
///
/// A free function rather than a method so it can be driven with every
/// combination directly, including ones this tree cannot currently produce.
///
/// `configured` is the HEP listener's posture, so only an assertion whose
/// origin is [`InputOrigin::Hep`](crate::capture::parse::InputOrigin::Hep)
/// AND whose delivery is `Encapsulated` (the listener delivered it) takes it.
/// The delivery kind is read from `asserted`, the one place the pipeline
/// records it. One sniffed off a capture interface, `--hep-parse` unwraps
/// included, is `PortGatedOnly` whatever
/// the listener checks: on a `-d <iface> -L <addr>` run the two arrive side by
/// side, and only the listener's half was authenticated.
#[must_use]
pub fn classify(
    asserted: crate::rtp::stream_store::EndpointAssertion,
    origin: Option<crate::capture::parse::InputOrigin>,
    configured: DeliveryTrust,
) -> DeliveryTrust {
    if asserted.implementation().is_none() {
        return DeliveryTrust::NotRelayAsserted;
    }
    match origin {
        // No capture source: sipnab asked for this rather than observing it.
        None => DeliveryTrust::Asked,
        // The HEP listener delivered it, so the posture the run configured
        // for HEP is what it was worth -- a datagram that failed was never
        // stored. HEP origin alone is not enough: a wrapper `--hep-parse`
        // unwrapped off a capture interface is `Hep` too, reached no
        // listener, and is recorded as a bare datagram (DEF29).
        Some(crate::capture::parse::InputOrigin::Hep)
            if asserted.delivery() == Some(crate::relay::ControlDelivery::Encapsulated) =>
        {
            configured
        }
        Some(crate::capture::parse::InputOrigin::Hep) => DeliveryTrust::PortGatedOnly,
        // Read off a capture interface (or out of a process): no listener
        // checked it, whatever the HEP listener checks on this run. It is
        // believed because of the port it was sent to and for no other
        // reason, which is what `PortGatedOnly` says.
        Some(
            crate::capture::parse::InputOrigin::Wire | crate::capture::parse::InputOrigin::Uprobe,
        ) => DeliveryTrust::PortGatedOnly,
        // Rebuilt from a stored vCon container: whatever the container's
        // producer wrote, and no listener on this run checked any of it. It
        // takes the lowest relay tier, as a sniffed frame does, and never the
        // HEP listener's posture.
        Some(crate::capture::parse::InputOrigin::Vcon) => DeliveryTrust::PortGatedOnly,
    }
}

/// Parameters for `decode_ng`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct DecodeNgParams {
    /// One frame pointer, in the `<source>#<ordinal>@<digest>` form the query
    /// tools emit.
    ///
    /// One pointer rather than a batch, for the reason `decode_evidence` takes
    /// one: a decode is a whole message, and a batch of them fills a context
    /// window with control traffic nobody asked to read.
    pub frame_ref: String,
}

/// How a control message reached the capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "kebab-case")]
pub enum NgDelivery {
    /// Encapsulated in HEP.
    Hep,
    /// A bare `ng` datagram, read off the wire.
    SniffedUdp,
}

/// One decoded relay control message, and what its delivery path is worth.
///
/// The decode fields are absent on `unresolvable`, so a caller cannot read a
/// partially-filled answer as a thin one -- the same split `decode_evidence`
/// makes for the same reason.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct NgDecode {
    /// The pointer this answers for, echoed.
    pub pointer: String,
    /// `verified` (the bytes still match the digest), `unverified`, or
    /// `unresolvable`.
    pub status: String,
    /// Why the pointer led nowhere. Present only on `unresolvable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The capture file, as a leaf name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Which frame of that file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u64>,
    /// Which path carried the message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery: Option<NgDelivery>,
    /// What that path is worth, on the same scale `explain_attribution` uses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_trust: Option<DeliveryTrust>,
    /// The one-line reading of `delivery_trust`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_note: Option<String>,
    /// Whether the datagram arrived on a port a sniffed mirror is believed on.
    ///
    /// Reported separately from `delivery_trust` because it is the ONLY reason
    /// a sniffed message is believed at all, and an operator reading a decode
    /// should see the whole of that reason rather than its conclusion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_believed_mirror_port: Option<bool>,
    /// The `ng` verb, as the relay spells it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The call the message names, where it names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    /// The HEP correlation-id, which names the call on a REPLY.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Whether the message carries SDP.
    pub has_sdp: bool,
    /// How much SDP, where there is any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sdp_bytes: Option<usize>,
    /// Version of this response shape.
    pub schema_version: u32,
}

/// The answer for a pointer that leads to no control message anyone can read.
fn ng_unresolvable(pointer: &str, reason: String) -> NgDecode {
    NgDecode {
        pointer: pointer.to_string(),
        status: "unresolvable".to_string(),
        reason: Some(reason),
        source: None,
        ordinal: None,
        delivery: None,
        delivery_trust: None,
        delivery_note: None,
        on_believed_mirror_port: None,
        command: None,
        call_id: None,
        correlation_id: None,
        has_sdp: false,
        sdp_bytes: None,
        schema_version: 1,
    }
}

/// Build the answer for a message that decoded.
fn describe_control_message(
    pointer: &str,
    status: &str,
    leaf: &str,
    ordinal: u64,
    trust: DeliveryTrust,
    decoded: &crate::relay::DecodedControl,
) -> NgDecode {
    NgDecode {
        pointer: pointer.to_string(),
        status: status.to_string(),
        reason: None,
        source: Some(leaf.to_string()),
        ordinal: Some(ordinal),
        delivery: Some(match decoded.delivery {
            crate::relay::ControlDelivery::Encapsulated => NgDelivery::Hep,
            crate::relay::ControlDelivery::BareDatagram => NgDelivery::SniffedUdp,
        }),
        delivery_trust: Some(trust),
        delivery_note: Some(trust.explain().to_string()),
        on_believed_mirror_port: decoded.on_believed_mirror_port,
        command: decoded.message.command.clone(),
        call_id: decoded.message.call_id.clone(),
        correlation_id: decoded.correlation_id.clone(),
        has_sdp: decoded.message.sdp_bytes.is_some(),
        sdp_bytes: decoded.message.sdp_bytes,
        schema_version: 1,
    }
}

/// Follow one pointer, confine it, resolve it and decode the control message.
///
/// The order of the refusals matches `decode_evidence`, and the ordering is
/// load-bearing rather than stylistic: a uprobe pointer has to be refused
/// BEFORE the path logic, because `Path::file_name()` on `uprobe:opensips/1234`
/// returns `"1234"` and would send it down the file-root check to answer with a
/// missing file -- a wrong answer about evidence rather than an honest refusal.
fn decode_ng_one(server: &SipnabMcp, pointer: &str) -> NgDecode {
    let parsed = match crate::capture::resolve::parse_pointer(pointer) {
        Ok(p) => p,
        Err(e) => return ng_unresolvable(pointer, e.to_string()),
    };

    if matches!(
        parsed.kind,
        crate::capture::packet::FrameSource::Uprobe { .. }
    ) {
        return ng_unresolvable(
            pointer,
            "pointer names a uprobe read. sipnab took those bytes where an \
             application handed them to its TLS library and never saw a \
             datagram, so there is no control message to decode"
                .to_string(),
        );
    }

    let Some(_) = std::path::Path::new(parsed.source.as_ref())
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
    else {
        return ng_unresolvable(
            pointer,
            format!(
                "'{}' does not name a capture file. A pointer from live capture \
                 or from a HEP listener cannot be followed: sipnab holds parsed \
                 messages, not frames, so there is nothing to seek to.",
                parsed.source
            ),
        );
    };

    let crate::mcp::server::ConfinedSource {
        source: confined_source,
        name: leaf,
        opened,
    } = match server.confine_pointer_source(&parsed.source) {
        Ok(found) => found,
        Err(e) => {
            return ng_unresolvable(
                pointer,
                format!(
                    "source '{}' is not reachable from the configured file \
                     root: {}",
                    parsed.source, e.message
                ),
            );
        }
    };

    // Resolve against the CONFINED path, never the one the pointer carried.
    let confined = crate::capture::packet::FrameRef {
        // Confinement rewrites where to look, never what was asked for.
        bytes: parsed.bytes.clone(),
        source: confined_source.into(),
        origin: parsed.origin,
        kind: parsed.kind.clone(),
    };
    // The link type comes back from the same open that found the frame. It
    // decides how many bytes precede the IP header, and a pointer into an
    // archive member has no file of its own to reopen for it.
    let (resolution, link_type) =
        match crate::capture::resolve::resolve_opened_with_link_type(&confined, opened) {
            Ok(r) => r,
            Err(e) => return ng_unresolvable(pointer, e.to_string()),
        };
    let frame = resolution.bytes();
    let status = if resolution.is_verified() {
        "verified"
    } else {
        "unverified"
    };

    let packet = crate::capture::packet::Packet::with_source(
        chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        frame.to_vec(),
        frame.len(),
        frame.len(),
        Some(leaf.as_str().into()),
        link_type,
    );
    let decoded = match crate::capture::parse::parse_packet(&packet) {
        Ok(d) => d,
        Err(e) => {
            return ng_unresolvable(
                pointer,
                format!(
                    "frame {} of '{leaf}' carries no decodable transport: {e}",
                    parsed.origin.ordinal
                ),
            );
        }
    };

    // Decoding belongs to whatever speaks the relay's protocol. This layer
    // asks for a control message and is told what arrived.
    let Some(decoder) = server.control_decoder() else {
        return ng_unresolvable(
            pointer,
            "this server has no relay control decoder installed, so it cannot \
             say what a control datagram contains. Nothing was decoded; this is \
             not an answer that the frame holds no control message."
                .to_string(),
        );
    };
    let Some(control) = decoder.decode(&decoded.payload, decoded.dst_port) else {
        return ng_unresolvable(
            pointer,
            format!(
                "frame {} of '{leaf}' carries no relay control message. One is a \
                 cookie, a space, and a complete dictionary consuming the rest \
                 of the datagram; this payload is not one, either bare or \
                 encapsulated.",
                parsed.origin.ordinal
            ),
        );
    };

    // Every frame decoded here was re-read from a capture file: a pointer from
    // a HEP listener cannot be followed (refused above). No listener on this
    // run admitted it and nothing here verifies its shared secret or HMAC
    // token, so an encapsulated frame is believed because of where it landed,
    // as a bare one is -- `PortGatedOnly`, whatever this run's
    // `--hep-auth-mode` (DEF29). The delivery path is still reported as found.
    let trust = DeliveryTrust::PortGatedOnly;
    describe_control_message(
        pointer,
        status,
        &leaf,
        parsed.origin.ordinal,
        trust,
        &control,
    )
}

/// Parameters for `query_relay`.
///
/// # Why there is no address here
///
/// The relay's address comes from `--rtpengine-control` and from nowhere else.
/// A tool argument naming the destination would make this surface a way to send
/// packets to a host of the caller's choosing, which is a far larger act than
/// reading a capture -- and the address sipnab could otherwise infer is one it
/// learned from packets, which may belong to somebody's laptop now.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct QueryRelayParams {
    /// One Call-ID to ask about. Omit it to enumerate what the relay holds.
    pub call_id: Option<String>,
    // Named for what it bounds rather than `limit`: this is the relay's own
    // `list` argument, traveling to another process, not a page over data
    // sipnab already holds. Kept out of the doc comment, which is the schema
    // description every agent reads.
    /// Cap on the Call-IDs an enumeration returns and the held calls a
    /// sessions scan queries. Omitted: the operator's default, or 32. Above
    /// 1024 it is lowered to 1024 and `cap_clamped` says so; 0 is refused.
    pub max_calls: Option<u32>,
    /// Return the sessions snapshot: each queried call's media verdict per
    /// direction.
    pub sessions: Option<bool>,
    /// With `sessions`, query every held call, up to `max_calls`.
    pub scan: Option<bool>,
    /// With `sessions`, keep only never_received or stalled directions.
    pub problems_only: Option<bool>,
    /// With `sessions`, keep only these verdicts, comma-separated.
    pub verdict: Option<String>,
    /// With `sessions`, an earlier answer's `snapshot_id`: say what changed.
    pub changed_since: Option<String>,
}

/// One relay-side port, as the relay describes it.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayStreamView {
    /// The relay's own address for this stream.
    pub local_address: String,
    /// The relay's own port -- the half a capture can see without signaling.
    pub local_port: u16,
    /// Where the relay currently sends, once it has learned it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// What the far side advertised in SDP, which may differ from `endpoint`
    /// behind NAT -- and the difference is often the bug being chased.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advertised_endpoint: Option<String>,
    /// Whether this port carries RTCP rather than RTP.
    pub is_rtcp: bool,
    /// Every SSRC the relay has seen on this port.
    pub ssrcs: Vec<u32>,
}

/// One side of a call, as the relay holds it.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayTagView {
    /// The SIP tag identifying this side.
    pub tag: String,
    /// The tags this side exchanges media with in an offer/answer DIALOG.
    ///
    /// Offer/answer ONLY. A relay also lets one side receive another's media by
    /// SUBSCRIPTION, which is how relay-side recording and forking are built,
    /// and a subscriber is not the party the call is with. Folding the two
    /// together reported a recorder as the other end, so a two-party call came
    /// back with three parties.
    pub in_dialogue_with: Vec<String>,
    /// The tags whose media this side receives by SUBSCRIPTION.
    ///
    /// Separate from `in_dialogue_with` because the two answer different
    /// questions. An agent asked "who is on this call" must read the former; an
    /// agent asked "why is there a third stream" needs this one.
    pub media_subscriptions: Vec<String>,
    /// Whether this side only SUBSCRIBES and holds no dialog of its own.
    ///
    /// True for a recorder or a fork: its ports are real and belong to the
    /// call, so they are still attributed, but calling it a leg would turn a
    /// two-party conversation into a three-party one in every answer built on
    /// top of this.
    pub is_media_subscriber: bool,
    /// The codec the relay recorded, where it recorded one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    /// Ports the relay holds for this side, RTP and RTCP together.
    pub streams: Vec<RelayStreamView>,
}

/// Classify a relay fetch that brought back no trustworthy reply.
///
/// The rule `--relay-holdings`, the `/v1/relay/*` routes and the TUI relay
/// view use, [`fetch_failure`], so every surface draws the same line. A reply
/// that arrived and could not be trusted is `suspect`: `Ok` with the shared
/// words, for the tool to return as an answer whose `outcome` is `suspect`.
/// Anything else is `unreachable`: asked, nothing came back, so nothing is
/// known and the tool answers `internal_error` (-32603) carrying the shared
/// words and `unknown`, which says what is not known.
///
/// [`fetch_failure`]: crate::output::query::relay_holdings::fetch_failure
fn suspect_or_unreachable(
    label: &str,
    e: &anyhow::Error,
    unknown: &str,
) -> Result<String, rmcp::ErrorData> {
    use crate::stats_vocab::StatisticsOutcome;
    match crate::output::query::relay_holdings::fetch_failure(label, e) {
        (StatisticsOutcome::Suspect, detail) => Ok(detail),
        (_, detail) => Err(rmcp::ErrorData::internal_error(
            format!("{detail}. Nothing is known {unknown}."),
            None,
        )),
    }
}

/// How an answer names the relay it asked, as REST's answers do.
fn relay_label(relay: &dyn crate::relay::reconcile::ReadOnlyRelay) -> String {
    crate::output::query::relay_holdings::relay_label(relay)
}

/// What the relay said, and what asking it is worth.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayAnswer {
    /// `list`, `query` or `sessions` -- which question was put.
    pub asked: String,
    /// The address asked, echoed so the answer names its own source.
    ///
    /// Echoed from CONFIGURATION, which is the only place it can come from.
    pub relay_address: String,
    /// `calls`, `call`, `statistics`, `sessions`, `refused`, `suspect` (a reply arrived
    /// and could not be trusted), or `not_configured` (an engine rule could
    /// choose no engine for the call, so nothing was asked).
    pub outcome: String,
    /// What happened, naming the relay, on a `suspect` answer: the words
    /// `--relay-holdings` and REST use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The Call-IDs an enumeration returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_ids: Option<Vec<String>>,
    /// Whether the relay held more than it returned.
    ///
    /// A capped enumeration read as a complete one is the failure this field
    /// exists to prevent: "the relay holds these 32 calls" and "the relay
    /// returned the first 32 of an unknown number" are different statements.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    /// Present when `max_calls` (or the operator's `--relay-holdings-max`)
    /// was above the ceiling of 1024 and the enumeration asked for 1024: the
    /// number asked for and the ceiling. A sessions answer carries its own
    /// under `sessions`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cap_clamped: Option<crate::relay::scan_cap::CapClamp>,
    /// The Call-ID a `query` asked about, carried from the REQUEST.
    ///
    /// rtpengine's `query` answer does not echo the Call-ID it was asked about,
    /// so pairing the answer with its question is the caller's job and cannot
    /// be checked from the bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    /// Each side of the call a `query` returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<RelayTagView>>,
    /// The relay's own words when it declined.
    ///
    /// A refusal is not a transport failure: the relay was reached, understood
    /// the question, and said no.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    /// Always `asked` -- sipnab put the question to the relay over its control
    /// socket, so no third party could have answered it.
    pub delivery_trust: DeliveryTrust,
    /// The one-line reading of `delivery_trust`.
    pub delivery_note: String,
    /// The relay's own counters, when statistics were asked for.
    ///
    /// Name/value pairs as the relay wrote them. `None` on every other answer,
    /// and on a run where nothing asked -- which is most of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statistics: Option<Vec<(String, String)>>,
    /// The sessions snapshot, when `sessions` was asked for: the answer
    /// `GET /v1/relay/sessions` returns, without its `outcome`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessions: Option<crate::output::query::relay_sessions::RelaySessions>,
    /// Why this engine was asked, when an engine rule chose it from the
    /// call's SDP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// With an engine rule, each engine's own answer to `list`: the
    /// `engines` array `GET /v1/relay/holdings` returns.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engines: Option<serde_json::Value>,
    /// With an engine rule, the Call-IDs two or more engines hold: a call that
    /// moved and left a session on the old engine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_by_several_engines: Option<Vec<String>>,
    /// Version of this response shape.
    pub schema_version: u32,
}

/// A tool result carrying `payload` and the untrusted-content note, as every
/// relay tool answers.
///
/// # Errors
///
/// `internal_error` when the payload does not serialize.
fn answer_json<T: Serialize>(payload: &T) -> Result<CallToolResult, rmcp::ErrorData> {
    Ok(CallToolResult::success(vec![
        ContentBlock::json(serde_json::to_value(payload).map_err(|e| {
            rmcp::ErrorData::internal_error(format!("serialization failed: {e}"), None)
        })?)?,
        ContentBlock::text(crate::mcp::shape::untrusted_note()),
    ]))
}

/// The relay to ask about one call, its control address, and why it was
/// chosen, or `None` for the reason when no engine rule chose it.
type EngineFor = (
    std::sync::Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>,
    std::net::SocketAddr,
    Option<String>,
);

impl SipnabMcp {
    /// The relay to ask about `call_id`, its control address, and why it was
    /// chosen, by the rule every relay surface uses
    /// ([`crate::relay::engines::call_target`]): the configured relay, or with
    /// an engine rule the engine the call's evidence (its newest ng offer, or
    /// its SDP) in this server's dialog store names.
    ///
    /// # Errors
    ///
    /// Why no engine may be asked about the call.
    fn engine_for(
        &self,
        access: &crate::mcp::server::RelayQueryAccess,
        call_id: &str,
    ) -> Result<EngineFor, crate::relay::engines::Unknown> {
        let sightings = crate::relay::engines::call_sightings(&self.dialog_store.read(), call_id);
        // One list per listed engine, for a call this server has seen nothing
        // for, so the engine whose list names it is asked.
        let lists = crate::relay::engines::EngineLists::new(
            &access.permit,
            crate::relay::reconcile::DEFAULT_LIST_LIMIT,
        );
        match crate::relay::engines::call_target_listed(
            &access.relay,
            access.routing.as_deref(),
            &sightings,
            call_id,
            &lists,
        ) {
            crate::relay::engines::CallTarget::Ask {
                relay,
                control,
                reason,
            } => Ok((relay, control.unwrap_or(access.addr), reason)),
            crate::relay::engines::CallTarget::Unknown(unknown) => Err(unknown),
        }
    }
}

/// The cap a `query_relay` enumeration or sessions ask applies: the agent's
/// `max_calls`, else the operator's `--relay-holdings-max`, by the one rule
/// ([`crate::relay::scan_cap::scan_cap`]). Above 1024 it is lowered to 1024
/// and the answer says so.
///
/// # Errors
///
/// `invalid_params` (-32602) when `max_calls` is 0, before anything is sent.
fn mcp_cap(
    requested: Option<u32>,
    access: &crate::mcp::server::RelayQueryAccess,
) -> Result<crate::relay::scan_cap::ScanCap, rmcp::ErrorData> {
    crate::relay::scan_cap::scan_cap(requested, access.holdings_max).map_err(|e| {
        crate::mcp::errors::refuse_param(
            crate::mcp::errors::Reason::InvalidValue,
            "max_calls",
            format!("max_calls: {e}"),
        )
    })
}

impl SipnabMcp {
    /// The `sessions: true` answer of `query_relay`: one snapshot from the
    /// function every surface uses, with this server's dialog store saying
    /// which calls sipnab saw end in SIP.
    fn relay_sessions_answer(
        &self,
        access: &crate::mcp::server::RelayQueryAccess,
        params: &QueryRelayParams,
    ) -> Result<RelayAnswer, rmcp::ErrorData> {
        use crate::output::query::relay_sessions::{
            Routed, SessionsAsk, relay_sessions_routed, sip_saw_end,
        };
        let cap = mcp_cap(params.max_calls, access)?;
        let keep = crate::output::query::relay_join::verdict_filter(
            params.problems_only == Some(true),
            params.verdict.as_deref(),
        )
        .map_err(|e| {
            crate::mcp::errors::refuse_param(crate::mcp::errors::Reason::InvalidValue, "verdict", e)
        })?;
        let ask = SessionsAsk::capped(params.call_id.as_deref(), params.scan == Some(true), cap)
            .with_budget(crate::relay::ask_budget::AskBudget {
                budgets: &access.ask_budgets,
                now: std::time::Instant::now(),
            });
        let dialogs = std::sync::Arc::clone(&self.dialog_store);
        let ended = move |c: &str| sip_saw_end(&dialogs.read(), c);
        let sdp_dialogs = std::sync::Arc::clone(&self.dialog_store);
        let sdp_of = move |c: &str| crate::relay::engines::call_sightings(&sdp_dialogs.read(), c);
        let routed = access.routing.as_deref().map(|routing| Routed {
            routing,
            sdp_of: &sdp_of,
        });
        let mut snapshot = relay_sessions_routed(
            access.relay.as_ref(),
            routed.as_ref(),
            &access.permit,
            &ask,
            &ended,
            &chrono::Utc::now,
        );
        // The same rate rule and memory shape as REST and the TUI: the rate
        // since the previous ask by any agent, `over_ms` naming the gap.
        {
            let ss = self.stream_store.read();
            let counts = crate::output::query::relay_capture::counts_in(&ss);
            snapshot.attach_capture(
                &mut access.rates.lock(),
                Some(&counts),
                crate::relay::rate::monotonic_now(),
            );
        }
        {
            let dialogs = self.dialog_store.read();
            snapshot
                .attach_sip(&|c: &str| crate::output::query::relay_join::sip_parties(&dialogs, c));
        }
        // Compared and kept whole, before a filter leaves calls out.
        access
            .history
            .lock()
            .observe(&mut snapshot, params.changed_since.as_deref());
        if let Some(keep) = &keep {
            snapshot.apply_filter(keep);
        }
        // A SIP user is capture-derived free text: fenced here as every MCP
        // dialog answer fences `from_user` and `to_user`.
        for d in snapshot
            .calls
            .iter_mut()
            .flat_map(|c| c.directions.iter_mut())
        {
            d.user = d.user.as_deref().map(crate::mcp::shape::fence_field);
        }
        RelayAnswer::from_sessions(access.addr, snapshot)
    }
}

impl RelayAnswer {
    /// Render a sessions snapshot for an agent.
    ///
    /// A snapshot whose `list` was answered is `outcome: "sessions"` carrying
    /// it. One the relay declined is `refused` in its own words, and one whose
    /// reply could not be trusted is `suspect`, as for a `list`. One that got
    /// no answer is the `internal_error` every relay tool returns when nothing
    /// is known.
    ///
    /// # Errors
    ///
    /// `internal_error` (-32603) when the relay did not answer the `list`.
    fn from_sessions(
        addr: std::net::SocketAddr,
        snapshot: crate::output::query::relay_sessions::RelaySessions,
    ) -> Result<Self, rmcp::ErrorData> {
        let base = |outcome: &str| Self::base("sessions", addr, outcome);
        let detail = snapshot.detail.clone();
        match snapshot.reach.as_str() {
            "ok" => Ok(Self {
                sessions: Some(snapshot),
                ..base("sessions")
            }),
            "refused" => Ok(Self {
                refusal: detail,
                ..base("refused")
            }),
            "suspect" => Ok(Self {
                detail,
                ..base("suspect")
            }),
            _ => Err(rmcp::ErrorData::internal_error(
                format!(
                    "{}. Nothing is known about what it holds; this is not an answer that \
                     it holds nothing.",
                    detail.unwrap_or_default()
                ),
                None,
            )),
        }
    }

    /// Render one control reply for an agent.
    fn from_reply(
        asked: ReplyKind,
        addr: std::net::SocketAddr,
        reply: &crate::relay::types::ControlReply,
    ) -> Self {
        use crate::relay::types::ControlReply;
        // A reply of another kind than the one asked for is not the answer,
        // whatever it carries: `suspect`, for the reason every other surface
        // gives.
        if let Some(reason) = reply.wrong_kind_for(asked) {
            return Self::suspect(Self::asked_word(asked), addr, reason.to_string());
        }
        let asked = Self::asked_word(asked);
        let base = |outcome: &str| Self::base(asked, addr, outcome);
        match reply {
            ControlReply::Calls(e) => Self {
                call_ids: Some(e.call_ids.clone()),
                truncated: Some(e.truncated),
                ..base("calls")
            },
            // Counters, as the relay named them. Not mapped onto a schema of
            // sipnab's own: the two relays count different things under
            // different names, and asserting an equivalence neither promised
            // would be inventing one.
            ControlReply::Statistics(pairs) => Self {
                statistics: Some(pairs.clone()),
                ..base("statistics")
            },
            ControlReply::Call(view) => Self {
                call_id: Some(view.call_id.clone()),
                tags: Some(
                    view.tags
                        .iter()
                        .map(|t| RelayTagView {
                            tag: t.tag.clone(),
                            in_dialogue_with: t.in_dialogue_with.clone(),
                            media_subscriptions: t.media_subscriptions.clone(),
                            is_media_subscriber: t.is_media_subscriber(),
                            codec: t.codec.clone(),
                            streams: t
                                .streams
                                .iter()
                                .map(|s| RelayStreamView {
                                    local_address: s.local_address.clone(),
                                    local_port: s.local_port,
                                    endpoint: s.endpoint.clone(),
                                    advertised_endpoint: s.advertised_endpoint.clone(),
                                    is_rtcp: s.is_rtcp,
                                    ssrcs: s.ssrcs.clone(),
                                })
                                .collect(),
                        })
                        .collect(),
                ),
                ..base("call")
            },
            ControlReply::Refused { reason } => Self {
                refusal: Some(reason.clone()),
                ..base("refused")
            },
        }
    }

    /// No engine may be asked about the call; `detail` says why.
    fn not_configured(asked: &str, addr: std::net::SocketAddr, detail: String) -> Self {
        Self {
            detail: Some(detail),
            ..Self::base(asked, addr, "not_configured")
        }
    }

    /// Render what every engine answered to `list`, with an engine rule.
    ///
    /// Each engine's answer is the `engines` array REST returns. Some engine
    /// answering is `outcome: "calls"` with every held Call-ID once; none
    /// answering is the first engine's answer, mapped as a single relay's is.
    ///
    /// # Errors
    ///
    /// `internal_error` (-32603) when no engine answered at all.
    fn from_holdings(
        addr: std::net::SocketAddr,
        holdings: &crate::output::query::relay_holdings::Holdings,
    ) -> Result<Self, rmcp::ErrorData> {
        let body = holdings.body();
        let base = |outcome: &str| Self::base("list", addr, outcome);
        match body["outcome"].as_str().unwrap_or("suspect") {
            "ok" => Ok(Self {
                call_ids: serde_json::from_value(body["call_ids"].clone()).ok(),
                truncated: body["truncated"].as_bool(),
                engines: Some(body["engines"].clone()),
                held_by_several_engines: serde_json::from_value(
                    body["held_by_several_engines"].clone(),
                )
                .ok(),
                ..base("calls")
            }),
            "refused" => Ok(Self {
                refusal: body["detail"].as_str().map(str::to_string),
                ..base("refused")
            }),
            "suspect" => Ok(Self {
                detail: body["detail"].as_str().map(str::to_string),
                ..base("suspect")
            }),
            _ => Err(rmcp::ErrorData::internal_error(
                format!(
                    "{}. Nothing is known about what it holds; this is not an answer \
                     that it holds nothing.",
                    body["detail"].as_str().unwrap_or_default()
                ),
                None,
            )),
        }
    }

    /// The `asked` field's word for a question that asked for `kind`.
    fn asked_word(kind: ReplyKind) -> &'static str {
        match kind {
            ReplyKind::CallList => "list",
            ReplyKind::CallView => "query",
            ReplyKind::Statistics => "statistics",
        }
    }

    /// A reply arrived and could not be trusted; `detail` says why.
    fn suspect(asked: &str, addr: std::net::SocketAddr, detail: String) -> Self {
        Self {
            detail: Some(detail),
            ..Self::base(asked, addr, "suspect")
        }
    }

    /// An answer with the given outcome and every optional field empty, for
    /// one of the constructors above to fill.
    fn base(asked: &str, addr: std::net::SocketAddr, outcome: &str) -> Self {
        Self {
            // Absent unless statistics were what was asked for.
            statistics: None,
            sessions: None,
            asked: asked.to_string(),
            relay_address: addr.to_string(),
            outcome: outcome.to_string(),
            detail: None,
            call_ids: None,
            truncated: None,
            cap_clamped: None,
            call_id: None,
            tags: None,
            refusal: None,
            engine: None,
            engines: None,
            held_by_several_engines: None,
            // This tool ASKED. That is the strongest reading on the scale, and
            // the only one no third party could have produced.
            delivery_trust: DeliveryTrust::Asked,
            delivery_note: DeliveryTrust::Asked.explain().to_string(),
            schema_version: 1,
        }
    }
}

// ── relay_stats / relay_compare (ST6) ────────────────────────────────────────

/// Arguments to `relay_stats`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayStatsParams {
    /// A Call-ID to scope the counters to one call. Omit for the relay's own
    /// global counters.
    pub call_id: Option<String>,
    /// Return the NAMES the relay knows rather than their values -- "what can I
    /// even ask for", since the key set is version-specific. Ignored when a
    /// `call_id` is given.
    pub names_only: Option<bool>,
}

/// Arguments to `relay_compare`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayCompareParams {
    /// The Call-ID to compare the relay's count against this capture's.
    pub call_id: String,
}

/// One counted statistic the relay reported, its value uncoerced.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayStatView {
    /// The relay's own name for it, unaltered.
    pub name: String,
    /// The value, as the relay wrote it (kept as text; never parsed narrower).
    pub value: String,
}

/// The relay's own statistics, tiered `relay_reported` (ST6 / C1–C3).
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayStatsAnswer {
    /// The relay and where it was asked.
    pub relay_address: String,
    /// Always `relay_reported`: these are the relay's claims about itself, never
    /// blended with what sipnab measured.
    pub tier: String,
    /// `ok`, or `refused` when the relay declined (e.g. a Call-ID it does not
    /// hold), `suspect` when the reply was not statistics or could not be
    /// trusted, or `not_configured` when an engine rule could choose no
    /// engine for the call (nothing was asked). In `engines`, also
    /// `unreachable` for an engine that did not answer.
    pub outcome: String,
    /// Why this engine was asked, when an engine rule chose it from the
    /// call's SDP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// What happened, naming the relay, when a reply arrived and could not be
    /// trusted: the words `--relay-stats` and REST use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Counted values (C1 global, or C2 per-call). Absent on a names-only or
    /// refused answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statistics: Option<Vec<RelayStatView>>,
    /// The names the relay knows (C3), when `names_only` was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub names: Option<Vec<String>>,
    /// How the name set was determined: `listed` (the relay enumerated them) or
    /// `probed` (the names that did not refuse). Present only with `names`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub names_source: Option<String>,
    /// One sentence stating what `names_source` means, so a probed set is never
    /// read as a definitive enumeration. Present only with `names`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub names_note: Option<&'static str>,
    /// The relay's own words when it declined -- reached, understood, said no.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    /// Always `asked`: sipnab put the question over the control socket.
    pub delivery_trust: DeliveryTrust,
    /// The one-line reading of `delivery_trust`.
    pub delivery_note: &'static str,
    /// Each listed engine's own answer, `--rtpengine-control` first, when a
    /// question about the relay's own counters went to several engines. The
    /// fields above are the first engine's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engines: Option<Vec<RelayStatsAnswer>>,
    /// Version of this response shape.
    pub schema_version: u32,
}

impl RelayStatsAnswer {
    /// A relay-reported answer with the given outcome and every optional field
    /// empty, for one of the branches below to fill.
    fn base(addr: std::net::SocketAddr, outcome: &str) -> Self {
        Self {
            relay_address: addr.to_string(),
            tier: crate::stats_vocab::StatisticTier::RelayReported
                .as_wire_str()
                .to_string(),
            outcome: outcome.to_string(),
            detail: None,
            statistics: None,
            names: None,
            names_source: None,
            names_note: None,
            refusal: None,
            engines: None,
            engine: None,
            delivery_trust: DeliveryTrust::Asked,
            delivery_note: DeliveryTrust::Asked.explain(),
            schema_version: 1,
        }
    }

    /// Render a `statistics`/`call_statistics` reply for an agent, applying the
    /// SAME rules the REST surface does.
    ///
    /// `call_id` is `Some` for a per-call ask and drives one difference: only a
    /// per-call reply can be the relay saying it does not hold the call, so the
    /// `result: error` refusal check ([`crate::stats_vocab::relay_reply_refusal`],
    /// the one copy REST also reads) is applied there and not to the global
    /// query, exactly as `relay_rest_answer` does. `names_only` is honored only
    /// for a global ask; the caller does not set it with a `call_id`.
    fn from_reply(
        addr: std::net::SocketAddr,
        reply: &crate::relay::types::ControlReply,
        call_id: Option<&str>,
        names_only: bool,
    ) -> Self {
        use crate::relay::types::ControlReply;
        use crate::stats_vocab::{
            NameSource, known_names, relay_reply_refusal, relay_reported, resolve_for_wire,
        };
        let ControlReply::Statistics(pairs) = reply else {
            // A refusal is the relay's own no, as it is for a list or a
            // query; any other reply is of the wrong kind.
            if let Some(Unanswered::Refused(reason)) = reply.unanswered(ReplyKind::Statistics) {
                let mut a = Self::base(addr, "refused");
                a.refusal = Some(reason.to_string());
                return a;
            }
            let mut a = Self::base(addr, "suspect");
            a.detail = Some(ReplyKind::Statistics.wrong_kind_reason().to_string());
            return a;
        };
        // Only a per-call reply can be the relay's "I do not hold that call".
        if call_id.is_some()
            && let Some(reason) = relay_reply_refusal(pairs)
        {
            let mut a = Self::base(addr, "refused");
            a.refusal = Some(reason);
            return a;
        }
        let tiered = relay_reported(pairs);
        if names_only {
            // The current relay enumerates its statistics -- the reply IS the
            // list -- so the source is `listed`, matching the REST names route.
            let source = NameSource::Listed;
            let mut a = Self::base(addr, "ok");
            a.names = Some(known_names(&tiered));
            a.names_source = Some(source.as_wire_str().to_string());
            a.names_note = Some(source.how_determined());
            a
        } else {
            let wire = resolve_for_wire(&tiered);
            let mut a = Self::base(addr, "ok");
            a.statistics = Some(
                wire.present
                    .iter()
                    .map(|v| RelayStatView {
                        name: v.name.clone(),
                        value: v.value.clone(),
                    })
                    .collect(),
            );
            a
        }
    }
}

/// The relay's per-call RTP count beside this capture's (ST6 / C4).
///
/// A comparison, never a sum: both figures with their tiers, a word verdict,
/// and a note. The two count different sockets over different windows, so an
/// ordinary gap is not a relay fault.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayCompareAnswer {
    /// The relay and where it was asked.
    pub relay_address: String,
    /// The call compared.
    pub call_id: String,
    /// `compared`, `sipnab_has_no_rtp`, `relay_does_not_hold_call`, `neither`,
    /// `refused` (the relay said no), `suspect` (the reply was not
    /// statistics, or could not be trusted), or `not_configured` (an engine
    /// rule could choose no engine for the call; nothing was asked).
    pub outcome: String,
    /// Why this engine was asked, when an engine rule chose it from the
    /// call's SDP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// What happened, naming the relay, when a reply arrived and could not be
    /// trusted: the words `--relay-compare` and REST use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The relay's count (`relay_reported`) and its own key name, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_reported: Option<RelayComparedFigure>,
    /// What sipnab measured (`sipnab_measured`), when it captured RTP for this
    /// call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sipnab_measured: Option<u64>,
    /// `match` or `differ`, present only when both sides were compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    /// Why a difference is ordinary, in the operator's words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The relay's own words when it declined the per-call ask. Present only on
    /// a `refused` outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    /// Always `asked`.
    pub delivery_trust: DeliveryTrust,
    /// The one-line reading of `delivery_trust`.
    pub delivery_note: &'static str,
    /// Version of this response shape.
    pub schema_version: u32,
}

/// The relay's side of a comparison: its count and its own key name.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RelayComparedFigure {
    /// The count.
    pub value: u64,
    /// The relay's own name for the counter (`totals.RTP.packets`).
    pub name: String,
}

impl RelayCompareAnswer {
    /// A comparison answer with the given outcome and every optional field
    /// empty, for one of the constructors below to fill.
    fn base(addr: std::net::SocketAddr, call_id: &str, outcome: &str) -> Self {
        Self {
            relay_address: addr.to_string(),
            call_id: call_id.to_string(),
            outcome: outcome.to_string(),
            detail: None,
            relay_reported: None,
            sipnab_measured: None,
            verdict: None,
            note: None,
            refusal: None,
            engine: None,
            delivery_trust: DeliveryTrust::Asked,
            delivery_note: DeliveryTrust::Asked.explain(),
            schema_version: 1,
        }
    }

    /// The relay declined the per-call ask; carry its own words verbatim.
    fn refused(addr: std::net::SocketAddr, call_id: &str, reason: String) -> Self {
        let mut a = Self::base(addr, call_id, "refused");
        a.refusal = Some(reason);
        a
    }

    /// The relay's reply was not statistics: `suspect`, with the reason
    /// [`ReplyKind::wrong_kind_reason`] gives. A caller that knows another
    /// reason replaces `detail`.
    fn suspect(addr: std::net::SocketAddr, call_id: &str) -> Self {
        Self {
            detail: Some(ReplyKind::Statistics.wrong_kind_reason().to_string()),
            ..Self::base(addr, call_id, "suspect")
        }
    }

    /// The relay reported a per-call total too large to fit `u64` (ST-S4
    /// condition 11): a suspect answer, carrying the digits as received rather
    /// than truncated or read as an absent side.
    fn overflow(addr: std::net::SocketAddr, call_id: &str, digits: String) -> Self {
        let mut a = Self::base(addr, call_id, "suspect");
        a.note = Some(format!(
            "the relay reported {digits} RTP packet(s) for this call, a value too large to \
             compare; carried as received, not truncated"
        ));
        a
    }

    /// Render a readied C4 comparison, keeping an absent side absent rather than
    /// coercing it to zero.
    fn from_outcome(
        addr: std::net::SocketAddr,
        call_id: &str,
        outcome: crate::stats_vocab::CompareOutcome,
    ) -> Self {
        use crate::stats_vocab::CompareOutcome;
        let base = |o: &str| Self::base(addr, call_id, o);
        match outcome {
            CompareOutcome::Compared(c) => {
                let mut a = base("compared");
                a.relay_reported = Some(RelayComparedFigure {
                    value: c.relay.value,
                    name: c
                        .relay
                        .name
                        .clone()
                        .unwrap_or_else(|| "RTP packets".to_string()),
                });
                a.sipnab_measured = Some(c.sipnab.value);
                a.verdict = Some(c.verdict.as_wire_str().to_string());
                a.note = Some(c.note.clone());
                a
            }
            CompareOutcome::SipnabHasNoRtp { relay_value } => {
                let mut a = base("sipnab_has_no_rtp");
                a.relay_reported = Some(RelayComparedFigure {
                    value: relay_value,
                    name: "totals.RTP.packets".to_string(),
                });
                a.note = Some(
                    "the relay holds this call but this capture measured no RTP for it; \
                     widen the capture filter to include the media"
                        .to_string(),
                );
                a
            }
            CompareOutcome::RelayDoesNotHoldCall { sipnab_value } => {
                let mut a = base("relay_does_not_hold_call");
                a.sipnab_measured = Some(sipnab_value);
                a
            }
            CompareOutcome::NeitherSide => base("neither"),
        }
    }
}

#[cfg(test)]
mod query_relay_view_tests {
    use super::*;
    use crate::relay::types::{CallView, ControlReply, RelayStream, RelayTag};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// What each delivery path of a relay assertion is worth, under every
    /// posture the HEP listener can be configured with.
    ///
    /// The configured posture is the HEP listener's: `hmac-verified` and
    /// `plain-secret` both say "delivered over HEP" and describe a check the
    /// listener made. A relay datagram read off a capture interface
    /// (`InputOrigin::Wire`) never reached the listener, so it is believed
    /// because of the port it was sent to and for no other reason, which is
    /// `port-gated-only` whatever the listener checks. An assertion with no
    /// path that the listener checked (`Uprobe`) is the same.
    ///
    /// HEP origin alone is not delivery (DEF29): `--hep-parse` marks the
    /// addressing of a wrapper it unwrapped off an interface `Hep` too, and
    /// records the message as a `BareDatagram`. Only `Hep` delivered as
    /// `Encapsulated` -- the listener's own -- takes the listener's posture.
    #[test]
    fn only_a_hep_delivered_assertion_takes_the_listeners_trust() -> Result<(), TestError> {
        use crate::capture::parse::InputOrigin;
        use crate::rtp::stream_store::EndpointAssertion;
        let relay = |delivery| {
            EndpointAssertion::media_relay(crate::relay::RelayImplementation::default(), delivery)
        };
        let delivered = relay(crate::relay::ControlDelivery::Encapsulated);
        let sniffed_hep = relay(crate::relay::ControlDelivery::BareDatagram);
        for configured in [
            DeliveryTrust::HmacVerified,
            DeliveryTrust::PlainSecret,
            DeliveryTrust::PortGatedOnly,
        ] {
            assert_eq!(
                classify(delivered, Some(InputOrigin::Hep), configured),
                configured,
                "an assertion the HEP listener delivered is worth what the \
                 listener checked"
            );
            assert_eq!(
                classify(sniffed_hep, Some(InputOrigin::Hep), configured),
                DeliveryTrust::PortGatedOnly,
                "a HEP wrapper --hep-parse unwrapped off an interface under a \
                 {configured:?} listener: the listener never saw it"
            );
            // A message rebuilt from a stored vCon reached no listener on
            // this run either, so it takes the lowest relay tier too.
            for origin in [InputOrigin::Wire, InputOrigin::Uprobe, InputOrigin::Vcon] {
                for assertion in [delivered, sniffed_hep] {
                    assert_eq!(
                        classify(assertion, Some(origin), configured),
                        DeliveryTrust::PortGatedOnly,
                        "{origin:?} under a {configured:?} listener: the \
                         listener never saw this datagram"
                    );
                }
            }
            assert_eq!(
                classify(sniffed_hep, None, configured),
                DeliveryTrust::Asked,
                "no capture source means sipnab asked"
            );
            assert_eq!(
                classify(
                    EndpointAssertion::Signaled,
                    Some(InputOrigin::Hep),
                    configured
                ),
                DeliveryTrust::NotRelayAsserted,
                "SDP is the parties' claim whatever carried it"
            );
        }
        Ok(())
    }

    /// The address a query answer echoes. A literal, so no test depends on
    /// anything an operator configured.
    fn addr() -> std::net::SocketAddr {
        std::net::SocketAddr::from(([127, 0, 0, 1], 22222))
    }

    /// Run tags through the conversion `query_relay` actually performs.
    ///
    /// Driven through `from_reply` rather than over the wire because
    /// `query_relay` TRANSMITS and cannot run against a stock test server --
    /// the same reason it sits in `SCHEMA_NOT_DRIVEN`. Every test here
    /// exercises the real conversion rather than a restatement of it.
    fn view_of(tags: Vec<RelayTag>) -> Result<Vec<RelayTagView>, TestError> {
        let reply = ControlReply::Call(CallView {
            incarnation: None,
            call_id: "call-1@192.0.2.10".to_string(),
            tags,
        });
        Ok(RelayAnswer::from_reply(ReplyKind::CallView, addr(), &reply)
            .tags
            .ok_or("a query answer carries tags")?)
    }

    /// A leg that ALSO has media subscribed off it is still a leg.
    ///
    /// The boundary the `&&` in `is_media_subscriber` draws. A recorded call
    /// has exactly this shape: `from-tag-a` talks to `to-tag-b` AND a recorder
    /// subscribes to it. Reading "has subscriptions" as "is a subscriber" would
    /// erase the caller from their own call.
    #[test]
    fn a_leg_with_subscriptions_taken_off_it_is_still_a_leg() -> Result<(), TestError> {
        let tags = view_of(vec![RelayTag {
            tag: "from-tag-a".to_string(),
            in_dialogue_with: vec!["to-tag-b".to_string()],
            media_subscriptions: vec!["recorder-1".to_string()],
            codec: None,
            streams: Vec::new(),
        }])?;
        assert!(
            !tags[0].is_media_subscriber,
            "a tag holding a dialog is a party to the call however many things \
             subscribe to it"
        );
        assert_eq!(tags[0].media_subscriptions, vec!["recorder-1".to_string()]);
        Ok(())
    }

    /// A tag with neither is neither.
    ///
    /// The empty case has to be decided rather than fall out. A tag the relay
    /// returned with no peer and no subscriber is a tag sipnab knows nothing
    /// about, and calling that a subscriber would invent a role for it.
    #[test]
    fn a_tag_with_no_peer_and_no_subscription_is_not_a_subscriber() -> Result<(), TestError> {
        let tags = view_of(vec![RelayTag {
            tag: "lonely".to_string(),
            in_dialogue_with: Vec::new(),
            media_subscriptions: Vec::new(),
            codec: None,
            streams: Vec::new(),
        }])?;
        assert!(
            !tags[0].is_media_subscriber,
            "knowing nothing about a tag is not the same as knowing it subscribes"
        );
        Ok(())
    }

    /// Both fields reach the wire, not merely the struct.
    ///
    /// A field that exists in Rust and is skipped by serde is invisible to the
    /// agent this whole change is for. The struct compiling proves nothing
    /// about what a caller receives.
    #[test]
    fn the_subscription_facts_are_serialized_not_merely_stored() -> Result<(), TestError> {
        let tags = view_of(vec![RelayTag {
            tag: "recorder-1".to_string(),
            in_dialogue_with: Vec::new(),
            media_subscriptions: vec!["from-tag-a".to_string()],
            codec: None,
            streams: Vec::new(),
        }])?;
        let wire = serde_json::to_value(&tags[0]).map_err(|e| format!("serializes: {e:?}"))?;
        assert_eq!(
            wire.get("is_media_subscriber"),
            Some(&serde_json::json!(true)),
            "the flag must reach the caller: {wire}"
        );
        assert_eq!(
            wire.get("media_subscriptions"),
            Some(&serde_json::json!(["from-tag-a"])),
            "and so must the list it rests on: {wire}"
        );
        Ok(())
    }

    /// A client validating against the declared schema can see them.
    ///
    /// `query_relay` publishes an `outputSchema`, and a schema that omits a
    /// field a client is expected to read is a promise broken quietly --
    /// validation passes while the client has no idea the field exists.
    #[test]
    fn the_declared_schema_names_both_subscription_fields() -> Result<(), TestError> {
        let schema = serde_json::to_value(rmcp::schemars::schema_for!(RelayAnswer))
            .map_err(|e| format!("the output schema serializes: {e:?}"))?;
        let text = schema.to_string();
        for field in ["media_subscriptions", "is_media_subscriber"] {
            assert!(
                text.contains(field),
                "the published schema omits {field}, so a client validating \
                 against it cannot know to read it"
            );
        }
        Ok(())
    }

    /// Every subscriber is listed, not just the first.
    ///
    /// Forking makes more than one. A view that carried only the first would be
    /// wrong in exactly the deployment this field exists for.
    #[test]
    fn every_subscriber_of_one_leg_is_listed() -> Result<(), TestError> {
        let tags = view_of(vec![RelayTag {
            tag: "from-tag-a".to_string(),
            in_dialogue_with: vec!["to-tag-b".to_string()],
            media_subscriptions: vec!["rec-1".to_string(), "fork-2".to_string()],
            codec: None,
            streams: Vec::new(),
        }])?;
        assert_eq!(
            tags[0].media_subscriptions,
            vec!["rec-1".to_string(), "fork-2".to_string()]
        );
        Ok(())
    }

    /// A subscriber's PORTS still reach the caller.
    ///
    /// The seam attributes a fork's port to its call deliberately -- refusing
    /// it would leave real relay media unexplained. Reclassifying the tag must
    /// not quietly drop the ports with it, or the agent trades one wrong answer
    /// for a missing one.
    #[test]
    fn a_subscribers_ports_are_still_reported() -> Result<(), TestError> {
        let tags = view_of(vec![RelayTag {
            tag: "recorder-1".to_string(),
            in_dialogue_with: Vec::new(),
            media_subscriptions: vec!["from-tag-a".to_string()],
            codec: None,
            streams: vec![RelayStream {
                local_address: "192.0.2.10".to_string(),
                local_port: 30000,
                endpoint: None,
                advertised_endpoint: None,
                is_rtcp: false,
                ssrcs: vec![1],
                facts: Default::default(),
            }],
        }])?;
        assert!(tags[0].is_media_subscriber);
        assert_eq!(
            tags[0].streams.len(),
            1,
            "a subscriber's media is real and must still be visible"
        );
        assert_eq!(tags[0].streams[0].local_port, 30000);
        Ok(())
    }

    /// The view does not keep a second copy of the seam's rule.
    ///
    /// `is_media_subscriber` must be the seam's own answer, not a predicate
    /// re-derived here that agrees today. Two copies of one rule are two
    /// chances to disagree, and the disagreement is silent.
    #[test]
    fn the_view_reports_the_seams_own_verdict() -> Result<(), TestError> {
        for (dialog, subs) in [
            (vec![], vec!["x".to_string()]),
            (vec!["y".to_string()], vec!["x".to_string()]),
            (vec!["y".to_string()], vec![]),
            (vec![], vec![]),
        ] {
            let tag = RelayTag {
                tag: "t".to_string(),
                in_dialogue_with: dialog.clone(),
                media_subscriptions: subs.clone(),
                codec: None,
                streams: Vec::new(),
            };
            let expected = tag.is_media_subscriber();
            let tags = view_of(vec![tag])?;
            assert_eq!(
                tags[0].is_media_subscriber, expected,
                "the view disagreed with the seam for dialog={dialog:?} subs={subs:?}"
            );
        }
        Ok(())
    }

    /// An enumeration answer is unaffected.
    ///
    /// `list` returns Call-IDs and no tags. A change to the tag view must not
    /// have grown a tags array onto the shape that has none.
    #[test]
    fn an_enumeration_answer_still_carries_no_tags() -> Result<(), TestError> {
        let reply = ControlReply::Calls(crate::relay::types::Enumeration {
            call_ids: vec!["call-1@192.0.2.10".to_string()],
            truncated: false,
        });
        let answer = RelayAnswer::from_reply(ReplyKind::CallList, addr(), &reply);
        assert!(answer.tags.is_none(), "a list answer has no tags to carry");
        assert_eq!(answer.outcome, "calls");
        Ok(())
    }

    /// A refusal is unaffected.
    ///
    /// The relay was reached and declined. That is not a call view, and must
    /// not acquire one.
    #[test]
    fn a_refusal_still_carries_no_tags() -> Result<(), TestError> {
        let reply = ControlReply::Refused {
            reason: "unknown call-id".to_string(),
        };
        let answer = RelayAnswer::from_reply(ReplyKind::CallView, addr(), &reply);
        assert!(answer.tags.is_none());
        assert_eq!(answer.outcome, "refused");
        assert_eq!(answer.refusal.as_deref(), Some("unknown call-id"));
        Ok(())
    }

    /// A list request answered with statistics is not a call list: the
    /// agent is told the reply is `suspect`, in the words REST and
    /// `--relay-holdings` use, not handed counters under `outcome:
    /// "statistics"` as though that were the answer.
    #[test]
    fn a_list_answered_with_statistics_is_suspect() {
        let reply = ControlReply::Statistics(vec![("total".to_string(), "3".to_string())]);
        let answer = RelayAnswer::from_reply(ReplyKind::CallList, addr(), &reply);
        assert_eq!(
            answer.outcome, "suspect",
            "statistics do not answer a list request"
        );
        assert_eq!(
            answer.detail.as_deref(),
            Some(ReplyKind::CallList.wrong_kind_reason()),
            "the reason is REST's"
        );
        assert!(
            answer.statistics.is_none(),
            "no counters for a list request"
        );
        assert_eq!(answer.asked, "list", "the answer names the question asked");
    }

    /// A query for one call answered with a call list is not that call.
    #[test]
    fn a_query_answered_with_a_call_list_is_suspect() {
        let reply = ControlReply::Calls(crate::relay::types::Enumeration {
            call_ids: vec!["call-1@192.0.2.10".to_string()],
            truncated: false,
        });
        let answer = RelayAnswer::from_reply(ReplyKind::CallView, addr(), &reply);
        assert_eq!(
            answer.outcome, "suspect",
            "a call list does not answer a query for one call"
        );
        assert!(answer.call_ids.is_none(), "no call list for a query");
        assert_eq!(answer.asked, "query", "the answer names the question asked");
        assert_eq!(
            answer.detail.as_deref(),
            Some(ReplyKind::CallView.wrong_kind_reason()),
            "the reason is REST's"
        );
    }

    /// A query for one call answered with statistics is not that call, and a
    /// list request answered with one call's view is not a list.
    #[test]
    fn the_other_wrong_kinds_are_suspect_too() {
        let stats = ControlReply::Statistics(vec![("total".to_string(), "3".to_string())]);
        let answer = RelayAnswer::from_reply(ReplyKind::CallView, addr(), &stats);
        assert_eq!(answer.outcome, "suspect", "statistics for a query");
        assert!(answer.statistics.is_none(), "no counters for a query");
        let view = ControlReply::Call(CallView {
            incarnation: None,
            call_id: "call-1@192.0.2.10".to_string(),
            tags: Vec::new(),
        });
        let answer = RelayAnswer::from_reply(ReplyKind::CallList, addr(), &view);
        assert_eq!(answer.outcome, "suspect", "a call view for a list");
        assert!(answer.tags.is_none(), "no tags for a list request");
        assert_eq!(
            answer.detail.as_deref(),
            Some(ReplyKind::CallList.wrong_kind_reason()),
            "the reason names the kind asked for"
        );
    }

    /// For a list request, the MCP outcome and the REST holdings outcome
    /// agree on every kind of reply: one rule for a wrong-kind reply.
    #[test]
    fn query_relay_and_rest_holdings_agree_on_every_reply_kind() -> Result<(), TestError> {
        use crate::output::query::relay_holdings::Holdings;
        let replies = [
            ControlReply::Calls(crate::relay::types::Enumeration {
                call_ids: vec!["call-1@192.0.2.10".to_string()],
                truncated: false,
            }),
            ControlReply::Call(CallView {
                incarnation: None,
                call_id: "call-1@192.0.2.10".to_string(),
                tags: Vec::new(),
            }),
            ControlReply::Statistics(vec![("total".to_string(), "3".to_string())]),
            ControlReply::Refused {
                reason: "busy".to_string(),
            },
        ];
        for reply in replies {
            let mcp = RelayAnswer::from_reply(ReplyKind::CallList, addr(), &reply);
            let (rest, rest_detail) = match Holdings::from_list_reply(
                Ok(reply.clone()),
                "relay".to_string(),
                chrono::Utc::now(),
            ) {
                Holdings::Held { .. } => ("calls".to_string(), None),
                Holdings::NotAnswered {
                    outcome, detail, ..
                } => (outcome.as_wire_str().to_string(), Some(detail)),
                other => return Err(format!("one relay gives one answer, not {other:?}").into()),
            };
            assert_eq!(mcp.outcome, rest, "{reply:?}");
            if rest == "suspect" {
                assert_eq!(mcp.detail, rest_detail, "the same reason for {reply:?}");
            }
        }
        Ok(())
    }

    /// A subscriber reaches the agent as a subscriber, not as the other end.
    ///
    /// The seam separates offer/answer peers from media SUBSCRIBERS, because a
    /// relay lets one side receive another's media without being party to the
    /// call -- which is how relay-side recording and forking are built. That
    /// separation is worth nothing if the tool that answers agents folds them
    /// back together: an agent asked "who is on this call" would be told a
    /// recorder is, and a two-party conversation would come back with three
    /// parties.
    ///
    /// Driven through `from_reply` rather than over the wire because
    /// `query_relay` TRANSMITS and cannot run against a stock test server --
    /// the same reason it sits in `SCHEMA_NOT_DRIVEN`. This is the conversion
    /// that surface performs, exercised directly.
    #[test]
    fn a_media_subscriber_is_not_published_as_a_dialogue_peer() -> Result<(), TestError> {
        let leg = RelayTag {
            tag: "from-tag-a".to_string(),
            in_dialogue_with: vec!["to-tag-b".to_string()],
            media_subscriptions: Vec::new(),
            codec: Some("PCMU".to_string()),
            streams: Vec::new(),
        };
        // A fork or recorder: it receives the leg's media and holds no dialog.
        let recorder = RelayTag {
            tag: "recorder-1".to_string(),
            in_dialogue_with: Vec::new(),
            media_subscriptions: vec!["from-tag-a".to_string()],
            codec: None,
            streams: Vec::new(),
        };
        let reply = ControlReply::Call(CallView {
            incarnation: None,
            call_id: "call-1@192.0.2.10".to_string(),
            tags: vec![leg, recorder],
        });

        let answer = RelayAnswer::from_reply(
            ReplyKind::CallView,
            "127.0.0.1:22222"
                .parse()
                .map_err(|e| format!("a literal address: {e:?}"))?,
            &reply,
        );
        let tags = answer.tags.ok_or("a query answer carries tags")?;

        assert!(
            !tags[0].is_media_subscriber,
            "a tag holding an offer/answer dialog is a leg: {:?}",
            tags[0].tag
        );
        assert_eq!(tags[0].in_dialogue_with, vec!["to-tag-b".to_string()]);
        assert!(
            tags[0].media_subscriptions.is_empty(),
            "a leg that nothing subscribes to must list no subscriptions"
        );

        assert!(
            tags[1].is_media_subscriber,
            "a tag that only subscribes is not a party to the call"
        );
        assert!(
            tags[1].in_dialogue_with.is_empty(),
            "a subscriber must NOT appear as the other end -- that is the whole \
             defect: it turns a two-party call into a three-party one"
        );
        assert_eq!(
            tags[1].media_subscriptions,
            vec!["from-tag-a".to_string()],
            "and the agent must still be able to see WHOSE media it receives"
        );
        Ok(())
    }

    /// Every delivery-trust level explains itself, distinctly and in terms an
    /// operator can act on.
    ///
    /// The ordering is strongest to weakest and an incident review reads it
    /// that way, so the sentences have to differ: two levels sharing one
    /// explanation would tell a reviewer that an authenticated assertion and a
    /// port-gated one are the same fact. `PortGatedOnly` is the one that must
    /// state its own weakness, because it is the residual sipnab pins rather
    /// than pretends away.
    #[test]
    fn every_delivery_trust_level_explains_itself_distinctly() -> Result<(), TestError> {
        let all = [
            DeliveryTrust::Asked,
            DeliveryTrust::HmacVerified,
            DeliveryTrust::PlainSecret,
            DeliveryTrust::PortGatedOnly,
            DeliveryTrust::NotRelayAsserted,
        ];
        let texts: Vec<&str> = all.iter().map(|t| t.explain()).collect();
        let unique: std::collections::BTreeSet<&&str> = texts.iter().collect();
        assert_eq!(
            unique.len(),
            texts.len(),
            "two trust levels share an explanation: {texts:?}"
        );
        for (level, text) in all.iter().zip(&texts) {
            assert!(
                text.len() > 40,
                "{level:?} explains itself in {} characters, which is not an \
                 instruction to anybody",
                text.len()
            );
        }
        assert!(
            DeliveryTrust::PortGatedOnly
                .explain()
                .contains("NOT authenticated"),
            "the weakest level must say so in its own sentence: {}",
            DeliveryTrust::PortGatedOnly.explain()
        );
        assert!(
            DeliveryTrust::NotRelayAsserted.explain().contains("SDP"),
            "and the one that is not a relay statement must say whose claim it is"
        );
        Ok(())
    }

    /// A pointer nobody can resolve answers `unresolvable`, with the reason and
    /// nothing invented around it.
    ///
    /// Every optional field stays empty. A decode answer carrying a `command`
    /// or a `call_id` beside `unresolvable` would read as a partial decode --
    /// as though sipnab had got some of the message -- when it got none of it.
    #[test]
    fn an_unresolvable_pointer_carries_its_reason_and_nothing_else() -> Result<(), TestError> {
        let d = ng_unresolvable("capture.pcap#7@deadbeef", "no such frame".to_string());
        assert_eq!(d.status, "unresolvable");
        assert_eq!(d.pointer, "capture.pcap#7@deadbeef");
        assert_eq!(d.reason.as_deref(), Some("no such frame"));
        assert_eq!(d.schema_version, 1);
        assert!(d.source.is_none(), "no source is claimed");
        assert!(d.ordinal.is_none(), "no ordinal is claimed");
        assert!(d.delivery.is_none(), "no delivery path is claimed");
        assert!(d.delivery_trust.is_none(), "and no trust in one");
        assert!(d.command.is_none() && d.call_id.is_none());
        assert!(!d.has_sdp, "and nothing about a body it never read");
        assert!(d.sdp_bytes.is_none());
        Ok(())
    }

    /// A decoded control message reports the path it arrived on, and the note
    /// that says what that path is worth.
    ///
    /// The two delivery paths are not interchangeable: HEP-encapsulated came
    /// from a relay that chose to send it, and a bare datagram was sniffed off
    /// the wire. An answer that collapsed them would hide which of the two an
    /// operator is looking at.
    #[test]
    fn a_decoded_control_message_reports_its_delivery_and_what_it_is_worth() -> Result<(), TestError>
    {
        let decoded = decoded_control(crate::relay::ControlDelivery::Encapsulated, Some(120));
        let d = describe_control_message(
            "cap.pcap#3@abc",
            "decoded",
            "cap.pcap",
            3,
            DeliveryTrust::HmacVerified,
            &decoded,
        );
        assert_eq!(d.status, "decoded");
        assert_eq!(d.source.as_deref(), Some("cap.pcap"));
        assert_eq!(d.ordinal, Some(3));
        assert!(matches!(d.delivery, Some(NgDelivery::Hep)));
        assert_eq!(d.delivery_trust, Some(DeliveryTrust::HmacVerified));
        assert_eq!(
            d.delivery_note.as_deref(),
            Some(DeliveryTrust::HmacVerified.explain()),
            "the note is the trust level's own sentence, not a second wording \
             of it that could drift"
        );
        assert!(d.has_sdp, "120 bytes of SDP is SDP");
        assert_eq!(d.sdp_bytes, Some(120));
        assert!(d.reason.is_none(), "a decode that worked states no reason");
        Ok(())
    }

    /// A bare datagram is reported as sniffed, not as something a relay sent.
    #[test]
    fn a_bare_datagram_is_reported_as_sniffed_rather_than_sent() -> Result<(), TestError> {
        let decoded = decoded_control(crate::relay::ControlDelivery::BareDatagram, None);
        let d = describe_control_message(
            "cap.pcap#9@abc",
            "decoded",
            "cap.pcap",
            9,
            DeliveryTrust::PortGatedOnly,
            &decoded,
        );
        assert!(
            matches!(d.delivery, Some(NgDelivery::SniffedUdp)),
            "a datagram sipnab picked up off the wire is not a relay's \
             statement to it"
        );
        assert!(!d.has_sdp, "no SDP bytes means no SDP");
        assert!(d.sdp_bytes.is_none(), "and no count is invented for it");
        assert_eq!(
            d.delivery_note.as_deref(),
            Some(DeliveryTrust::PortGatedOnly.explain())
        );
        Ok(())
    }

    /// A decoded control message for the tests above.
    fn decoded_control(
        delivery: crate::relay::ControlDelivery,
        sdp_bytes: Option<usize>,
    ) -> crate::relay::DecodedControl {
        crate::relay::DecodedControl {
            delivery,
            on_believed_mirror_port: Some(true),
            correlation_id: Some("corr-1".to_string()),
            message: crate::relay::ControlMessage {
                command: Some("offer".to_string()),
                call_id: Some("call-1@example.invalid".to_string()),
                sdp_bytes,
            },
        }
    }

    /// Every reason an unexplained stream can carry, driven directly.
    ///
    /// The three arms are what `reconcile_orphans` tells an operator when it
    /// cannot attach media to a call, and the distinction between them is the
    /// whole value of the tool: "a relay named this endpoint but no dialog
    /// claims it" sends someone to look for missing signaling, while "nothing
    /// named it" says the capture never saw an explanation at all. Getting one
    /// arm wrong points the investigation at the wrong half of the estate.
    ///
    /// Driven through a free function rather than through the async handler,
    /// for the reason `classify` above is free: the handler needs a server, a
    /// store and a live capture, and none of that is required to state which
    /// reason belongs to which assertion.
    #[test]
    fn each_kind_of_unexplained_stream_gets_its_own_reason() -> Result<(), TestError> {
        use crate::rtp::stream_store::EndpointAssertion;

        assert_eq!(
            // Whichever relay: this test is about the orphan reason, and
            // naming one here would make a rule about attributions look like
            // a rule about one vendor.
            orphan_reason(Some(EndpointAssertion::media_relay(
                crate::relay::RelayImplementation::default(),
                crate::relay::ControlDelivery::BareDatagram,
            ))),
            OrphanReason::RelayAssertedButNoDialog,
            "a relay named the endpoint, so the signaling is what is missing"
        );
        assert_eq!(
            orphan_reason(Some(EndpointAssertion::Signaled)),
            OrphanReason::SignaledButNoDialog,
            "an SDP body named it, so a dialog was dropped or arrived before \
             capture started"
        );
        assert_eq!(
            orphan_reason(None),
            OrphanReason::NeverNamed,
            "nothing named it: an absence of evidence, which must not be \
             reported as a relay having answered"
        );
        Ok(())
    }

    /// Each reason explains itself in terms an operator can act on, and no two
    /// explanations are the same sentence.
    ///
    /// Three identical strings would satisfy the mapping test above while
    /// telling the reader nothing, which is the failure mode of a classifier
    /// whose labels were copied.
    #[test]
    fn every_orphan_reason_explains_itself_distinctly() -> Result<(), TestError> {
        let all = [
            OrphanReason::RelayAssertedButNoDialog,
            OrphanReason::SignaledButNoDialog,
            OrphanReason::NeverNamed,
        ];
        let explanations: Vec<&str> = all.iter().map(|r| r.explain()).collect();
        for (reason, text) in all.iter().zip(&explanations) {
            assert!(
                text.len() > 30,
                "{reason:?} explains itself in {} characters, which is not an \
                 instruction to anybody",
                text.len()
            );
        }
        let unique: std::collections::BTreeSet<&&str> = explanations.iter().collect();
        assert_eq!(
            unique.len(),
            explanations.len(),
            "two reasons share an explanation, so the distinction the caller \
             was given is not visible to the reader: {explanations:?}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod relay_stats_view_tests {
    use super::*;
    use crate::relay::types::ControlReply;
    use crate::stats_vocab::ready_comparison;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The address a stats answer echoes -- a literal, so no test depends on
    /// anything an operator configured.
    fn addr() -> std::net::SocketAddr {
        std::net::SocketAddr::from(([127, 0, 0, 1], 22222))
    }

    fn pairs(kv: &[(&str, &str)]) -> Vec<(String, String)> {
        kv.iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    /// A global stats reply is `ok`, tiered `relay_reported`, and carries the
    /// relay's counters verbatim -- a counted zero included, never dropped.
    ///
    /// Driven through `from_reply` rather than over the wire because relay_stats
    /// TRANSMITS and cannot run against a stock test server, the same reason
    /// query_relay's conversion is tested directly.
    #[test]
    fn a_global_reply_is_ok_and_carries_the_relays_counters() -> Result<(), TestError> {
        let reply = ControlReply::Statistics(pairs(&[
            ("totals.RTP.packets", "9000"),
            ("totals.RTP.bytes", "0"),
        ]));
        let a = RelayStatsAnswer::from_reply(addr(), &reply, None, false);
        assert_eq!(a.outcome, "ok");
        assert_eq!(a.tier, "relay_reported");
        let stats = a.statistics.ok_or("a values answer carries statistics")?;
        assert_eq!(stats.len(), 2);
        let zero = stats
            .iter()
            .find(|s| s.name == "totals.RTP.bytes")
            .ok_or("the zero counter must survive, not be dropped")?;
        assert_eq!(zero.value, "0", "a counted zero is a value, not an absence");
        assert!(a.names.is_none(), "a values answer names nothing");
        assert!(a.refusal.is_none());
        assert_eq!(a.delivery_trust, DeliveryTrust::Asked);
        Ok(())
    }

    /// `names_only` returns the names the relay knows, the source token, and the
    /// sentence that says how the set was determined -- so a probed set is never
    /// read as a definitive enumeration.
    #[test]
    fn a_names_only_reply_lists_names_with_their_source_and_note() -> Result<(), TestError> {
        let reply = ControlReply::Statistics(pairs(&[
            ("totals.RTP.packets", "9000"),
            ("totals.RTP.bytes", "12"),
        ]));
        let a = RelayStatsAnswer::from_reply(addr(), &reply, None, true);
        assert_eq!(a.outcome, "ok");
        let names = a.names.ok_or("a names answer carries names")?;
        assert!(names.contains(&"totals.RTP.packets".to_string()));
        assert_eq!(a.names_source.as_deref(), Some("listed"));
        assert!(
            a.names_note.unwrap_or("").len() > 20,
            "the names note must state how the set was determined"
        );
        assert!(a.statistics.is_none(), "a names answer carries no values");
        Ok(())
    }

    /// A per-call reply that is the relay's own no (`result: error`) is
    /// `refused`, carrying the relay's reason verbatim -- never rendered as
    /// counters.
    #[test]
    fn a_per_call_result_error_is_refused_with_the_relays_reason() -> Result<(), TestError> {
        let reply = ControlReply::Statistics(pairs(&[
            ("result", "error"),
            ("error-reason", "Unknown call-id"),
        ]));
        let a = RelayStatsAnswer::from_reply(addr(), &reply, Some("nope@host"), false);
        assert_eq!(a.outcome, "refused");
        assert_eq!(a.refusal.as_deref(), Some("Unknown call-id"));
        assert!(
            a.statistics.is_none(),
            "a refusal must not be rendered as counters"
        );
        Ok(())
    }

    /// A statistics question answered with a call list or one call's view is
    /// `suspect`, and the answer says why in REST's words: `detail` was
    /// absent, so an agent saw `suspect` with no reason where
    /// `GET /relay/statistics` gave one.
    #[test]
    fn statistics_answered_with_another_kind_is_suspect_with_the_reason() -> Result<(), TestError> {
        use crate::relay::types::{CallView, Enumeration};
        let wrong = [
            ControlReply::Calls(Enumeration {
                call_ids: vec!["call-1@192.0.2.10".to_string()],
                truncated: false,
            }),
            ControlReply::Call(CallView {
                incarnation: None,
                call_id: "call-1@192.0.2.10".to_string(),
                tags: Vec::new(),
            }),
        ];
        for reply in wrong {
            for call_id in [None, Some("call-1@192.0.2.10")] {
                let a = RelayStatsAnswer::from_reply(addr(), &reply, call_id, false);
                assert_eq!(a.outcome, "suspect", "{reply:?} for {call_id:?}");
                assert_eq!(
                    a.detail.as_deref(),
                    Some(ReplyKind::Statistics.wrong_kind_reason()),
                    "{reply:?} for {call_id:?}"
                );
                assert!(a.statistics.is_none(), "no counters: {reply:?}");
            }
        }
        Ok(())
    }

    /// A statistics question the relay refused is `refused` with the relay's
    /// own words, as a list or a query the relay refused is: not `suspect`.
    #[test]
    fn statistics_the_relay_refused_are_refused_in_its_own_words() -> Result<(), TestError> {
        let reply = ControlReply::Refused {
            reason: "busy".to_string(),
        };
        for call_id in [None, Some("call-1@192.0.2.10")] {
            for names_only in [false, true] {
                let a = RelayStatsAnswer::from_reply(addr(), &reply, call_id, names_only);
                assert_eq!(a.outcome, "refused", "{call_id:?}, names_only {names_only}");
                assert_eq!(a.refusal.as_deref(), Some("busy"), "{call_id:?}");
                assert!(
                    a.detail.is_none(),
                    "a refusal is not suspect: {:?}",
                    a.detail
                );
                assert!(a.statistics.is_none() && a.names.is_none(), "no counters");
            }
        }
        Ok(())
    }

    /// A compare whose relay answered with something else says why, in the
    /// words `--relay-compare` and REST use.
    #[test]
    fn a_compare_answered_with_another_kind_says_why() -> Result<(), TestError> {
        let suspect = RelayCompareAnswer::suspect(addr(), "c@h");
        assert_eq!(suspect.outcome, "suspect", "the outcome");
        assert_eq!(
            suspect.detail.as_deref(),
            Some(ReplyKind::Statistics.wrong_kind_reason()),
            "the reason"
        );
        Ok(())
    }

    /// The refusal check is applied ONLY to a per-call ask, matching REST: a
    /// GLOBAL reply that happens to carry a `result` key is rendered as counters,
    /// not read as a refusal. The `call_id` argument is what draws that line.
    #[test]
    fn the_refusal_check_is_scoped_to_a_per_call_ask() -> Result<(), TestError> {
        let reply = ControlReply::Statistics(pairs(&[("result", "error")]));
        let global = RelayStatsAnswer::from_reply(addr(), &reply, None, false);
        assert_eq!(
            global.outcome, "ok",
            "a global ask does not apply the per-call refusal rule"
        );
        let per_call = RelayStatsAnswer::from_reply(addr(), &reply, Some("c@h"), false);
        assert_eq!(
            per_call.outcome, "refused",
            "the same reply on a per-call ask IS a refusal"
        );
        Ok(())
    }

    /// A reply that is not statistics at all is `suspect` -- an answer arrived,
    /// and it cannot be trusted as counters.
    ///
    /// The stats path's decoder returns only `Statistics` or an error, so this
    /// is the defensive fallback for a shape the current client never produces;
    /// it is asserted so a future decoder that could cannot silently pass a
    /// non-statistics reply off as `ok`.
    #[test]
    fn a_non_statistics_reply_is_suspect() -> Result<(), TestError> {
        // A call list. This test sent a `Refused` reply; a refusal now reads
        // `refused` on the statistics surfaces as it does on the others
        // (`statistics_the_relay_refused_are_refused_in_its_own_words`).
        let reply = ControlReply::Calls(crate::relay::types::Enumeration {
            call_ids: Vec::new(),
            truncated: false,
        });
        let a = RelayStatsAnswer::from_reply(addr(), &reply, None, false);
        assert_eq!(a.outcome, "suspect");
        assert!(a.statistics.is_none());
        Ok(())
    }

    /// A comparison shows both figures with their tiers and a word verdict, and
    /// never a summed or differenced field -- the two counts are shown, not
    /// combined.
    #[test]
    fn a_comparison_shows_both_sides_and_a_word_verdict() -> Result<(), TestError> {
        let differ = RelayCompareAnswer::from_outcome(
            addr(),
            "c@h",
            ready_comparison(Some(9000), Some(4500)),
        );
        assert_eq!(differ.outcome, "compared");
        assert_eq!(differ.verdict.as_deref(), Some("differ"));
        assert_eq!(differ.relay_reported.as_ref().map(|f| f.value), Some(9000));
        assert_eq!(differ.sipnab_measured, Some(4500));
        assert!(
            differ.note.unwrap_or_default().len() > 20,
            "a differ verdict must carry the note that a gap is not a relay fault"
        );
        let same = RelayCompareAnswer::from_outcome(
            addr(),
            "c@h",
            ready_comparison(Some(9000), Some(9000)),
        );
        assert_eq!(same.verdict.as_deref(), Some("match"));
        Ok(())
    }

    /// An absent side is reported as absent, never coerced to zero: a relay that
    /// does not hold the call carries sipnab's measured count and NO relay
    /// figure, and the reverse for a call sipnab never captured.
    #[test]
    fn an_absent_side_is_never_rendered_as_zero() -> Result<(), TestError> {
        let relay_missing =
            RelayCompareAnswer::from_outcome(addr(), "c@h", ready_comparison(None, Some(4500)));
        assert_eq!(relay_missing.outcome, "relay_does_not_hold_call");
        assert!(
            relay_missing.relay_reported.is_none(),
            "an absent relay side must not be a zero figure"
        );
        assert_eq!(relay_missing.sipnab_measured, Some(4500));

        let sipnab_missing =
            RelayCompareAnswer::from_outcome(addr(), "c@h", ready_comparison(Some(9000), None));
        assert_eq!(sipnab_missing.outcome, "sipnab_has_no_rtp");
        assert_eq!(
            sipnab_missing.relay_reported.as_ref().map(|f| f.value),
            Some(9000)
        );
        assert!(sipnab_missing.sipnab_measured.is_none());

        let neither = RelayCompareAnswer::from_outcome(addr(), "c@h", ready_comparison(None, None));
        assert_eq!(neither.outcome, "neither");
        assert!(neither.relay_reported.is_none() && neither.sipnab_measured.is_none());
        Ok(())
    }

    /// The compare tool's own refusal and suspect constructors carry the same
    /// meaning as the stats tool: the relay's own no, and an untrusted answer.
    #[test]
    fn compare_refused_and_suspect_carry_their_meaning() -> Result<(), TestError> {
        let refused = RelayCompareAnswer::refused(addr(), "c@h", "Unknown call-id".to_string());
        assert_eq!(refused.outcome, "refused");
        assert_eq!(refused.refusal.as_deref(), Some("Unknown call-id"));
        assert!(refused.verdict.is_none());

        let suspect = RelayCompareAnswer::suspect(addr(), "c@h");
        assert_eq!(suspect.outcome, "suspect");
        assert!(suspect.relay_reported.is_none() && suspect.sipnab_measured.is_none());
        Ok(())
    }
}

/// The six async handlers, driven end to end against real stores.
///
/// The conversion tests above prove what each answer SAYS once it is built.
/// They cannot prove what a handler DOES before that: which question reaches
/// the relay, which refusal a run with no relay access gets, which endpoints a
/// call's streams touch, or that `relay_was_consulted` is read off every orphan
/// rather than off the page. Those decisions live in the handler bodies, and
/// only calling the handlers exercises them.
///
/// Nothing here transmits. The relay is a double behind the `ReadOnlyRelay`
/// seam, holding the permit a `Live` source grants, and the handler cannot tell
/// it from a socket -- which is what the seam is for, and why `query_relay`'s
/// "the destination comes from configuration only" can be checked without one.
#[cfg(test)]
mod relay_handler_tests {
    use super::*;
    use crate::capture::parse::{InputOrigin, ParsedPacket, TransportProto};
    use crate::relay::types::{CallView, ControlReply, Enumeration, RelayTag};
    use crate::rtp::parser::RtpHeader;
    use crate::rtp::stream_store::{SdpProvenance, StreamStore};
    use crate::security::transmit_guard::TransmitPermit;
    use crate::sip::dialog_store::DialogStore;
    use parking_lot::{Mutex, RwLock};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A fixed capture time, so no fixture depends on the clock.
    fn ts0() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_781_524_800) // 2026-06-15T12:00:00Z
    }

    /// Past the SDP endpoint TTL from [`ts0`], so an endpoint learned at `ts0`
    /// still ANSWERS `sdp_endpoint_provenance` but no longer claims a stream
    /// that starts now. That is the only way a named endpoint and an orphaned
    /// stream coexist, and it is the shape a long-running capture produces.
    fn late() -> chrono::DateTime<chrono::Utc> {
        ts0() + chrono::Duration::seconds(400)
    }

    /// An address in TEST-NET-1, so nothing here names a real host.
    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    /// Record `packets` RTP packets on one stream, first seen at `at`.
    fn rtp(
        ss: &mut StreamStore,
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
        ssrc: u32,
        packets: u16,
        at: chrono::DateTime<chrono::Utc>,
    ) {
        for i in 0..packets {
            let parsed = ParsedPacket {
                frame_bytes: None,
                frame: None,
                timestamp: at,
                src_addr: src.0,
                dst_addr: dst.0,
                src_port: src.1,
                dst_port: dst.1,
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
            let hdr = RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                csrc_count: 0,
                marker: false,
                payload_type: 0,
                sequence: 100 + i,
                timestamp: 160 * u32::from(i + 1),
                ssrc,
                payload_offset: 12,
            };
            ss.process_rtp(&parsed, &hdr, at);
        }
    }

    /// A dialog store holding one INVITE for `call_id`.
    fn dialogs_with(call_id: &str) -> Result<DialogStore, TestError> {
        let raw = crate::test_utils::build_sip_message(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKrelay",
                "From: <sip:alice@example.com>;tag=a1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = crate::sip::parser::parse_sip(
            &raw,
            ts0(),
            ip(10),
            ip(20),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("the fixture INVITE parses: {e:?}"))?;
        let mut ds = DialogStore::new(64, false);
        ds.process_message(msg);
        Ok(ds)
    }

    fn server(ds: DialogStore, ss: StreamStore) -> SipnabMcp {
        SipnabMcp::new(Arc::new(RwLock::new(ds)), Arc::new(RwLock::new(ss)))
    }

    /// The JSON payload of a result, skipping the untrusted-content note.
    fn payload(result: &CallToolResult) -> Result<serde_json::Value, TestError> {
        let note = crate::mcp::shape::untrusted_note();
        let text = result
            .content
            .iter()
            .filter_map(ContentBlock::as_text)
            .map(|t| t.text.clone())
            .find(|t| *t != note)
            .ok_or("a payload block that is not the note")?;
        Ok(serde_json::from_str(&text).map_err(|e| format!("the payload is JSON: {e:?}"))?)
    }

    /// Whether a result carries the note marking relay-supplied text.
    fn carries_the_untrusted_note(result: &CallToolResult) -> bool {
        let note = crate::mcp::shape::untrusted_note();
        result
            .content
            .iter()
            .filter_map(ContentBlock::as_text)
            .any(|t| t.text == note)
    }

    // ── explain_attribution ─────────────────────────────────────────

    /// A Call-ID the store does not hold is refused, by name.
    ///
    /// An empty endpoint list would read as "this call touched no media",
    /// which is a claim about a call nobody has seen.
    #[tokio::test]
    async fn explaining_a_call_the_store_does_not_hold_is_refused_by_name() -> Result<(), TestError>
    {
        let err = server(DialogStore::new(16, false), StreamStore::new(16))
            .explain_attribution(Parameters(ExplainAttributionParams {
                call_id: "absent@example.invalid".to_string(),
            }))
            .await
            .err()
            .ok_or("an unknown call must be refused")?;
        assert_eq!(err.code.0, -32602);
        assert!(
            err.message.contains("absent@example.invalid"),
            "the refusal names what was asked for: {}",
            err.message
        );
        Ok(())
    }

    /// One call touching four endpoints, one of each provenance there is.
    ///
    /// Three streams, and the second is the first one reversed, so it touches
    /// no endpoint the first did not: a row per endpoint, not per stream end,
    /// is what the tool promises.
    ///
    /// - `192.0.2.20:30000` -- a relay's claim, delivered over HEP;
    /// - `192.0.2.10:40000` -- the party's own SDP, seen on the wire;
    /// - `192.0.2.30:30002` -- a relay's claim sipnab ASKED for (no origin);
    /// - `192.0.2.10:40002` -- never recorded at all.
    fn server_with_every_provenance(call_id: &str) -> Result<SipnabMcp, TestError> {
        let mut ss = StreamStore::new(64);
        rtp(&mut ss, (ip(10), 40000), (ip(20), 30000), 0xA, 1, ts0());
        rtp(&mut ss, (ip(20), 30000), (ip(10), 40000), 0xB, 1, ts0());
        rtp(&mut ss, (ip(10), 40002), (ip(30), 30002), 0xC, 1, ts0());
        let relay = crate::relay::RelayImplementation::default();
        ss.link_endpoint_from(
            ip(20),
            30000,
            call_id,
            &[],
            None,
            SdpProvenance::relay_asserted(
                relay,
                crate::relay::ControlDelivery::Encapsulated,
                InputOrigin::Hep,
                ts0(),
            ),
        );
        ss.link_endpoint_from(
            ip(10),
            40000,
            call_id,
            &[],
            None,
            SdpProvenance::observed(InputOrigin::Wire, ts0()),
        );
        ss.link_endpoint_from(
            ip(30),
            30002,
            call_id,
            &[],
            None,
            SdpProvenance::relay_queried(relay, ts0()),
        );
        assert_eq!(
            ss.streams_for(call_id).count(),
            3,
            "the fixture must link all three streams, or the rows below describe \
             a call it did not build"
        );
        Ok(server(dialogs_with(call_id)?, ss))
    }

    /// The row for one endpoint, found by address rather than by position.
    fn row<'a>(
        v: &'a serde_json::Value,
        address: &str,
        port: u16,
    ) -> Result<&'a serde_json::Value, TestError> {
        Ok(v["endpoints"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .find(|r| r["address"] == address && r["port"] == port)
            })
            .ok_or_else(|| format!("no row for {address}:{port} in {v}"))?)
    }

    /// Every endpoint appears once, carrying who asserted it, how it arrived,
    /// when, and what that path is worth.
    ///
    /// The four rows are the whole scale `classify` draws, reached through the
    /// store rather than handed to it: a claim delivered over authenticated HEP,
    /// one sipnab asked for itself, and two that are the parties' own -- one
    /// with a recorded origin and one with none, which must not be promoted to
    /// a relay assertion by the default it falls back to.
    #[tokio::test]
    async fn each_endpoint_of_a_call_reports_its_own_provenance_once() -> Result<(), TestError> {
        let call = "attr@example.invalid";
        let v = payload(
            &server_with_every_provenance(call)?
                .with_hep_auth_mode(crate::cli::HepAuthMode::Hmac)
                .explain_attribution(Parameters(ExplainAttributionParams {
                    call_id: call.to_string(),
                }))
                .await
                .map_err(|e| format!("a held call is explained: {e:?}"))?,
        )?;
        assert_eq!(v["call_id"], call);
        assert_eq!(v["schema_version"], 1);
        assert_eq!(
            v["endpoints"].as_array().map(Vec::len),
            Some(4),
            "three streams over four distinct endpoints is four rows, the \
             reversed stream adding none: {v}"
        );

        let over_hep = row(&v, "192.0.2.20", 30000)?;
        assert_eq!(over_hep["asserted_by"], "media-relay");
        assert_eq!(over_hep["input_origin"], "hep");
        assert_eq!(over_hep["observed_at"], ts0().to_rfc3339());
        assert_eq!(over_hep["delivery_trust"], "hmac-verified");
        assert_eq!(
            over_hep["delivery_note"],
            DeliveryTrust::HmacVerified.explain(),
            "the note is the level's own sentence"
        );

        let signaled = row(&v, "192.0.2.10", 40000)?;
        assert_eq!(signaled["asserted_by"], "signaled");
        assert_eq!(signaled["input_origin"], "wire");
        assert_eq!(signaled["delivery_trust"], "not-relay-asserted");

        let asked = row(&v, "192.0.2.30", 30002)?;
        assert_eq!(asked["asserted_by"], "media-relay");
        assert!(
            asked["input_origin"].is_null(),
            "an answer sipnab asked for arrived over no capture source: {asked}"
        );
        assert_eq!(asked["delivery_trust"], "asked");

        let unrecorded = row(&v, "192.0.2.10", 40002)?;
        assert_eq!(unrecorded["asserted_by"], "signaled");
        assert!(unrecorded["input_origin"].is_null());
        assert!(
            unrecorded["observed_at"].is_null(),
            "nothing recorded when it was learned, so no time is claimed: {unrecorded}"
        );
        assert_eq!(unrecorded["delivery_trust"], "not-relay-asserted");

        assert_eq!(
            v["unauthenticated_endpoints"], 0,
            "under HMAC nothing here rests on the port alone: {v}"
        );
        Ok(())
    }

    /// The same relay claim is worth what the RUN's posture says, and the
    /// unauthenticated count follows it.
    ///
    /// One store, three configurations. The HEP-delivered claim is
    /// `port-gated-only` when no authentication was configured -- the default
    /// must be the weakest reading, never a rounded-up one -- and that is the
    /// row `unauthenticated_endpoints` exists to surface.
    #[tokio::test]
    async fn a_relay_claim_is_worth_what_the_configured_posture_says() -> Result<(), TestError> {
        let call = "attr@example.invalid";
        for (mode, want, unauthenticated) in [
            (None, "port-gated-only", 1),
            (Some(crate::cli::HepAuthMode::Plain), "plain-secret", 0),
            (Some(crate::cli::HepAuthMode::Hmac), "hmac-verified", 0),
        ] {
            let mut s = server_with_every_provenance(call)?;
            if let Some(mode) = mode {
                s = s.with_hep_auth_mode(mode);
            }
            let v = payload(
                &s.explain_attribution(Parameters(ExplainAttributionParams {
                    call_id: call.to_string(),
                }))
                .await
                .map_err(|e| format!("a held call is explained: {e:?}"))?,
            )?;
            assert_eq!(
                row(&v, "192.0.2.20", 30000)?["delivery_trust"],
                want,
                "under {mode:?}"
            );
            assert_eq!(
                v["unauthenticated_endpoints"], unauthenticated,
                "under {mode:?}: {v}"
            );
            assert_eq!(
                row(&v, "192.0.2.30", 30002)?["delivery_trust"],
                "asked",
                "asking is worth the same under every posture, because no \
                 capture path was involved"
            );
        }
        Ok(())
    }

    /// A relay claim sniffed off a capture interface is `port-gated-only`
    /// under every HEP posture, and counts as unauthenticated.
    ///
    /// The posture is the HEP listener's, and a datagram read off an interface
    /// never reached the listener. The run that mixes the two is `-d <iface>
    /// -L <addr> --hep-auth-mode hmac`: a relay mirroring `ng` toward a
    /// collector on that interface is sniffed there, while the listener checks
    /// what is sent to it. That run needs capture privileges no test has, so
    /// the store is filled here the way the pipeline fills it for a sniffed
    /// datagram (`InputOrigin::Wire`, `ControlDelivery::BareDatagram`) and the
    /// tool is asked directly.
    #[tokio::test]
    async fn a_relay_claim_sniffed_off_an_interface_is_port_gated_under_every_posture()
    -> Result<(), TestError> {
        let call = "sniffed@example.invalid";
        for mode in [
            None,
            Some(crate::cli::HepAuthMode::Plain),
            Some(crate::cli::HepAuthMode::Hmac),
        ] {
            let mut ss = StreamStore::new(64);
            rtp(&mut ss, (ip(10), 40000), (ip(20), 30000), 0xA, 1, ts0());
            ss.link_endpoint_from(
                ip(20),
                30000,
                call,
                &[],
                None,
                SdpProvenance::relay_asserted(
                    crate::relay::RelayImplementation::default(),
                    crate::relay::ControlDelivery::BareDatagram,
                    InputOrigin::Wire,
                    ts0(),
                ),
            );
            let mut s = server(dialogs_with(call)?, ss);
            if let Some(mode) = mode {
                s = s.with_hep_auth_mode(mode);
            }
            let v = payload(
                &s.explain_attribution(Parameters(ExplainAttributionParams {
                    call_id: call.to_string(),
                }))
                .await
                .map_err(|e| format!("a held call is explained: {e:?}"))?,
            )?;
            let sniffed = row(&v, "192.0.2.20", 30000)?;
            assert_eq!(
                sniffed["asserted_by"], "media-relay",
                "positive control: {v}"
            );
            assert_eq!(sniffed["input_origin"], "wire", "positive control: {v}");
            assert_eq!(
                sniffed["delivery_trust"], "port-gated-only",
                "under {mode:?}: the HEP listener never saw this datagram: {v}"
            );
            assert_eq!(v["unauthenticated_endpoints"], 1, "under {mode:?}: {v}");
        }
        Ok(())
    }

    // ── reconcile_orphans ───────────────────────────────────────────

    /// Three orphans -- never named, named in SDP, named by a relay, inserted
    /// in that order -- and one stream a dialog holds.
    ///
    /// The relay-named one is named on its DESTINATION side, so a handler that
    /// asked only about the source would miss it.
    fn store_with_three_kinds_of_orphan() -> StreamStore {
        let mut ss = StreamStore::new(128);
        rtp(&mut ss, (ip(50), 41000), (ip(51), 31000), 1, 1, late());

        ss.link_endpoint_from(
            ip(60),
            41002,
            "gone-a@example.invalid",
            &[],
            None,
            SdpProvenance::observed(InputOrigin::Wire, ts0()),
        );
        rtp(&mut ss, (ip(60), 41002), (ip(61), 31002), 2, 1, late());

        ss.link_endpoint_from(
            ip(71),
            31004,
            "gone-b@example.invalid",
            &[],
            None,
            SdpProvenance::relay_asserted(
                crate::relay::RelayImplementation::default(),
                crate::relay::ControlDelivery::BareDatagram,
                InputOrigin::Wire,
                ts0(),
            ),
        );
        rtp(&mut ss, (ip(70), 41004), (ip(71), 31004), 3, 1, late());

        rtp(&mut ss, (ip(80), 41006), (ip(81), 31006), 4, 1, late());
        ss.link_to_dialog(ip(81), 31006, "held@example.invalid");
        assert_eq!(
            ss.orphaned_count(),
            3,
            "the fixture must hold exactly three orphans"
        );
        ss
    }

    async fn orphans(ss: StreamStore, limit: Option<u32>) -> Result<serde_json::Value, TestError> {
        payload(
            &server(DialogStore::new(16, false), ss)
                .reconcile_orphans(Parameters(ReconcileOrphansParams {
                    limit,
                    ..Default::default()
                }))
                .await
                .map_err(|e| format!("reconciliation does not fail: {e:?}"))?,
        )
    }

    /// The orphan row for one SSRC.
    fn orphan(v: &serde_json::Value, ssrc: u32) -> Result<&serde_json::Value, TestError> {
        Ok(v["orphans"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["ssrc"] == ssrc))
            .ok_or_else(|| format!("no orphan row for ssrc {ssrc} in {v}"))?)
    }

    /// An empty capture is an answer, not an error: no orphans, and nobody was
    /// asked about any.
    #[tokio::test]
    async fn a_capture_with_no_streams_has_no_orphans_and_consulted_nobody() -> Result<(), TestError>
    {
        let v = orphans(StreamStore::new(16), None).await?;
        assert_eq!(v["orphans"], serde_json::json!([]));
        assert_eq!(v["total_orphans"], 0);
        assert_eq!(v["truncated"], false);
        assert_eq!(v["relay_was_consulted"], false);
        assert_eq!(v["schema_version"], 1);
        Ok(())
    }

    /// Each orphan carries the reason its own endpoint earns, and the endpoint
    /// that earned it; the stream a dialog holds is not an orphan at all.
    #[tokio::test]
    async fn each_orphan_says_why_it_is_unexplained_and_names_what_named_it()
    -> Result<(), TestError> {
        let v = orphans(store_with_three_kinds_of_orphan(), None).await?;
        assert_eq!(
            v["total_orphans"], 3,
            "the held stream is not an orphan: {v}"
        );
        assert_eq!(v["truncated"], false);
        assert_eq!(v["relay_was_consulted"], true);

        let never = orphan(&v, 1)?;
        assert_eq!(never["reason"], "never-named");
        assert!(never["named_endpoint"].is_null() && never["asserted_by"].is_null());
        assert_eq!(never["note"], OrphanReason::NeverNamed.explain());
        assert_eq!(never["src"], "192.0.2.50:41000");
        assert_eq!(never["dst"], "192.0.2.51:31000");

        let signaled = orphan(&v, 2)?;
        assert_eq!(signaled["reason"], "signaled-but-no-dialog");
        assert_eq!(signaled["named_endpoint"], "192.0.2.60:41002");
        assert_eq!(signaled["asserted_by"], "signaled");

        let relayed = orphan(&v, 3)?;
        assert_eq!(relayed["reason"], "relay-asserted-but-no-dialog");
        assert_eq!(
            relayed["named_endpoint"], "192.0.2.71:31004",
            "the relay named the DESTINATION, and the row must say which end"
        );
        assert_eq!(relayed["asserted_by"], "media-relay");
        assert_eq!(
            relayed["note"],
            OrphanReason::RelayAssertedButNoDialog.explain()
        );
        Ok(())
    }

    /// `relay_was_consulted` is read off EVERY orphan, not the page.
    ///
    /// The relay-named orphan is the last one inserted, so a limit of one
    /// leaves it off the page. Read off the page, the answer would be "nobody
    /// asked" about a capture holding a relay assertion -- turning an absence
    /// of evidence into evidence of absence, which is the reading the field's
    /// own documentation exists to prevent.
    #[tokio::test]
    async fn a_relay_assertion_off_the_page_still_counts_as_consulted() -> Result<(), TestError> {
        let v = orphans(store_with_three_kinds_of_orphan(), Some(1)).await?;
        assert_eq!(v["orphans"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            v["orphans"][0]["reason"], "never-named",
            "the page holds the first orphan, not the relay-named one: {v}"
        );
        assert_eq!(v["total_orphans"], 3, "the total counts past the page");
        assert_eq!(v["truncated"], true);
        assert_eq!(
            v["relay_was_consulted"], true,
            "the relay assertion is off the page and still happened: {v}"
        );
        Ok(())
    }

    /// Orphans that only SDP ever named are not a relay having been asked.
    #[tokio::test]
    async fn orphans_no_relay_named_report_that_no_relay_was_consulted() -> Result<(), TestError> {
        let mut ss = StreamStore::new(16);
        rtp(&mut ss, (ip(50), 41000), (ip(51), 31000), 1, 1, late());
        ss.link_endpoint_from(
            ip(60),
            41002,
            "gone@example.invalid",
            &[],
            None,
            SdpProvenance::observed(InputOrigin::Wire, ts0()),
        );
        rtp(&mut ss, (ip(60), 41002), (ip(61), 31002), 2, 1, late());
        let v = orphans(ss, None).await?;
        assert_eq!(v["total_orphans"], 2);
        assert_eq!(
            v["relay_was_consulted"], false,
            "SDP naming an endpoint is not a relay answering for it: {v}"
        );
        Ok(())
    }

    /// A limit of zero is read as the default, as on every other list tool, and
    /// an omitted limit as fifty.
    ///
    /// Zero rows with `truncated: true` would be a page that can never make
    /// progress; and the default is what an agent that passes nothing gets, so
    /// it is pinned rather than left to whatever `unwrap_or` happens to say.
    #[tokio::test]
    async fn a_zero_limit_and_no_limit_both_return_the_default() -> Result<(), TestError> {
        let zero = orphans(store_with_three_kinds_of_orphan(), Some(0)).await?;
        assert_eq!(zero["orphans"].as_array().map(Vec::len), Some(3), "{zero}");
        assert_eq!(zero["truncated"], false);

        let mut ss = StreamStore::new(128);
        for i in 0..51u16 {
            rtp(
                &mut ss,
                (ip(90), 20000 + i * 2),
                (ip(91), 30000 + i * 2),
                1000 + u32::from(i),
                1,
                late(),
            );
        }
        let v = orphans(ss, None).await?;
        assert_eq!(v["orphans"].as_array().map(Vec::len), Some(50), "{v}");
        assert_eq!(v["total_orphans"], 51);
        assert_eq!(v["truncated"], true);
        Ok(())
    }

    /// `n` orphans, inserted in an order their sort order disagrees with.
    fn store_with_orphans(n: u16) -> StreamStore {
        let mut ss = StreamStore::new(256);
        for i in (0..n).rev() {
            rtp(
                &mut ss,
                (ip(90), 20000 + i * 2),
                (ip(91), 30000 + i * 2),
                0x100 + u32::from(i),
                1,
                late() + chrono::Duration::milliseconds(i64::from(i)),
            );
        }
        ss
    }

    /// One `reconcile_orphans` page on `srv`.
    async fn orphan_page(
        srv: &SipnabMcp,
        limit: Option<u32>,
        cursor: Option<String>,
        budget: Option<u64>,
    ) -> Result<(serde_json::Value, usize), rmcp::ErrorData> {
        let result = srv
            .reconcile_orphans(Parameters(ReconcileOrphansParams {
                limit,
                cursor,
                max_response_bytes: budget,
            }))
            .await?;
        let bytes = result
            .content
            .iter()
            .filter_map(ContentBlock::as_text)
            .map(|t| t.text.len())
            .sum();
        let v =
            payload(&result).map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
        Ok((v, bytes))
    }

    /// Follow `next_cursor` to the end, collecting each row's SSRC.
    async fn sweep_orphans(
        srv: &SipnabMcp,
        limit: Option<u32>,
        budget: Option<u64>,
    ) -> Result<(Vec<u64>, Vec<serde_json::Value>), TestError> {
        let mut ssrcs = Vec::new();
        let mut pages = Vec::new();
        let mut cursor = None;
        for _ in 0..50 {
            let (v, _) = orphan_page(srv, limit, cursor.clone(), budget)
                .await
                .map_err(|e| format!("page: {e:?}"))?;
            for row in v["orphans"].as_array().ok_or("orphans")? {
                ssrcs.push(row["ssrc"].as_u64().ok_or("ssrc")?);
            }
            cursor = v["next_cursor"].as_str().map(str::to_string);
            pages.push(v);
            if cursor.is_none() {
                return Ok((ssrcs, pages));
            }
        }
        Err("the cursor never reached a final page".into())
    }

    /// `reconcile_orphans` pages with a cursor: every orphan exactly once, in
    /// first-packet order, whatever order the store holds them in.
    #[tokio::test]
    async fn reconcile_orphans_pages_through_every_orphan_with_a_cursor() -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), store_with_orphans(5));
        let (ssrcs, pages) = sweep_orphans(&srv, Some(2), None).await?;
        assert_eq!(ssrcs, vec![0x100, 0x101, 0x102, 0x103, 0x104]);
        assert_eq!(pages.len(), 3, "2 + 2 + 1");
        assert_eq!(pages[0]["truncated"], true);
        assert_eq!(pages[0]["truncated_by"], "rows");
        assert_eq!(pages[0]["returned"], 2);
        assert_eq!(pages[2]["truncated"], false);
        assert!(pages[2]["next_cursor"].is_null());
        assert!(pages.iter().all(|p| p["total_orphans"] == 5));
        Ok(())
    }

    /// `limit: 0` means the default page, as on every other list tool, not
    /// one row.
    #[tokio::test]
    async fn reconcile_orphans_limit_zero_means_the_default() -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), store_with_orphans(5));
        let (v, _) = orphan_page(&srv, Some(0), None, None)
            .await
            .map_err(|e| format!("page: {e:?}"))?;
        assert_eq!(v["orphans"].as_array().map(Vec::len), Some(5), "{v}");
        Ok(())
    }

    /// A limit above `--mcp-max-rows` is clamped to it, as on every other
    /// list tool.
    #[tokio::test]
    async fn reconcile_orphans_limit_is_clamped_to_the_row_cap() -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), store_with_orphans(5)).with_row_cap(2);
        let (v, _) = orphan_page(&srv, Some(50), None, None)
            .await
            .map_err(|e| format!("page: {e:?}"))?;
        assert_eq!(v["orphans"].as_array().map(Vec::len), Some(2), "{v}");
        Ok(())
    }

    /// A byte budget cuts at whole rows and the cursor reaches the rest.
    #[tokio::test]
    async fn reconcile_orphans_honors_the_byte_budget() -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), store_with_orphans(6));
        let (_, whole) = orphan_page(&srv, Some(6), None, None)
            .await
            .map_err(|e| format!("page: {e:?}"))?;
        let budget = whole / 2;
        let (ssrcs, pages) = sweep_orphans(&srv, Some(6), Some(budget as u64)).await?;
        assert_eq!(ssrcs, (0x100..0x106).collect::<Vec<u64>>());
        assert_eq!(pages[0]["truncated_by"], "bytes", "{}", pages[0]);
        for p in &pages {
            assert_eq!(
                p["returned"],
                p["orphans"].as_array().map_or(0, Vec::len),
                "{p}"
            );
        }
        let (first, bytes) = orphan_page(&srv, Some(6), None, Some(budget as u64))
            .await
            .map_err(|e| format!("page: {e:?}"))?;
        assert!(
            bytes + crate::mcp::completeness::stamp_growth_bound() <= budget,
            "{bytes} bytes against a {budget}-byte budget: {first}"
        );
        Ok(())
    }

    /// A cursor that is not one is refused rather than read as the start.
    #[tokio::test]
    async fn reconcile_orphans_refuses_a_malformed_cursor() -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), store_with_orphans(2));
        let err = orphan_page(&srv, None, Some("yesterday".into()), None)
            .await
            .err()
            .ok_or("a malformed cursor must be refused")?;
        assert_eq!(err.code.0, -32602, "{err:?}");
        Ok(())
    }

    // ── the transmitting tools, against a relay double ──────────────

    /// A relay that records every question and answers from a script.
    ///
    /// `None` for a verb is a relay that did not answer, which is how a timeout
    /// reaches the handler: as an `Err` from the client. With `unreadable` set,
    /// `None` is instead a reply that arrived and could not be read, typed the
    /// way the control client types one ([`UntrustedReply`]).
    ///
    /// [`UntrustedReply`]: crate::relay::types::UntrustedReply
    #[derive(Default)]
    struct RelayDouble {
        list: Option<ControlReply>,
        query: Option<ControlReply>,
        statistics: Option<ControlReply>,
        call_statistics: Option<ControlReply>,
        unreadable: bool,
        asked: Mutex<Vec<String>>,
    }

    impl RelayDouble {
        fn answer(
            &self,
            question: String,
            reply: &Option<ControlReply>,
        ) -> anyhow::Result<ControlReply> {
            self.asked.lock().push(question);
            reply.clone().ok_or_else(|| {
                if self.unreadable {
                    anyhow::Error::new(crate::relay::types::UntrustedReply {
                        reason: "the reply body could not be decoded".to_string(),
                    })
                } else {
                    anyhow::anyhow!("no reply within 1000 ms")
                }
            })
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().clone()
        }
    }

    impl crate::relay::reconcile::ReadOnlyRelay for RelayDouble {
        fn list(&self, _p: &TransmitPermit, limit: u32) -> anyhow::Result<ControlReply> {
            self.answer(format!("list {limit}"), &self.list)
        }
        fn query(&self, _p: &TransmitPermit, call_id: &str) -> anyhow::Result<ControlReply> {
            self.answer(format!("query {call_id}"), &self.query)
        }
        fn statistics(&self, _p: &TransmitPermit) -> anyhow::Result<ControlReply> {
            self.answer("statistics".to_string(), &self.statistics)
        }
        fn call_statistics(
            &self,
            _p: &TransmitPermit,
            call_id: &str,
        ) -> anyhow::Result<ControlReply> {
            self.answer(format!("call_statistics {call_id}"), &self.call_statistics)
        }
        fn describe(&self) -> String {
            "relay-double at 127.0.0.1:22222".to_string()
        }
    }

    /// The configured relay address. Loopback, and never dialed: the double
    /// answers in its place.
    fn relay_addr() -> Result<SocketAddr, TestError> {
        Ok("127.0.0.1:22222"
            .parse()
            .map_err(|e| format!("a literal address: {e:?}"))?)
    }

    /// `server` permitted to ask `relay`, as a live run would be.
    fn asking(server: SipnabMcp, relay: &Arc<RelayDouble>) -> Result<SipnabMcp, TestError> {
        let permit = TransmitPermit::for_source(&crate::capture::CaptureSource::Live {
            device: "eth0".to_string(),
        })
        .ok_or("a live source grants a permit")?;
        Ok(server.with_relay_query(relay_addr()?, relay.clone(), permit))
    }

    fn empty() -> SipnabMcp {
        server(DialogStore::new(16, false), StreamStore::new(16))
    }

    fn stats(kv: &[(&str, &str)]) -> ControlReply {
        ControlReply::Statistics(
            kv.iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        )
    }

    /// A server with no relay access refuses all three transmitting tools, and
    /// says what each missing piece is called.
    ///
    /// The permit is structural -- a file-backed run cannot build one -- so the
    /// refusal is the only thing an agent on such a run ever sees from these
    /// tools, and it has to name the flags that would change the answer.
    #[tokio::test]
    async fn every_transmitting_tool_refuses_a_server_with_no_relay_access() -> Result<(), TestError>
    {
        let s = empty();
        let refusals = [
            s.query_relay(Parameters(QueryRelayParams::default()))
                .await
                .err()
                .ok_or("query_relay must refuse")?,
            s.relay_stats(Parameters(RelayStatsParams::default()))
                .await
                .err()
                .ok_or("relay_stats must refuse")?,
            s.relay_compare(Parameters(RelayCompareParams {
                call_id: "c@example.invalid".to_string(),
            }))
            .await
            .err()
            .ok_or("relay_compare must refuse")?,
        ];
        for err in refusals {
            assert_eq!(err.code.0, -32602, "{}", err.message);
            assert!(
                err.message.contains("--mcp-allow-relay-query")
                    && err.message.contains(crate::cli::RELAY_CONTROL_FLAG),
                "the refusal must name both flags: {}",
                err.message
            );
        }
        Ok(())
    }

    /// Without a Call-ID, `query_relay` enumerates, at the relay's default cap.
    /// `server_capabilities` reports the relay opt-in as on exactly when the
    /// relay tools can transmit.
    #[tokio::test]
    async fn capabilities_report_the_relay_opt_in() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble::default());
        for (server, want) in [(empty(), false), (asking(empty(), &relay)?, true)] {
            let result = server
                .server_capabilities()
                .await
                .map_err(|e| format!("capabilities answered: {e:?}"))?;
            let v = payload(&result)?;
            assert_eq!(v["runtime"]["mcp_allow_relay_query"], want, "{v}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn querying_without_a_call_id_lists_at_the_default_cap() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            list: Some(ControlReply::Calls(Enumeration {
                call_ids: vec!["c1@example.invalid".to_string()],
                truncated: true,
            })),
            ..Default::default()
        });
        let result = asking(empty(), &relay)?
            .query_relay(Parameters(QueryRelayParams::default()))
            .await
            .map_err(|e| format!("the relay answered: {e:?}"))?;
        assert_eq!(
            relay.asked(),
            vec![format!(
                "list {}",
                crate::relay::reconcile::DEFAULT_LIST_LIMIT
            )]
        );
        let v = payload(&result)?;
        assert_eq!(v["asked"], "list");
        assert_eq!(v["outcome"], "calls");
        assert_eq!(v["call_ids"], serde_json::json!(["c1@example.invalid"]));
        assert_eq!(v["truncated"], true);
        assert_eq!(
            v["relay_address"],
            relay_addr()?.to_string(),
            "the answer names the configured relay as its source"
        );
        assert_eq!(v["delivery_trust"], "asked");
        assert!(
            carries_the_untrusted_note(&result),
            "Call-IDs are the relay's text, and are marked as such"
        );
        Ok(())
    }

    // ── engine selection: the engine a call's SDP names ─────────────

    /// The moved call, last seen on the engine at 40000-49999, and a call
    /// whose SDP no row claims.
    fn engines_store() -> Result<DialogStore, TestError> {
        let mut store = crate::relay::engines::store_with_call(
            "m-1@example.invalid",
            &[
                (true, "203.0.113.5", 30010),
                (false, "203.0.113.5", 30012),
                (true, "203.0.113.5", 40010),
                (false, "203.0.113.5", 40012),
            ],
        )?;
        let other = crate::relay::engines::store_with_call(
            "x-1@example.invalid",
            &[(true, "203.0.113.9", 50000), (false, "203.0.113.9", 50002)],
        )?;
        for d in other.iter() {
            for m in &d.messages {
                store.process_message(m.clone());
            }
        }
        Ok(store)
    }

    /// A server over [`engines_store`] whose default engine (192.0.2.5) is
    /// `a` and whose NAT map reaches `b` at 192.0.2.6.
    fn routed(a: &Arc<RelayDouble>, b: &Arc<RelayDouble>) -> Result<SipnabMcp, TestError> {
        use crate::relay::engines::{Connect, EngineMap, EngineRouting, EngineRow, EngineRule};
        let rows = vec![
            "203.0.113.5 30000-39999 192.0.2.5:2223".parse::<EngineRow>()?,
            "203.0.113.5 40000-49999 192.0.2.6:2223".parse::<EngineRow>()?,
        ];
        let b = Arc::clone(b);
        let connect: Connect = Arc::new(move |_| {
            Arc::clone(&b) as Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>
        });
        let permit = TransmitPermit::for_source(&crate::capture::CaptureSource::Live {
            device: "eth0".to_string(),
        })
        .ok_or("a live source grants a permit")?;
        Ok(server(engines_store()?, StreamStore::new(16))
            .with_relay_query("192.0.2.5:2223".parse()?, a.clone(), permit)
            .with_engine_routing(Some(Arc::new(EngineRouting::new(
                EngineRule::Map(EngineMap::new(rows)?),
                "192.0.2.5:2223".parse()?,
                false,
                connect,
            )))))
    }

    /// `relay_stats` without a call, over three dead engines and a live
    /// one, costs one timeout, and each engine's answer is in its configured
    /// place.
    #[tokio::test]
    async fn relay_stats_with_dead_engines_costs_one_timeout() -> Result<(), TestError> {
        use crate::test_engines::{
            FakeEngine, TIMEOUT, all_answered, client, routing, waited_a_timeout,
        };
        async fn stats(
            fakes: &[FakeEngine],
        ) -> Result<(serde_json::Value, std::time::Duration), TestError> {
            let r = routing(&fakes.iter().collect::<Vec<_>>(), TIMEOUT)?;
            let permit = TransmitPermit::for_source(&crate::capture::CaptureSource::Live {
                device: "eth0".to_string(),
            })
            .ok_or("a live source grants a permit")?;
            let s = server(engines_store()?, StreamStore::new(16))
                .with_relay_query(
                    r.default_engine(),
                    client(r.default_engine(), TIMEOUT),
                    permit,
                )
                .with_engine_routing(Some(Arc::new(r)));
            let started = std::time::Instant::now();
            let v = payload(
                &s.relay_stats(Parameters(RelayStatsParams::default()))
                    .await
                    .map_err(|e| format!("answered: {e:?}"))?,
            )?;
            Ok((v, started.elapsed()))
        }
        // Asked at once, not in turn: three engines that answer only when
        // all three hold a request. No wall time is read for it.
        let asked = FakeEngine::together_beside_a_live_one(4, 0)?;
        let (v, _) = stats(&asked).await?;
        assert!(
            all_answered(&asked),
            "the engines were asked one after another: {v}"
        );
        let fakes = [
            FakeEngine::live()?,
            FakeEngine::dead()?,
            FakeEngine::dead()?,
            FakeEngine::dead()?,
        ];
        let (v, took) = stats(&fakes).await?;
        assert!(
            waited_a_timeout(took),
            "the dead engines were waited for: {took:?}: {v}"
        );
        let got: Vec<(String, String)> = v["engines"]
            .as_array()
            .ok_or(format!("engines: {v}"))?
            .iter()
            .map(|e| {
                (
                    e["relay_address"].as_str().unwrap_or_default().to_owned(),
                    e["outcome"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        let want: Vec<(String, String)> = fakes
            .iter()
            .zip(["ok", "unreachable", "unreachable", "unreachable"])
            .map(|(f, o)| (f.addr.to_string(), o.to_owned()))
            .collect();
        assert_eq!(got, want, "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn a_call_question_goes_to_the_engine_its_sdp_names() -> Result<(), TestError> {
        let a = Arc::new(RelayDouble::default());
        let b = Arc::new(RelayDouble {
            query: Some(ControlReply::Call(crate::relay::types::CallView {
                incarnation: None,
                call_id: "m-1@example.invalid".to_string(),
                tags: Vec::new(),
            })),
            call_statistics: Some(stats(&[("totals.RTP.packets", "5")])),
            ..Default::default()
        });
        let s = routed(&a, &b)?;
        let v = payload(
            &s.query_relay(Parameters(QueryRelayParams {
                call_id: Some("m-1@example.invalid".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "call", "{v}");
        assert_eq!(v["relay_address"], "192.0.2.6:2223", "{v}");
        assert!(
            v["engine"]
                .as_str()
                .is_some_and(|e| e.contains("40000-49999")),
            "{v}"
        );
        let v = payload(
            &s.relay_stats(Parameters(RelayStatsParams {
                call_id: Some("m-1@example.invalid".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["relay_address"], "192.0.2.6:2223", "{v}");
        let _ = s
            .relay_compare(Parameters(RelayCompareParams {
                call_id: "m-1@example.invalid".to_string(),
            }))
            .await;
        assert!(
            a.asked().is_empty(),
            "the default engine was not asked: {:?}",
            a.asked()
        );
        assert_eq!(
            b.asked(),
            [
                "query m-1@example.invalid",
                "call_statistics m-1@example.invalid",
                "call_statistics m-1@example.invalid"
            ],
            "a call question goes to the engine its sdp names"
        );
        Ok(())
    }

    /// A call this server has seen nothing for is asked of the engine whose
    /// list names it: one `list` per engine, then the question.
    #[tokio::test]
    async fn an_unseen_call_goes_to_the_engine_whose_list_names_it() -> Result<(), TestError> {
        let calls = |ids: &[&str]| {
            Some(ControlReply::Calls(Enumeration {
                call_ids: ids.iter().map(|c| (*c).to_string()).collect(),
                truncated: false,
            }))
        };
        let a = Arc::new(RelayDouble {
            list: calls(&[]),
            ..Default::default()
        });
        let b = Arc::new(RelayDouble {
            list: calls(&["u-1@example.invalid"]),
            call_statistics: Some(stats(&[("totals.RTP.packets", "5")])),
            ..Default::default()
        });
        let s = routed(&a, &b)?;
        let v = payload(
            &s.relay_stats(Parameters(RelayStatsParams {
                call_id: Some("u-1@example.invalid".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["relay_address"], "192.0.2.6:2223", "{v}");
        assert_eq!(
            v["engine"], "sipnab has seen no SDP for this call; this engine's list names it",
            "{v}"
        );
        let limit = crate::relay::reconcile::DEFAULT_LIST_LIMIT;
        assert_eq!(
            a.asked(),
            [format!("list {limit}")],
            "the default: one list"
        );
        assert_eq!(
            b.asked(),
            [
                format!("list {limit}"),
                "call_statistics u-1@example.invalid".to_string()
            ],
            "the engine whose list names it: one list, then the question"
        );
        Ok(())
    }

    /// `relay_stats` without a `call_id` asks every listed engine: the top
    /// level is the default engine's answer and `engines` holds each one's.
    #[tokio::test]
    async fn relay_stats_without_a_call_asks_every_engine() -> Result<(), TestError> {
        let a = Arc::new(RelayDouble {
            statistics: Some(stats(&[("sessions", "1")])),
            ..Default::default()
        });
        let b = Arc::new(RelayDouble::default());
        let s = routed(&a, &b)?;
        let v = payload(
            &s.relay_stats(Parameters(RelayStatsParams::default()))
                .await
                .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["relay_address"], "192.0.2.5:2223", "{v}");
        assert_eq!(v["outcome"], "ok", "{v}");
        let engines = v["engines"].as_array().ok_or(format!("engines: {v}"))?;
        assert_eq!(
            engines
                .iter()
                .map(|e| (e["relay_address"].clone(), e["outcome"].clone()))
                .collect::<Vec<_>>(),
            vec![
                (serde_json::json!("192.0.2.5:2223"), serde_json::json!("ok")),
                (
                    serde_json::json!("192.0.2.6:2223"),
                    serde_json::json!("unreachable")
                ),
            ],
            "each engine's own answer: {v}"
        );
        assert_eq!(a.asked(), ["statistics"], "the default, once");
        assert_eq!(b.asked(), ["statistics"], "the other engine, once");
        Ok(())
    }

    #[tokio::test]
    async fn a_call_with_no_map_row_is_asked_of_no_engine() -> Result<(), TestError> {
        let a = Arc::new(RelayDouble::default());
        let b = Arc::new(RelayDouble::default());
        let s = routed(&a, &b)?;
        let v = payload(
            &s.query_relay(Parameters(QueryRelayParams {
                call_id: Some("x-1@example.invalid".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "not_configured", "{v}");
        assert!(v.to_string().contains("engine unknown (no map row)"), "{v}");
        let v = payload(
            &s.relay_stats(Parameters(RelayStatsParams {
                call_id: Some("x-1@example.invalid".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "not_configured", "{v}");
        let v = payload(
            &s.relay_compare(Parameters(RelayCompareParams {
                call_id: "x-1@example.invalid".to_string(),
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "not_configured", "{v}");
        assert!(
            a.asked().is_empty() && b.asked().is_empty(),
            "a call with no map row is asked of no engine"
        );
        Ok(())
    }

    #[tokio::test]
    async fn listing_and_sessions_ask_every_engine() -> Result<(), TestError> {
        let held = |ids: &[&str]| {
            ControlReply::Calls(Enumeration {
                call_ids: ids.iter().map(|c| (*c).to_string()).collect(),
                truncated: false,
            })
        };
        let a = Arc::new(RelayDouble {
            list: Some(held(&["m-1@example.invalid"])),
            ..Default::default()
        });
        let b = Arc::new(RelayDouble {
            list: Some(held(&["m-1@example.invalid", "b-1@example.invalid"])),
            query: Some(ControlReply::Call(crate::relay::types::CallView {
                incarnation: None,
                call_id: "m-1@example.invalid".to_string(),
                tags: Vec::new(),
            })),
            ..Default::default()
        });
        let s = routed(&a, &b)?;
        let v = payload(
            &s.query_relay(Parameters(QueryRelayParams::default()))
                .await
                .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "calls", "{v}");
        assert_eq!(
            v["call_ids"],
            serde_json::json!(["b-1@example.invalid", "m-1@example.invalid"]),
            "listing and sessions ask every engine"
        );
        assert_eq!(
            v["held_by_several_engines"],
            serde_json::json!(["m-1@example.invalid"]),
            "listing and sessions ask every engine"
        );
        assert_eq!(v["engines"].as_array().map(Vec::len), Some(2), "{v}");
        let v = payload(
            &s.query_relay(Parameters(QueryRelayParams {
                sessions: Some(true),
                call_id: Some("m-1@example.invalid".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(
            v["sessions"]["calls"][0]["engine"]["chosen_by"], "map_row",
            "{v}"
        );
        Ok(())
    }

    /// A server whose dialog store saw `one-way@example.invalid` answered,
    /// asking a relay that holds it with the callee's media never arriving.
    fn one_way_server() -> Result<(SipnabMcp, Arc<RelayDouble>), TestError> {
        let id = "one-way@example.invalid";
        let relay = Arc::new(RelayDouble {
            list: Some(ControlReply::Calls(Enumeration {
                call_ids: vec![id.to_string()],
                truncated: false,
            })),
            query: Some(ControlReply::Call(
                crate::output::query::relay_join::fixtures::one_way(id),
            )),
            ..Default::default()
        });
        let dialogs = crate::output::query::relay_join::fixtures::answered_dialogs(&[id])?;
        Ok((
            asking(server(dialogs, StreamStore::new(16)), &relay)?,
            relay,
        ))
    }

    /// `problems_only` answers with the silent direction alone, named as the
    /// callee, its SIP user fenced as every MCP dialog answer fences it.
    #[tokio::test]
    async fn problems_only_names_the_silent_party_and_fences_its_user() -> Result<(), TestError> {
        let (s, _) = one_way_server()?;
        let v = payload(
            &s.query_relay(Parameters(QueryRelayParams {
                sessions: Some(true),
                scan: Some(true),
                problems_only: Some(true),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        let d = &v["sessions"]["calls"][0]["directions"];
        assert_eq!(d.as_array().map(Vec::len), Some(1), "{v}");
        assert_eq!(d[0]["party"], "callee", "{v}");
        assert_eq!(d[0]["verdict"], "never_received", "{v}");
        let user = d[0]["user"].as_str().ok_or("a user")?;
        assert!(user.contains("bob") && user != "bob", "fenced: {user}");
        assert_eq!(
            v["sessions"]["filter"]["verdicts"],
            serde_json::json!(["never_received", "stalled"]),
            "{v}"
        );
        assert!(
            v["sessions"]["calls"][0]["tags"]
                .as_array()
                .is_some_and(Vec::is_empty),
            "the compact answer carries no sockets: {v}"
        );
        Ok(())
    }

    /// `verdict` keeps the directions it names, here the caller's flowing
    /// one.
    #[tokio::test]
    async fn a_verdict_keeps_the_directions_it_names() -> Result<(), TestError> {
        let (s, _) = one_way_server()?;
        let v = payload(
            &s.query_relay(Parameters(QueryRelayParams {
                sessions: Some(true),
                verdict: Some("flowing".to_string()),
                call_id: Some("one-way@example.invalid".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        let d = &v["sessions"]["calls"][0]["directions"];
        assert_eq!(d.as_array().map(Vec::len), Some(1), "{v}");
        assert_eq!(d[0]["party"], "caller", "{v}");
        Ok(())
    }

    /// An unknown verdict word is `invalid_params` naming the accepted
    /// words, and nothing is sent.
    #[tokio::test]
    async fn an_unknown_verdict_is_refused_before_anything_is_sent() -> Result<(), TestError> {
        let (s, relay) = one_way_server()?;
        let e = s
            .query_relay(Parameters(QueryRelayParams {
                sessions: Some(true),
                verdict: Some("silent".to_string()),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("refused")?;
        assert_eq!(e.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{e:?}");
        assert!(e.message.contains("never_received"), "{e:?}");
        assert!(relay.asked().is_empty(), "{:?}", relay.asked());
        Ok(())
    }

    /// An answer carries its `snapshot_id`; an ask naming it gets
    /// `changes`, and one naming an id never given gets `cursor_expired`.
    #[tokio::test]
    async fn changed_since_compares_with_the_named_answer() -> Result<(), TestError> {
        let (s, _) = one_way_server()?;
        let ask = |since: Option<String>| QueryRelayParams {
            sessions: Some(true),
            scan: Some(true),
            changed_since: since,
            ..Default::default()
        };
        let first = payload(
            &s.query_relay(Parameters(ask(None)))
                .await
                .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        let id = first["sessions"]["snapshot_id"]
            .as_str()
            .ok_or("an id")?
            .to_string();
        let second = payload(
            &s.query_relay(Parameters(ask(Some(id.clone()))))
                .await
                .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        let c = &second["sessions"]["changes"];
        assert_eq!(c["outcome"], "ok", "{second}");
        assert_eq!(c["since"], id.as_str(), "{second}");
        assert_eq!(
            c["verdicts"],
            serde_json::json!([]),
            "nothing changed: {second}"
        );
        Ok(())
    }

    /// What one sessions scan answered, as text: the payload, or the error
    /// message when it was refused.
    async fn scan_text(s: &SipnabMcp) -> Result<String, TestError> {
        Ok(
            match s
                .query_relay(Parameters(QueryRelayParams {
                    sessions: Some(true),
                    scan: Some(true),
                    ..Default::default()
                }))
                .await
            {
                Ok(r) => payload(&r)?.to_string(),
                Err(e) => e.message.to_string(),
            },
        )
    }

    /// An agent scanning in a loop sends the engine its burst and no more:
    /// a list and a query per scan, 33 scans, then the answer says the
    /// budget is spent.
    #[tokio::test]
    async fn an_agent_scanning_in_a_loop_sends_at_most_the_burst() -> Result<(), TestError> {
        let (s, relay) = one_way_server()?;
        for _ in 0..33 {
            let text = scan_text(&s).await?;
            assert!(!text.contains("ask budget spent"), "{text}");
        }
        let text = scan_text(&s).await?;
        assert!(text.contains("ask budget spent; next in "), "{text}");
        for _ in 0..10 {
            let _ = scan_text(&s).await?;
        }
        assert_eq!(
            relay.asked().len(),
            usize::try_from(crate::relay::ask_budget::ASK_BURST)?,
            "the burst, and nothing after it"
        );
        Ok(())
    }

    /// Every agent spends the same budget: a second session cannot start a
    /// fresh one.
    #[tokio::test]
    async fn a_second_agent_shares_the_engine_s_budget() -> Result<(), TestError> {
        let (s, relay) = one_way_server()?;
        let other = s.clone();
        for _ in 0..33 {
            let _ = scan_text(&s).await?;
        }
        let text = scan_text(&other).await?;
        assert!(text.contains("ask budget spent"), "{text}");
        assert_eq!(relay.asked().len(), 66, "{:?}", relay.asked());
        Ok(())
    }

    /// A cursor no answer was given under is `cursor_expired`, a success.
    #[tokio::test]
    async fn an_unknown_cursor_is_cursor_expired() -> Result<(), TestError> {
        let (s, _) = one_way_server()?;
        let v = payload(
            &s.query_relay(Parameters(QueryRelayParams {
                sessions: Some(true),
                changed_since: Some("feedfacefeedface".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?,
        )?;
        assert_eq!(v["sessions"]["changes"]["outcome"], "cursor_expired", "{v}");
        Ok(())
    }

    /// `max_calls` reaches the relay as its own `list` argument.
    #[tokio::test]
    async fn max_calls_is_passed_to_the_relay_unchanged() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            list: Some(ControlReply::Calls(Enumeration {
                call_ids: Vec::new(),
                truncated: false,
            })),
            ..Default::default()
        });
        asking(empty(), &relay)?
            .query_relay(Parameters(QueryRelayParams {
                call_id: None,
                max_calls: Some(7),
                ..QueryRelayParams::default()
            }))
            .await
            .map_err(|e| format!("the relay answered: {e:?}"))?;
        assert_eq!(relay.asked(), vec!["list 7".to_string()]);
        Ok(())
    }

    /// A relay double that lists `held` Call-IDs, whatever the limit.
    fn listing(held: usize) -> Arc<RelayDouble> {
        Arc::new(RelayDouble {
            list: Some(ControlReply::Calls(Enumeration {
                call_ids: (0..held)
                    .map(|n| format!("held-{n:04}@example.invalid"))
                    .collect(),
                truncated: false,
            })),
            ..Default::default()
        })
    }

    /// Ask `query_relay` with `params` of a server whose operator set
    /// `--relay-holdings-max` to `holdings_max`.
    async fn ask_relay(
        relay: &Arc<RelayDouble>,
        holdings_max: Option<u32>,
        params: QueryRelayParams,
    ) -> Result<Result<CallToolResult, rmcp::ErrorData>, TestError> {
        Ok(asking(empty(), relay)?
            .with_relay_holdings_max(holdings_max)
            .query_relay(Parameters(params))
            .await)
    }

    /// The `list` limits and the number of queries a relay double was asked.
    fn lists_and_queries(relay: &RelayDouble) -> (Vec<String>, usize) {
        let asked = relay.asked();
        let lists = asked
            .iter()
            .filter(|a| a.starts_with("list"))
            .cloned()
            .collect();
        let queries = asked.iter().filter(|a| a.starts_with("query")).count();
        (lists, queries)
    }

    /// A sessions scan with no `max_calls` takes the operator's
    /// `--relay-holdings-max`.
    #[tokio::test]
    async fn a_sessions_scan_takes_the_operators_default() -> Result<(), TestError> {
        let relay = listing(10);
        let params = QueryRelayParams {
            sessions: Some(true),
            scan: Some(true),
            ..QueryRelayParams::default()
        };
        let answer = ask_relay(&relay, Some(5), params)
            .await?
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            lists_and_queries(&relay),
            (vec!["list 5".to_string()], 5),
            "A sessions scan with no `max_calls` takes the operator's `--relay-holdings-max`"
        );
        assert_eq!(
            payload(&answer)?["sessions"]["cap"],
            5,
            "A sessions scan with no `max_calls` takes the operator's `--relay-holdings-max`"
        );
        Ok(())
    }

    /// A sessions scan with no `max_calls` and no flag takes 32.
    #[tokio::test]
    async fn a_sessions_scan_without_either_takes_32() -> Result<(), TestError> {
        let relay = listing(40);
        let params = QueryRelayParams {
            sessions: Some(true),
            scan: Some(true),
            ..QueryRelayParams::default()
        };
        ask_relay(&relay, None, params)
            .await?
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            lists_and_queries(&relay),
            (vec!["list 32".to_string()], 32),
            "A sessions scan with no `max_calls` and no flag takes 32"
        );
        Ok(())
    }

    /// An agent's `max_calls` applies over the operator's default, up to the
    /// ceiling, and is not a clamp.
    #[tokio::test]
    async fn an_agents_max_calls_applies_over_the_default() -> Result<(), TestError> {
        let relay = listing(3);
        let params = QueryRelayParams {
            sessions: Some(true),
            scan: Some(true),
            max_calls: Some(500),
            ..QueryRelayParams::default()
        };
        let answer = ask_relay(&relay, Some(5), params)
            .await?
            .map_err(|e| format!("{e:?}"))?;
        let v = payload(&answer)?;
        assert_eq!(
            lists_and_queries(&relay),
            (vec!["list 500".to_string()], 3),
            "An agent's `max_calls` applies over the operator's default, up to the ceiling, and is not a clamp"
        );
        assert!(v["sessions"].get("cap_clamped").is_none(), "{v}");
        Ok(())
    }

    /// A sessions `max_calls` above the ceiling is clamped to 1024, not
    /// refused, and the answer says so.
    #[tokio::test]
    async fn a_sessions_max_calls_above_the_ceiling_is_clamped_and_says_so() -> Result<(), TestError>
    {
        let relay = listing(1100);
        let params = QueryRelayParams {
            sessions: Some(true),
            scan: Some(true),
            max_calls: Some(100_000),
            ..QueryRelayParams::default()
        };
        let answer = ask_relay(&relay, None, params)
            .await?
            .map_err(|e| format!("{e:?}"))?;
        let v = payload(&answer)?;
        assert_eq!(
            lists_and_queries(&relay),
            (vec!["list 1024".to_string()], 65),
            "one list for 1024, and the queries the engine's ask budget covers"
        );
        assert_eq!(v["sessions"]["cap"], 1024, "{v}");
        assert_eq!(
            v["sessions"]["cap_clamped"],
            serde_json::json!({ "requested": 100_000, "ceiling": 1024 }),
            "A sessions `max_calls` above the ceiling is clamped to 1024, not refused, and the answer says so"
        );
        Ok(())
    }

    /// `max_calls` of exactly 1024 is not a clamp.
    #[tokio::test]
    async fn a_sessions_max_calls_at_the_ceiling_is_not_a_clamp() -> Result<(), TestError> {
        let relay = listing(2);
        let params = QueryRelayParams {
            sessions: Some(true),
            max_calls: Some(1024),
            ..QueryRelayParams::default()
        };
        let answer = ask_relay(&relay, None, params)
            .await?
            .map_err(|e| format!("{e:?}"))?;
        let v = payload(&answer)?;
        assert_eq!(
            lists_and_queries(&relay).0,
            vec!["list 1024".to_string()],
            "`max_calls` of exactly 1024 is not a clamp"
        );
        assert!(v["sessions"].get("cap_clamped").is_none(), "{v}");
        Ok(())
    }

    /// A relay holding one call whose one RTP socket always reports the same
    /// counters.
    fn one_call_relay() -> Arc<RelayDouble> {
        Arc::new(RelayDouble {
            list: Some(ControlReply::Calls(Enumeration {
                call_ids: vec!["c-1@example.invalid".to_string()],
                truncated: false,
            })),
            query: Some(ControlReply::Call(
                crate::output::query::relay_sessions::one_rtp_socket_call(
                    "c-1@example.invalid",
                    1000,
                    172_000,
                ),
            )),
            ..Default::default()
        })
    }

    fn sessions_of_c1() -> QueryRelayParams {
        QueryRelayParams {
            sessions: Some(true),
            call_id: Some("c-1@example.invalid".to_string()),
            ..QueryRelayParams::default()
        }
    }

    /// The second sessions ask of one server reports the rate since the
    /// first, on the relay tier, and says the capture holds nothing.
    #[tokio::test]
    async fn success_a_second_sessions_ask_reports_the_rate_since_the_first()
    -> Result<(), TestError> {
        let relay = one_call_relay();
        let server = asking(empty(), &relay)?;
        let first = server
            .query_relay(Parameters(sessions_of_c1()))
            .await
            .map_err(|e| format!("{e:?}"))?;
        let socket = &payload(&first)?["sessions"]["calls"][0]["tags"][0]["sockets"][0];
        assert_eq!(socket["ingress_rate"]["state"], "no_rate_yet", "{socket}");
        assert_eq!(
            socket["captured_rate"]["state"], "not_captured",
            "the server's capture holds no stream: {socket}"
        );
        let second = server
            .query_relay(Parameters(sessions_of_c1()))
            .await
            .map_err(|e| format!("{e:?}"))?;
        let socket = &payload(&second)?["sessions"]["calls"][0]["tags"][0]["sockets"][0];
        assert_eq!(socket["ingress_rate"]["state"], "rate", "{socket}");
        assert_eq!(socket["ingress_rate"]["packets_per_s"], 0.0, "{socket}");
        assert_eq!(
            socket["ingress_rate"]["byte_basis"], "udp_payload",
            "{socket}"
        );
        Ok(())
    }

    /// A server whose capture holds the call's stream to the socket samples
    /// the capture tier: the first answer reads `no_rate_yet` there, not
    /// `not_captured`.
    #[tokio::test]
    async fn success_the_capture_tier_reads_the_servers_stream_store() -> Result<(), TestError> {
        let relay = one_call_relay();
        let mut ss = StreamStore::new(16);
        crate::output::query::relay_capture::add_stream_to_relay_socket(
            &mut ss,
            7,
            "198.51.100.5:4000",
            "c-1@example.invalid",
        )?;
        let server = asking(server(DialogStore::new(16, false), ss), &relay)?;
        let answer = server
            .query_relay(Parameters(sessions_of_c1()))
            .await
            .map_err(|e| format!("{e:?}"))?;
        let socket = &payload(&answer)?["sessions"]["calls"][0]["tags"][0]["sockets"][0];
        assert_eq!(
            socket["captured_rate"]["state"], "no_rate_yet",
            "the capture holds the stream: {socket}"
        );
        Ok(())
    }

    /// Two servers keep two memories: one agent's ask never gives another
    /// server a previous sample.
    #[tokio::test]
    async fn failure_a_fresh_server_has_no_rate_yet() -> Result<(), TestError> {
        let relay = one_call_relay();
        let one = asking(empty(), &relay)?;
        one.query_relay(Parameters(sessions_of_c1()))
            .await
            .map_err(|e| format!("{e:?}"))?;
        let other = asking(empty(), &relay)?;
        let answer = other
            .query_relay(Parameters(sessions_of_c1()))
            .await
            .map_err(|e| format!("{e:?}"))?;
        let socket = &payload(&answer)?["sessions"]["calls"][0]["tags"][0]["sockets"][0];
        assert_eq!(socket["ingress_rate"]["state"], "no_rate_yet", "{socket}");
        Ok(())
    }

    /// A sessions `max_calls` of 0 is refused before anything is sent.
    #[tokio::test]
    async fn a_sessions_max_calls_of_zero_is_refused_unsent() -> Result<(), TestError> {
        let relay = listing(3);
        let params = QueryRelayParams {
            sessions: Some(true),
            scan: Some(true),
            max_calls: Some(0),
            ..QueryRelayParams::default()
        };
        let err = ask_relay(&relay, None, params)
            .await?
            .err()
            .ok_or("max_calls 0 must be refused")?;
        assert_eq!(err.code.0, -32602, "{err:?}");
        assert!(err.message.contains("at least 1"), "{err:?}");
        assert_eq!(
            err.data.as_ref().and_then(|d| d.get("param")),
            Some(&serde_json::json!("max_calls")),
            "{err:?}"
        );
        assert!(
            relay.asked().is_empty(),
            "nothing was sent: {:?}",
            relay.asked()
        );
        Ok(())
    }

    /// The selected call counts inside the cap: `max_calls` 2 with a selected
    /// call queries it and one other.
    #[tokio::test]
    async fn the_selected_call_counts_inside_the_cap() -> Result<(), TestError> {
        let relay = listing(6);
        let params = QueryRelayParams {
            sessions: Some(true),
            scan: Some(true),
            call_id: Some("held-0003@example.invalid".to_string()),
            max_calls: Some(2),
            ..QueryRelayParams::default()
        };
        ask_relay(&relay, None, params)
            .await?
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            lists_and_queries(&relay),
            (vec!["list 2".to_string()], 2),
            "The selected call counts inside the cap: `max_calls` 2 with a selected call queries it and one other"
        );
        Ok(())
    }

    /// A listing with no `max_calls` takes the operator's default.
    #[tokio::test]
    async fn a_listing_takes_the_operators_default() -> Result<(), TestError> {
        let relay = listing(1);
        ask_relay(&relay, Some(9), QueryRelayParams::default())
            .await?
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            relay.asked(),
            vec!["list 9".to_string()],
            "A listing with no `max_calls` takes the operator's default"
        );
        Ok(())
    }

    /// A listing `max_calls` above the ceiling asks for 1024 and says so.
    #[tokio::test]
    async fn a_listing_above_the_ceiling_is_clamped_and_says_so() -> Result<(), TestError> {
        let relay = listing(1);
        let params = QueryRelayParams {
            max_calls: Some(5000),
            ..QueryRelayParams::default()
        };
        let answer = ask_relay(&relay, None, params)
            .await?
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            relay.asked(),
            vec!["list 1024".to_string()],
            "A listing `max_calls` above the ceiling asks for 1024 and says so"
        );
        assert_eq!(
            payload(&answer)?["cap_clamped"],
            serde_json::json!({ "requested": 5000, "ceiling": 1024 }),
            "A listing `max_calls` above the ceiling asks for 1024 and says so"
        );
        Ok(())
    }

    /// A listing `max_calls` of 0 is refused before anything is sent.
    #[tokio::test]
    async fn a_listing_max_calls_of_zero_is_refused_unsent() -> Result<(), TestError> {
        let relay = listing(1);
        let params = QueryRelayParams {
            max_calls: Some(0),
            ..QueryRelayParams::default()
        };
        let err = ask_relay(&relay, None, params)
            .await?
            .err()
            .ok_or("max_calls 0 must be refused")?;
        assert_eq!(err.code.0, -32602, "{err:?}");
        assert!(relay.asked().is_empty(), "nothing was sent");
        Ok(())
    }

    /// A query about one call does not take `max_calls`, so 0 there is not a
    /// refusal: nothing it bounds is asked.
    #[tokio::test]
    async fn a_query_ignores_max_calls_even_zero() -> Result<(), TestError> {
        let relay = listing(1);
        let params = QueryRelayParams {
            call_id: Some("c1@example.invalid".to_string()),
            max_calls: Some(0),
            ..QueryRelayParams::default()
        };
        let _ = ask_relay(&relay, None, params).await?;
        assert_eq!(
            relay.asked(),
            vec!["query c1@example.invalid".to_string()],
            "A query about one call does not take `max_calls`, so 0 there is not a refusal: nothing it bounds is asked"
        );
        Ok(())
    }

    /// With a Call-ID, `query_relay` asks about that call and nothing else.
    #[tokio::test]
    async fn querying_with_a_call_id_asks_about_that_call() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            query: Some(ControlReply::Call(CallView {
                incarnation: None,
                call_id: "c1@example.invalid".to_string(),
                tags: vec![RelayTag {
                    tag: "from-tag-a".to_string(),
                    in_dialogue_with: vec!["to-tag-b".to_string()],
                    media_subscriptions: Vec::new(),
                    codec: Some("PCMU".to_string()),
                    streams: Vec::new(),
                }],
            })),
            ..Default::default()
        });
        let v = payload(
            &asking(empty(), &relay)?
                .query_relay(Parameters(QueryRelayParams {
                    call_id: Some("c1@example.invalid".to_string()),
                    max_calls: Some(7),
                    ..QueryRelayParams::default()
                }))
                .await
                .map_err(|e| format!("the relay answered: {e:?}"))?,
        )?;
        assert_eq!(
            relay.asked(),
            vec!["query c1@example.invalid".to_string()],
            "a query is not also an enumeration, whatever max_calls says"
        );
        assert_eq!(v["asked"], "query");
        assert_eq!(v["outcome"], "call");
        assert_eq!(v["tags"][0]["tag"], "from-tag-a");
        Ok(())
    }

    /// A relay that does not answer is an internal error that says nothing is
    /// known -- never an empty enumeration.
    #[tokio::test]
    async fn a_relay_that_does_not_answer_a_query_is_not_an_empty_answer() -> Result<(), TestError>
    {
        let relay = Arc::new(RelayDouble::default());
        let err = asking(empty(), &relay)?
            .query_relay(Parameters(QueryRelayParams::default()))
            .await
            .err()
            .ok_or("no answer must not be a success")?;
        assert_eq!(err.code.0, -32603);
        assert!(
            err.message.contains(&relay_addr()?.to_string())
                && err.message.contains("not an answer that it holds nothing"),
            "{}",
            err.message
        );
        Ok(())
    }

    /// A global stats ask reaches `statistics` and returns the counters.
    #[tokio::test]
    async fn a_global_stats_ask_returns_the_relays_own_counters() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            statistics: Some(stats(&[("totals.RTP.packets", "9000")])),
            ..Default::default()
        });
        let result = asking(empty(), &relay)?
            .relay_stats(Parameters(RelayStatsParams::default()))
            .await
            .map_err(|e| format!("the relay answered: {e:?}"))?;
        assert_eq!(relay.asked(), vec!["statistics".to_string()]);
        let v = payload(&result)?;
        assert_eq!(v["outcome"], "ok");
        assert_eq!(v["tier"], "relay_reported");
        assert_eq!(v["statistics"][0]["name"], "totals.RTP.packets");
        assert_eq!(v["statistics"][0]["value"], "9000");
        assert!(v.get("names").is_none());
        assert!(carries_the_untrusted_note(&result));
        Ok(())
    }

    /// A store holding one polled reading of `sessions`, polled every 5 s.
    fn polled_store() -> Arc<crate::output::relay_polled::PolledStore> {
        use crate::output::relay_polled::{PolledReading, PolledStore};
        use crate::stats_vocab::{relay_reported, resolve_for_wire};
        let store = Arc::new(PolledStore::default());
        store.start(5);
        store.record(PolledReading {
            wire: resolve_for_wire(&relay_reported(&[(
                "sessions".to_string(),
                "3".to_string(),
            )])),
            relay: "relay at 192.0.2.10:22222".to_string(),
            obtained_at: chrono::Utc::now(),
        });
        store
    }

    /// `relay_stats_polled` returns the reading the operator's poll obtained
    /// and sends the relay nothing, even on a server that may ask it.
    #[tokio::test]
    async fn the_polled_reading_comes_back_without_transmitting() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            statistics: Some(stats(&[("totals.RTP.packets", "9000")])),
            ..Default::default()
        });
        let v = payload(
            &asking(empty(), &relay)?
                .with_relay_polled(polled_store())
                .relay_stats_polled()
                .await
                .map_err(|e| format!("the poll's reading comes back: {e:?}"))?,
        )?;
        assert!(
            relay.asked().is_empty(),
            "nothing was sent: {:?}",
            relay.asked()
        );
        assert_eq!(v["outcome"], "ok", "{v}");
        assert_eq!(v["origin"], "polled", "{v}");
        assert_eq!(v["interval_secs"], 5, "{v}");
        assert_eq!(v["statistics"][0]["name"], "sessions", "{v}");
        assert_eq!(v["statistics"][0]["tier"], "relay_reported", "{v}");
        Ok(())
    }

    /// Reading the poll needs no `--mcp-allow-relay-query`, because it
    /// transmits nothing; without a poll it says so rather than refusing.
    #[tokio::test]
    async fn the_polled_reading_needs_no_relay_access() -> Result<(), TestError> {
        let v = payload(
            &empty()
                .with_relay_polled(polled_store())
                .relay_stats_polled()
                .await
                .map_err(|e| format!("answered without relay access: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "ok", "{v}");
        let v = payload(
            &empty()
                .relay_stats_polled()
                .await
                .map_err(|e| format!("answered without a poll: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "not_polling", "{v}");
        Ok(())
    }

    /// `names_only` on a global ask lists names instead of values.
    #[tokio::test]
    async fn a_names_only_ask_lists_the_names_the_relay_knows() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            statistics: Some(stats(&[("totals.RTP.packets", "9000")])),
            ..Default::default()
        });
        let v = payload(
            &asking(empty(), &relay)?
                .relay_stats(Parameters(RelayStatsParams {
                    call_id: None,
                    names_only: Some(true),
                }))
                .await
                .map_err(|e| format!("the relay answered: {e:?}"))?,
        )?;
        assert_eq!(v["names"], serde_json::json!(["totals.RTP.packets"]));
        assert_eq!(v["names_source"], "listed");
        assert!(v.get("statistics").is_none(), "names, not values: {v}");
        Ok(())
    }

    /// With a Call-ID, `names_only` is ignored and the per-call counters come
    /// back, matching the REST names route, which has no per-call form.
    #[tokio::test]
    async fn names_only_is_ignored_on_a_per_call_ask() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            call_statistics: Some(stats(&[("totals.RTP.packets", "12")])),
            ..Default::default()
        });
        let v = payload(
            &asking(empty(), &relay)?
                .relay_stats(Parameters(RelayStatsParams {
                    call_id: Some("c1@example.invalid".to_string()),
                    names_only: Some(true),
                }))
                .await
                .map_err(|e| format!("the relay answered: {e:?}"))?,
        )?;
        assert_eq!(
            relay.asked(),
            vec!["call_statistics c1@example.invalid".to_string()],
            "a per-call ask goes to the per-call verb"
        );
        assert!(v.get("names").is_none(), "names_only was ignored: {v}");
        assert_eq!(v["statistics"][0]["value"], "12");
        Ok(())
    }

    /// A relay's per-call "no" is a refused success, not an error.
    #[tokio::test]
    async fn a_per_call_stats_refusal_is_a_success_carrying_the_relays_words()
    -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            call_statistics: Some(stats(&[
                ("result", "error"),
                ("error-reason", "Unknown call-id"),
            ])),
            ..Default::default()
        });
        let v = payload(
            &asking(empty(), &relay)?
                .relay_stats(Parameters(RelayStatsParams {
                    call_id: Some("nope@example.invalid".to_string()),
                    names_only: None,
                }))
                .await
                .map_err(|e| format!("a refusal is an answer: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "refused");
        assert_eq!(v["refusal"], "Unknown call-id");
        Ok(())
    }

    /// No answer to a stats ask is an internal error naming the relay.
    #[tokio::test]
    async fn a_relay_that_does_not_answer_a_stats_ask_is_not_an_empty_answer()
    -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble::default());
        let err = asking(empty(), &relay)?
            .relay_stats(Parameters(RelayStatsParams::default()))
            .await
            .err()
            .ok_or("no answer must not be a success")?;
        assert_eq!(err.code.0, -32603);
        assert!(
            err.message.contains(&relay_addr()?.to_string())
                && err.message.contains("not an answer that it has none"),
            "{}",
            err.message
        );
        Ok(())
    }

    /// A blank Call-ID is refused BEFORE anything is sent.
    ///
    /// The order matters: this tool transmits, and a question that has no
    /// answer must not be put on the wire to find that out.
    #[tokio::test]
    async fn a_blank_compare_call_id_is_refused_without_asking_the_relay() -> Result<(), TestError>
    {
        let relay = Arc::new(RelayDouble {
            call_statistics: Some(stats(&[("totals.RTP.packets", "1")])),
            ..Default::default()
        });
        let err = asking(empty(), &relay)?
            .relay_compare(Parameters(RelayCompareParams {
                call_id: "   ".to_string(),
            }))
            .await
            .err()
            .ok_or("a blank call must be refused")?;
        assert_eq!(err.code.0, -32602);
        assert!(
            relay.asked().is_empty(),
            "nothing may be sent: {:?}",
            relay.asked()
        );
        Ok(())
    }

    /// The comparison reads sipnab's own count from the call's linked streams
    /// and the relay's from its answer, for the TRIMMED Call-ID.
    #[tokio::test]
    async fn a_compare_sets_the_relays_count_beside_the_captures_own() -> Result<(), TestError> {
        let call = "cmp@example.invalid";
        let mut ss = StreamStore::new(16);
        rtp(&mut ss, (ip(10), 40000), (ip(20), 30000), 0xC0, 3, ts0());
        ss.link_to_dialog(ip(20), 30000, call);
        assert_eq!(ss.measured_packet_count_for(call), 3, "the fixture holds 3");

        let relay = Arc::new(RelayDouble {
            call_statistics: Some(stats(&[("totals.RTP.packets", "9000")])),
            ..Default::default()
        });
        let result = asking(server(DialogStore::new(16, false), ss), &relay)?
            .relay_compare(Parameters(RelayCompareParams {
                call_id: format!("  {call}  "),
            }))
            .await
            .map_err(|e| format!("the relay answered: {e:?}"))?;
        assert_eq!(
            relay.asked(),
            vec![format!("call_statistics {call}")],
            "the relay is asked about the trimmed Call-ID"
        );
        let v = payload(&result)?;
        assert_eq!(v["call_id"], call);
        assert_eq!(v["outcome"], "compared");
        assert_eq!(v["relay_reported"]["value"], 9000);
        assert_eq!(v["sipnab_measured"], 3);
        assert_eq!(v["verdict"], "differ");
        assert!(carries_the_untrusted_note(&result));
        Ok(())
    }

    /// A call sipnab never captured media for is ABSENT on sipnab's side, not a
    /// measured zero set against the relay.
    #[tokio::test]
    async fn a_call_with_no_captured_media_is_absent_not_zero() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            call_statistics: Some(stats(&[("totals.RTP.packets", "9000")])),
            ..Default::default()
        });
        let v = payload(
            &asking(empty(), &relay)?
                .relay_compare(Parameters(RelayCompareParams {
                    call_id: "unseen@example.invalid".to_string(),
                }))
                .await
                .map_err(|e| format!("the relay answered: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "sipnab_has_no_rtp");
        assert!(v.get("sipnab_measured").is_none(), "absent, not 0: {v}");
        assert_eq!(v["relay_reported"]["value"], 9000);
        Ok(())
    }

    /// Statistics that lack the per-call RTP counter leave the relay's side
    /// absent: the relay does not hold the call, rather than holding zero.
    #[tokio::test]
    async fn statistics_without_the_rtp_counter_leave_the_relay_side_absent()
    -> Result<(), TestError> {
        let call = "held@example.invalid";
        let mut ss = StreamStore::new(16);
        rtp(&mut ss, (ip(10), 40000), (ip(20), 30000), 0xC1, 2, ts0());
        ss.link_to_dialog(ip(20), 30000, call);
        let relay = Arc::new(RelayDouble {
            call_statistics: Some(stats(&[("totals.RTP.bytes", "320")])),
            ..Default::default()
        });
        let v = payload(
            &asking(server(DialogStore::new(16, false), ss), &relay)?
                .relay_compare(Parameters(RelayCompareParams {
                    call_id: call.to_string(),
                }))
                .await
                .map_err(|e| format!("the relay answered: {e:?}"))?,
        )?;
        assert_eq!(v["outcome"], "relay_does_not_hold_call");
        assert_eq!(v["sipnab_measured"], 2);
        assert!(v.get("relay_reported").is_none(), "absent, not 0: {v}");
        Ok(())
    }

    /// The relay's own "no", an oversized count, and a reply that is not
    /// statistics each reach the agent as what they are.
    #[tokio::test]
    async fn a_compare_reports_a_refusal_an_overflow_and_a_non_statistics_reply()
    -> Result<(), TestError> {
        let ask = |reply: ControlReply| async move {
            let relay = Arc::new(RelayDouble {
                call_statistics: Some(reply),
                ..Default::default()
            });
            payload(
                &asking(empty(), &relay)?
                    .relay_compare(Parameters(RelayCompareParams {
                        call_id: "c@example.invalid".to_string(),
                    }))
                    .await
                    .map_err(|e| format!("every one of these is an answer: {e:?}"))?,
            )
        };

        let refused = ask(stats(&[
            ("result", "error"),
            ("error-reason", "Unknown call-id"),
        ]))
        .await?;
        assert_eq!(refused["outcome"], "refused");
        assert_eq!(refused["refusal"], "Unknown call-id");

        let digits = "184467440737095516160";
        let overflow = ask(stats(&[("totals.RTP.packets", digits)])).await?;
        assert_eq!(overflow["outcome"], "suspect");
        assert!(
            overflow["note"]
                .as_str()
                .is_some_and(|n| n.contains(digits)),
            "the digits travel as received: {overflow}"
        );

        // A call list where statistics were asked for. This case sent a
        // `Refused` reply and expected `suspect`; a refusal is the relay's
        // own no on every surface, so it is the case after this one.
        let not_stats = ask(ControlReply::Calls(Enumeration {
            call_ids: Vec::new(),
            truncated: false,
        }))
        .await?;
        assert_eq!(not_stats["outcome"], "suspect", "{not_stats}");
        assert_eq!(
            not_stats["detail"],
            ReplyKind::Statistics.wrong_kind_reason(),
            "{not_stats}"
        );
        assert!(not_stats.get("note").is_none(), "{not_stats}");

        let declined = ask(ControlReply::Refused {
            reason: "unexpected".to_string(),
        })
        .await?;
        assert_eq!(declined["outcome"], "refused", "{declined}");
        assert_eq!(declined["refusal"], "unexpected", "{declined}");
        assert!(declined.get("detail").is_none(), "{declined}");
        Ok(())
    }

    /// No answer to a compare is an internal error naming the call.
    #[tokio::test]
    async fn a_relay_that_does_not_answer_a_compare_is_an_error_naming_the_call()
    -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble::default());
        let err = asking(empty(), &relay)?
            .relay_compare(Parameters(RelayCompareParams {
                call_id: "c@example.invalid".to_string(),
            }))
            .await
            .err()
            .ok_or("no answer must not be a success")?;
        assert_eq!(err.code.0, -32603);
        assert!(err.message.contains("c@example.invalid"), "{}", err.message);
        Ok(())
    }

    /// Every ask a transmitting tool can put to the relay, each run against
    /// `relay`, as `(what was asked, the tool's result)`.
    ///
    /// The five are `query_relay` enumerating and for one call, `relay_stats`
    /// global and for one call, and `relay_compare`. A class test drives all
    /// five so no tool keeps a classification of its own.
    async fn every_ask(
        relay: &Arc<RelayDouble>,
    ) -> Result<Vec<(&'static str, Result<CallToolResult, rmcp::ErrorData>)>, TestError> {
        let srv = asking(empty(), relay)?;
        let call = || Some("c@example.invalid".to_string());
        Ok(vec![
            (
                "query_relay list",
                srv.query_relay(Parameters(QueryRelayParams::default()))
                    .await,
            ),
            (
                "query_relay query",
                srv.query_relay(Parameters(QueryRelayParams {
                    call_id: call(),
                    max_calls: None,
                    ..QueryRelayParams::default()
                }))
                .await,
            ),
            (
                "relay_stats global",
                srv.relay_stats(Parameters(RelayStatsParams::default()))
                    .await,
            ),
            (
                "relay_stats call",
                srv.relay_stats(Parameters(RelayStatsParams {
                    call_id: call(),
                    names_only: None,
                }))
                .await,
            ),
            (
                "relay_compare",
                srv.relay_compare(Parameters(RelayCompareParams {
                    call_id: "c@example.invalid".to_string(),
                }))
                .await,
            ),
        ])
    }

    /// A relay that sends nothing back is `unreachable` on every transmitting
    /// tool, in the words `--relay-holdings` and REST use for that class.
    ///
    /// Unreachable stays an internal error (-32603): nothing is known, which is
    /// not an answer. Its message is the shared classification's, so an agent
    /// reads the same "asked, nothing came back" a CLI user does.
    #[tokio::test]
    async fn a_silent_relay_is_unreachable_on_every_transmitting_tool() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble::default());
        for (ask, result) in every_ask(&relay).await? {
            let err = result
                .err()
                .ok_or_else(|| format!("{ask}: no answer must not be a success"))?;
            assert_eq!(err.code.0, -32603, "{ask}: {}", err.message);
            assert!(
                err.message
                    .contains("did not answer (no reply within 1000 ms); asked, nothing came back")
                    && err.message.contains("127.0.0.1:22222")
                    && err.message.contains("Nothing is known"),
                "{ask}: {}",
                err.message
            );
        }
        Ok(())
    }

    /// A reply that arrived and could not be read is `suspect` on every
    /// transmitting tool, never "did not answer".
    ///
    /// The answer's own problem: a success whose `outcome` is `suspect` and
    /// whose `detail` is the shared classification's words, the decoder's
    /// reason included, as `--relay-holdings` and REST report it.
    #[tokio::test]
    async fn an_unreadable_reply_is_suspect_on_every_transmitting_tool() -> Result<(), TestError> {
        let relay = Arc::new(RelayDouble {
            unreadable: true,
            ..Default::default()
        });
        for (ask, result) in every_ask(&relay).await? {
            let result = result
                .map_err(|e| format!("{ask}: a reply arrived, so this is an answer: {e:?}"))?;
            let v = payload(&result)?;
            assert_eq!(v["outcome"], "suspect", "{ask}: {v}");
            let detail = v["detail"].as_str().unwrap_or_default();
            assert!(
                detail.contains("the reply body could not be decoded")
                    && detail.contains("the reply was discarded and not read")
                    && !detail.contains("did not answer"),
                "{ask}: {v}"
            );
            assert_eq!(v["delivery_trust"], "asked", "{ask}: {v}");
        }
        Ok(())
    }

    /// A relay that answers and declines is `refused` on every transmitting
    /// tool, carrying the relay's own words.
    ///
    /// The third class beside unreachable and suspect. A refusal arrives as a
    /// reply, not a fetch error, so this pins the tools' reply handling
    /// alongside the two failure classes above.
    #[tokio::test]
    async fn a_declining_relay_is_refused_on_every_transmitting_tool() -> Result<(), TestError> {
        let declined = || ControlReply::Refused {
            reason: "Unknown call-id".to_string(),
        };
        let relay = Arc::new(RelayDouble {
            list: Some(declined()),
            query: Some(declined()),
            call_statistics: Some(stats(&[
                ("result", "error"),
                ("error-reason", "Unknown call-id"),
            ])),
            // A global statistics ask has no refusal of its own to give.
            statistics: Some(stats(&[("totals.RTP.packets", "1")])),
            ..Default::default()
        });
        for (ask, result) in every_ask(&relay).await? {
            if ask == "relay_stats global" {
                continue;
            }
            let v = payload(&result.map_err(|e| format!("{ask}: a refusal is an answer: {e:?}"))?)?;
            assert_eq!(v["outcome"], "refused", "{ask}: {v}");
            assert_eq!(v["refusal"], "Unknown call-id", "{ask}: {v}");
        }
        Ok(())
    }

    // ── decode_ng ───────────────────────────────────────────────────

    /// A classic little-endian pcap holding `frames`, Ethernet link type.
    ///
    /// Written by hand rather than through a writer, so the fixture is the
    /// format itself and not whatever sipnab's own writer happens to emit.
    fn write_pcap(path: &std::path::Path, frames: &[Vec<u8>]) -> Result<(), TestError> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&65_535u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        for (i, frame) in frames.iter().enumerate() {
            let len = u32::try_from(frame.len()).map_err(|e| format!("a small frame: {e:?}"))?;
            let secs =
                1_700_000_000u32 + u32::try_from(i).map_err(|e| format!("a few frames: {e:?}"))?;
            out.extend_from_slice(&secs.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(frame);
        }
        std::fs::write(path, out).map_err(|e| format!("the fixture capture is written: {e:?}"))?;
        Ok(())
    }

    /// One Ethernet/IPv4/UDP frame from 192.0.2.10:43734 to
    /// 192.0.2.20:`dst_port`, with a correct IPv4 header checksum.
    fn udp_frame(dst_port: u16, payload: &[u8]) -> Result<Vec<u8>, TestError> {
        let total = u16::try_from(20 + 8 + payload.len())
            .map_err(|e| format!("a small datagram: {e:?}"))?;
        let mut ipv4 = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
        ipv4[2..4].copy_from_slice(&total.to_be_bytes());
        ipv4.extend_from_slice(&[192, 0, 2, 10, 192, 0, 2, 20]);
        let sum = ipv4
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum::<u32>();
        let folded = (sum & 0xffff) + (sum >> 16);
        let checksum = !u16::try_from((folded & 0xffff) + (folded >> 16)).unwrap_or(0);
        ipv4[10..12].copy_from_slice(&checksum.to_be_bytes());

        let mut frame = vec![0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02, 0x08, 0x00];
        frame.extend_from_slice(&ipv4);
        frame.extend_from_slice(&43_734u16.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&(total - 20).to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    /// The port the frames below land on. The toy decoder reports whether a
    /// message arrived on it, so the answer can be seen to carry that through.
    const MIRROR_PORT: u16 = 9060;

    /// A control decoder reading a toy wire format, installed through the
    /// same seam the composition root uses.
    ///
    /// A toy rather than a real relay's decoder, for two reasons. The handler
    /// takes its decoder by injection precisely so that it never depends on
    /// one protocol, and `relay_seam_test` refuses a vendor name in this file.
    /// And what is under test is what `decode_ng` does with a decode -- the
    /// trust it assigns each delivery path, the confinement, the refusals --
    /// which a real parser would only obscure. `ENC <call-id>` decodes as an
    /// encapsulated message, `BARE <call-id>` as a sniffed one, and anything
    /// else is not a control message.
    struct ToyDecoder;

    impl crate::relay::ControlDecoder for ToyDecoder {
        fn decode(&self, payload: &[u8], dst_port: u16) -> Option<crate::relay::DecodedControl> {
            let text = std::str::from_utf8(payload).ok()?;
            let (delivery, call_id) = if let Some(c) = text.strip_prefix("ENC ") {
                (crate::relay::ControlDelivery::Encapsulated, c)
            } else {
                (
                    crate::relay::ControlDelivery::BareDatagram,
                    text.strip_prefix("BARE ")?,
                )
            };
            let encapsulated = matches!(delivery, crate::relay::ControlDelivery::Encapsulated);
            Some(crate::relay::DecodedControl {
                delivery,
                on_believed_mirror_port: encapsulated.then_some(dst_port == MIRROR_PORT),
                correlation_id: encapsulated.then(|| format!("corr-{call_id}")),
                message: crate::relay::ControlMessage {
                    command: Some("offer".to_string()),
                    call_id: Some(call_id.to_string()),
                    sdp_bytes: Some(120),
                },
            })
        }
    }

    /// A sniffed control message for `call_id`.
    fn bare(call_id: &str) -> Vec<u8> {
        format!("BARE {call_id}").into_bytes()
    }

    /// An encapsulated control message for `call_id`.
    fn encapsulated(call_id: &str) -> Vec<u8> {
        format!("ENC {call_id}").into_bytes()
    }

    /// A server confined to `root`, with the toy decoder installed.
    fn decoding(root: &std::path::Path) -> SipnabMcp {
        empty()
            .with_file_root(root)
            .with_export()
            .with_control_decoder(Arc::new(ToyDecoder))
    }

    /// `decode_ng`'s answer for `pointer`, which is never a call failure.
    async fn decode(server: &SipnabMcp, pointer: &str) -> Result<serde_json::Value, TestError> {
        payload(
            &server
                .decode_ng(Parameters(DecodeNgParams {
                    frame_ref: pointer.to_string(),
                }))
                .await
                .map_err(|e| format!("a non-blank pointer is always answered: {e:?}"))?,
        )
    }

    /// A blank pointer is refused: an empty decode would read as "this frame
    /// holds no control message".
    #[tokio::test]
    async fn a_blank_frame_ref_is_refused_rather_than_decoded_as_nothing() -> Result<(), TestError>
    {
        let err = empty()
            .decode_ng(Parameters(DecodeNgParams {
                frame_ref: "  ".to_string(),
            }))
            .await
            .err()
            .ok_or("a blank pointer names no frame")?;
        assert_eq!(err.code.0, -32602);
        Ok(())
    }

    /// A bare datagram decodes as sniffed and port-gated, whatever HEP posture
    /// the run was configured with.
    ///
    /// The HMAC posture describes what an ENCAPSULATED message was worth on
    /// delivery. A bare datagram was never delivered through that listener,
    /// so crediting it with the run's posture would launder a sniffed message
    /// into an authenticated one.
    #[tokio::test]
    async fn a_bare_datagram_decodes_as_sniffed_and_port_gated_under_any_posture()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        write_pcap(
            &dir.path().join("ng.pcap"),
            &[udp_frame(MIRROR_PORT, &bare("c1@example.invalid"))?],
        )?;
        let server = decoding(dir.path()).with_hep_auth_mode(crate::cli::HepAuthMode::Hmac);
        let result = server
            .decode_ng(Parameters(DecodeNgParams {
                frame_ref: "ng.pcap#0".to_string(),
            }))
            .await
            .map_err(|e| format!("answered: {e:?}"))?;
        let v = payload(&result)?;
        assert_eq!(v["status"], "unverified", "no digest was given: {v}");
        assert_eq!(v["source"], "ng.pcap");
        assert_eq!(v["ordinal"], 0);
        assert_eq!(v["delivery"], "sniffed-udp");
        assert_eq!(v["delivery_trust"], "port-gated-only");
        assert_eq!(v["delivery_note"], DeliveryTrust::PortGatedOnly.explain());
        assert_eq!(v["command"], "offer");
        assert_eq!(v["call_id"], "c1@example.invalid");
        assert_eq!(v["has_sdp"], true);
        assert_eq!(v["sdp_bytes"], 120);
        assert!(
            v.get("correlation_id").is_none() && v.get("on_believed_mirror_port").is_none(),
            "a sniffed message carries no envelope facts: {v}"
        );
        assert!(
            v.get("reason").is_none(),
            "a decode that worked states no reason: {v}"
        );
        assert!(
            carries_the_untrusted_note(&result),
            "the decode quotes bytes the datagram's sender wrote"
        );
        Ok(())
    }

    /// A pointer carrying the frame's digest decodes as `verified`; one whose
    /// digest no longer matches is unresolvable rather than decoded anyway.
    #[tokio::test]
    async fn a_digest_decides_between_verified_and_unresolvable() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let frame = udp_frame(MIRROR_PORT, &bare("c1@example.invalid"))?;
        let digest = crate::capture::packet::frame_digest(&frame);
        write_pcap(&dir.path().join("ng.pcap"), &[frame])?;
        let server = decoding(dir.path());

        let verified = decode(&server, &format!("ng.pcap#0@{digest:x}")).await?;
        assert_eq!(verified["status"], "verified", "{verified}");
        assert_eq!(verified["command"], "offer");

        let changed = decode(&server, &format!("ng.pcap#0@{:x}", digest ^ 1)).await?;
        assert_eq!(changed["status"], "unresolvable", "{changed}");
        assert!(
            changed.get("command").is_none(),
            "a frame that is not the one pointed at must not be decoded: {changed}"
        );
        Ok(())
    }

    /// An encapsulated message re-read from a capture file is `port-gated-only`
    /// under every `--hep-auth-mode`, and still says it arrived as HEP and
    /// where it landed.
    ///
    /// `decode_ng` reads the frame back out of a file. No listener on this run
    /// admitted it and nothing here verifies its shared secret or HMAC token,
    /// so the listener's posture describes a check this frame never passed
    /// (DEF29).
    #[tokio::test]
    async fn an_encapsulated_message_from_a_capture_file_is_port_gated_under_every_posture()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        write_pcap(
            &dir.path().join("hep.pcap"),
            &[udp_frame(MIRROR_PORT, &encapsulated("c1@example.invalid"))?],
        )?;
        for mode in [
            None,
            Some(crate::cli::HepAuthMode::Plain),
            Some(crate::cli::HepAuthMode::Hmac),
        ] {
            let mut server = decoding(dir.path());
            if let Some(mode) = mode {
                server = server.with_hep_auth_mode(mode);
            }
            let v = decode(&server, "hep.pcap#0").await?;
            assert_eq!(v["delivery"], "hep", "under {mode:?}: {v}");
            assert_eq!(
                v["delivery_trust"], "port-gated-only",
                "under {mode:?}: no listener on this run checked a frame read \
                 from a file: {v}"
            );
            assert_eq!(v["on_believed_mirror_port"], true);
            assert_eq!(v["correlation_id"], "corr-c1@example.invalid");
            assert_eq!(v["command"], "offer");
        }
        Ok(())
    }

    /// A pointer naming some other directory is followed inside the file root.
    ///
    /// Confinement rewrites WHERE to look, never what was asked for: the leaf
    /// is what is resolved, so a pointer minted on another host still resolves
    /// against the copy an operator placed in the root, and a pointer cannot
    /// reach outside it.
    #[tokio::test]
    async fn a_pointer_is_followed_inside_the_file_root_whatever_directory_it_names()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        write_pcap(
            &dir.path().join("ng.pcap"),
            &[udp_frame(MIRROR_PORT, &bare("c1@example.invalid"))?],
        )?;
        let v = decode(&decoding(dir.path()), "/elsewhere/entirely/ng.pcap#0").await?;
        assert_eq!(v["status"], "unverified", "{v}");
        assert_eq!(v["source"], "ng.pcap");
        assert_eq!(v["command"], "offer");
        Ok(())
    }

    /// Every pointer that leads nowhere is `unresolvable`, with a reason that
    /// names the step it failed at and nothing decoded around it.
    ///
    /// One row per refusal in `decode_ng_one`, in the order the function makes
    /// them. The reasons are how an operator tells "the file is gone" from
    /// "the frame is not a control message" from "this server cannot decode at
    /// all", and those send them to three different places.
    #[tokio::test]
    async fn each_pointer_that_leads_nowhere_says_where_it_stopped() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        write_pcap(
            &dir.path().join("mixed.pcap"),
            &[
                udp_frame(MIRROR_PORT, &bare("c1@example.invalid"))?,
                // An Ethernet header announcing IPv4, and no IPv4 after it.
                vec![0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02, 0x08, 0x00],
                udp_frame(MIRROR_PORT, b"not a control message at all")?,
            ],
        )?;
        let confined = decoding(dir.path());
        let unconfined = empty().with_control_decoder(Arc::new(ToyDecoder));
        let no_decoder = empty().with_file_root(dir.path()).with_export();

        for (server, pointer, says) in [
            (&confined, "no-ordinal-here", "no-ordinal-here"),
            (&confined, "uprobe:opensips/1234#7", "uprobe read"),
            (&confined, "/#0", "does not name a capture file"),
            (
                &unconfined,
                "mixed.pcap#0",
                "not reachable from the configured file root",
            ),
            (&confined, "absent.pcap#0", "absent.pcap"),
            (&confined, "mixed.pcap#9", "mixed.pcap"),
            (&confined, "mixed.pcap#1", "carries no decodable transport"),
            (
                &confined,
                "mixed.pcap#2",
                "carries no relay control message",
            ),
            (
                &no_decoder,
                "mixed.pcap#0",
                "no relay control decoder installed",
            ),
        ] {
            let v = decode(server, pointer).await?;
            assert_eq!(v["status"], "unresolvable", "{pointer}: {v}");
            assert_eq!(v["pointer"], pointer);
            let reason = v["reason"].as_str().unwrap_or_default();
            assert!(
                reason.contains(says),
                "{pointer}: the reason must say '{says}', got: {reason}"
            );
            for absent in ["command", "call_id", "delivery", "delivery_trust", "source"] {
                assert!(
                    v.get(absent).is_none(),
                    "{pointer}: nothing is decoded around a refusal, but '{absent}' \
                     is present: {v}"
                );
            }
            assert_eq!(v["has_sdp"], false);
        }
        Ok(())
    }

    /// A statistics reply renders on `query_relay`'s answer as the relay's own
    /// name/value pairs, not a schema of sipnab's.
    #[test]
    fn a_statistics_reply_is_carried_as_the_relays_own_pairs() -> Result<(), TestError> {
        let answer = RelayAnswer::from_reply(
            ReplyKind::Statistics,
            relay_addr()?,
            &stats(&[("totals.RTP.packets", "9000")]),
        );
        assert_eq!(answer.outcome, "statistics");
        assert_eq!(
            answer.statistics,
            Some(vec![("totals.RTP.packets".to_string(), "9000".to_string())])
        );
        assert!(answer.tags.is_none() && answer.call_ids.is_none());
        assert_eq!(answer.delivery_trust, DeliveryTrust::Asked);
        Ok(())
    }

    // ── Media tools on a relay host ─────────────────────────────────
    //
    // A media-relay host sees RTP and the relay's control traffic, never the
    // SIP: its dialog store is empty, and its streams carry the Call-ID the
    // relay control protocol named. Every media tool used to look the Call-ID
    // up in the DIALOG store first and answer "not found", so on such a host no
    // call could ever be found (production, sipnab 0.5.196, host rtp03).

    /// The Call-ID an SBC's B2B leg carries, as the relay reports it.
    const RELAY_CALL: &str = "B2B.201.6748799.1790773715.1438467624";

    /// The exact refusal a Call-ID neither store knows must carry.
    fn nothing_carried(call_id: &str) -> String {
        format!(
            "no SIP dialog and no RTP stream associated with call_id '{call_id}' in this capture"
        )
    }

    /// A relay host's stores: no dialog at all, and two RTP streams (both
    /// directions) tied to `call_id` because the relay named one endpoint.
    ///
    /// The RTP is recorded AFTER the relay's assertion and inside its TTL,
    /// which is the order production sees: the relay allocates, then media
    /// flows. PT 0 (PCMU) and `audio_capture` on, so `export_audio` has
    /// retained payload to decode.
    fn relay_host_streams(call_id: &str) -> StreamStore {
        let mut ss = StreamStore::new(64);
        ss.set_audio_capture(true);
        ss.link_endpoint_from(
            ip(71),
            31004,
            call_id,
            &[],
            None,
            SdpProvenance::relay_asserted(
                crate::relay::RelayImplementation::default(),
                crate::relay::ControlDelivery::BareDatagram,
                InputOrigin::Wire,
                ts0(),
            ),
        );
        rtp(&mut ss, (ip(70), 41004), (ip(71), 31004), 0x5151, 5, ts0());
        rtp(&mut ss, (ip(71), 31004), (ip(70), 41004), 0x5252, 5, ts0());
        assert_eq!(
            ss.streams_for(call_id).count(),
            2,
            "the fixture must tie both streams to the relay's Call-ID"
        );
        ss
    }

    async fn stats_of(server: &SipnabMcp, call_id: &str) -> Result<serde_json::Value, String> {
        server
            .rtp_stats(Parameters(crate::mcp::server::RtpStatsParams {
                call_id: Some(call_id.to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| e.message.to_string())
            .and_then(|r| payload(&r).map_err(|e| e.to_string()))
    }

    /// The relay-host shape every fixed media tool shares: `dialog_seen:
    /// false`, and the reconcile_orphans verdict for WHY no dialog explains it.
    fn assert_relay_only(v: &serde_json::Value) {
        assert_eq!(v["dialog_seen"], false, "{v}");
        assert_eq!(
            v["dialog_absent"]["reason"], "relay-asserted-but-no-dialog",
            "the same verdict reconcile_orphans uses for relay-named media: {v}"
        );
        assert_eq!(
            v["dialog_absent"]["note"],
            OrphanReason::RelayAssertedButNoDialog.explain()
        );
    }

    /// The production bug: a relay host answers `rtp_stats` for a Call-ID its
    /// streams carry, with no dialog anywhere in the store.
    #[tokio::test]
    async fn rtp_stats_on_a_relay_host_answers_from_the_streams() -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), relay_host_streams(RELAY_CALL));
        let v = stats_of(&srv, RELAY_CALL)
            .await
            .map_err(|e| format!("a Call-ID the streams carry is found without a dialog: {e:?}"))?;
        assert_eq!(v["call_id"], RELAY_CALL);
        assert_eq!(v["streams"].as_array().map(Vec::len), Some(2), "{v}");
        assert!(
            v["diagnosis"].is_object(),
            "a diagnosis is still built: {v}"
        );
        assert_relay_only(&v);
        Ok(())
    }

    /// With the dialog present the answer is the one it always was, and says
    /// the dialog was seen.
    #[tokio::test]
    async fn rtp_stats_with_the_dialog_says_it_was_seen() -> Result<(), TestError> {
        let srv = server(dialogs_with(RELAY_CALL)?, relay_host_streams(RELAY_CALL));
        let v = stats_of(&srv, RELAY_CALL)
            .await
            .map_err(|e| format!("held call: {e:?}"))?;
        assert_eq!(v["streams"].as_array().map(Vec::len), Some(2), "{v}");
        assert_eq!(v["dialog_seen"], true, "{v}");
        assert!(v.get("dialog_absent").is_none(), "{v}");
        Ok(())
    }

    /// Neither a dialog nor a stream: refused, and the refusal says what was
    /// searched, so "this host never carried it" reads apart from a lookup bug.
    #[tokio::test]
    async fn rtp_stats_refuses_a_call_neither_store_holds_and_says_what_it_searched()
    -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), relay_host_streams(RELAY_CALL));
        let err = stats_of(&srv, "elsewhere@example.invalid")
            .await
            .err()
            .ok_or("nothing holds it")?;
        assert_eq!(err, nothing_carried("elsewhere@example.invalid"));
        Ok(())
    }

    async fn media_of(server: &SipnabMcp, call_id: &str) -> Result<serde_json::Value, String> {
        server
            .media_diagnostics(Parameters(crate::mcp::server::MediaDiagnosticsParams {
                call_id: call_id.to_string(),
            }))
            .await
            .map_err(|e| e.message.to_string())
            .and_then(|r| payload(&r).map_err(|e| e.to_string()))
    }

    #[tokio::test]
    async fn media_diagnostics_on_a_relay_host_answers_from_the_streams() -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), relay_host_streams(RELAY_CALL));
        let v = media_of(&srv, RELAY_CALL)
            .await
            .map_err(|e| format!("a Call-ID the streams carry is found without a dialog: {e:?}"))?;
        assert_eq!(v["applicable"], true, "{v}");
        assert_eq!(v["streams"].as_array().map(Vec::len), Some(2), "{v}");
        assert_relay_only(&v);
        Ok(())
    }

    #[tokio::test]
    async fn media_diagnostics_with_the_dialog_says_it_was_seen() -> Result<(), TestError> {
        let srv = server(dialogs_with(RELAY_CALL)?, relay_host_streams(RELAY_CALL));
        let v = media_of(&srv, RELAY_CALL)
            .await
            .map_err(|e| format!("held call: {e:?}"))?;
        assert_eq!(v["streams"].as_array().map(Vec::len), Some(2), "{v}");
        assert_eq!(v["dialog_seen"], true, "{v}");
        assert!(v.get("dialog_absent").is_none(), "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn media_diagnostics_refuses_a_call_neither_store_holds_and_says_what_it_searched()
    -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), relay_host_streams(RELAY_CALL));
        let err = media_of(&srv, "elsewhere@example.invalid")
            .await
            .err()
            .ok_or("nothing holds it")?;
        assert_eq!(err, nothing_carried("elsewhere@example.invalid"));
        Ok(())
    }

    async fn attribution_of(
        server: &SipnabMcp,
        call_id: &str,
    ) -> Result<serde_json::Value, String> {
        server
            .explain_attribution(Parameters(ExplainAttributionParams {
                call_id: call_id.to_string(),
            }))
            .await
            .map_err(|e| e.message.to_string())
            .and_then(|r| payload(&r).map_err(|e| e.to_string()))
    }

    /// The relay host is exactly where attribution matters: the relay's own
    /// assertion is the only thing naming these endpoints.
    #[tokio::test]
    async fn explain_attribution_on_a_relay_host_answers_from_the_streams() -> Result<(), TestError>
    {
        let srv = server(DialogStore::new(16, false), relay_host_streams(RELAY_CALL));
        let v = attribution_of(&srv, RELAY_CALL)
            .await
            .map_err(|e| format!("a Call-ID the streams carry is found without a dialog: {e:?}"))?;
        assert_eq!(v["endpoints"].as_array().map(Vec::len), Some(2), "{v}");
        assert!(
            v["endpoints"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|r| r["asserted_by"] == "media-relay")),
            "{v}"
        );
        assert_relay_only(&v);
        Ok(())
    }

    #[tokio::test]
    async fn explain_attribution_with_the_dialog_says_it_was_seen() -> Result<(), TestError> {
        let srv = server(dialogs_with(RELAY_CALL)?, relay_host_streams(RELAY_CALL));
        let v = attribution_of(&srv, RELAY_CALL)
            .await
            .map_err(|e| format!("held call: {e:?}"))?;
        assert_eq!(v["dialog_seen"], true, "{v}");
        assert!(v.get("dialog_absent").is_none(), "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn explain_attribution_refuses_a_call_neither_store_holds_and_says_what_it_searched()
    -> Result<(), TestError> {
        let srv = server(DialogStore::new(16, false), relay_host_streams(RELAY_CALL));
        let err = attribution_of(&srv, "elsewhere@example.invalid")
            .await
            .err()
            .ok_or("nothing holds it")?;
        assert_eq!(err, nothing_carried("elsewhere@example.invalid"));
        Ok(())
    }

    async fn audio_of(
        ds: DialogStore,
        call_id: &str,
    ) -> Result<(Result<serde_json::Value, String>, tempfile::TempDir), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("a temp dir: {e:?}"))?;
        let srv = server(ds, relay_host_streams(RELAY_CALL))
            .with_file_root(dir.path())
            .with_export();
        let r = srv
            .export_audio(Parameters(crate::mcp::server::ExportAudioParams {
                call_id: call_id.to_string(),
                filename: "call.wav".to_string(),
                ssrc: None,
                src: None,
                dst: None,
                session: None,
            }))
            .await
            .map_err(|e| e.message.to_string())
            .and_then(|r| payload(&r).map_err(|e| e.to_string()));
        Ok((r, dir))
    }

    /// The relay carried the RTP, so its retained payload is audio to export.
    #[tokio::test]
    async fn export_audio_on_a_relay_host_writes_the_streams_audio() -> Result<(), TestError> {
        let (r, dir) = audio_of(DialogStore::new(16, false), RELAY_CALL).await?;
        let v =
            r.map_err(|e| format!("a Call-ID the streams carry is found without a dialog: {e:?}"))?;
        assert!(
            dir.path().join("call.wav").is_file(),
            "the WAV is written: {v}"
        );
        assert_relay_only(&v);
        Ok(())
    }

    #[tokio::test]
    async fn export_audio_with_the_dialog_says_it_was_seen() -> Result<(), TestError> {
        let (r, _dir) = audio_of(dialogs_with(RELAY_CALL)?, RELAY_CALL).await?;
        let v = r.map_err(|e| format!("held call: {e:?}"))?;
        assert_eq!(v["dialog_seen"], true, "{v}");
        assert!(v.get("dialog_absent").is_none(), "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn export_audio_refuses_a_call_neither_store_holds_and_says_what_it_searched()
    -> Result<(), TestError> {
        let (r, dir) = audio_of(DialogStore::new(16, false), "elsewhere@example.invalid").await?;
        assert_eq!(
            r.err().ok_or("nothing holds it")?,
            nothing_carried("elsewhere@example.invalid")
        );
        assert!(!dir.path().join("call.wav").exists(), "nothing is written");
        Ok(())
    }
}

/// `query_relay`'s `sessions: true` answer, from snapshots built in memory.
#[cfg(test)]
mod sessions_answer_tests {
    use super::*;
    use crate::output::query::relay_sessions::RelaySessions;

    type TestError = Box<dyn std::error::Error>;

    fn addr() -> Result<std::net::SocketAddr, TestError> {
        Ok("192.0.2.10:22222".parse()?)
    }

    /// A snapshot whose `list` got `reach`, with `detail`.
    fn snapshot(reach: &str, detail: Option<&str>) -> RelaySessions {
        RelaySessions {
            relay: "relay (a relay at 192.0.2.10:22222)".to_string(),
            obtained_at: "2026-11-04T12:00:00+00:00".to_string(),
            tier: "relay_reported".to_string(),
            reach: reach.to_string(),
            detail: detail.map(str::to_string),
            held: (reach == "ok").then_some(0),
            list_limit: 32,
            truncated: (reach == "ok").then_some(false),
            scan: true,
            cap: 32,
            cap_clamped: None,
            calls: Vec::new(),
            not_queried: Vec::new(),
            stall_seconds: 2,
            notes: Vec::new(),
            engines: None,
            filter: None,
            snapshot_id: None,
            changes: None,
        }
    }

    /// An answered snapshot is `outcome: "sessions"` and carries the snapshot
    /// itself, beside the fields every `query_relay` answer has.
    #[test]
    fn an_answered_snapshot_is_carried_whole() -> Result<(), TestError> {
        let answer = RelayAnswer::from_sessions(addr()?, snapshot("ok", None))
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(answer.asked, "sessions", "An answered snapshot is `outcome");
        assert_eq!(
            answer.outcome, "sessions",
            "An answered snapshot is `outcome"
        );
        assert_eq!(
            answer.sessions,
            Some(snapshot("ok", None)),
            "An answered snapshot is `outcome"
        );
        assert_eq!(
            answer.relay_address, "192.0.2.10:22222",
            "An answered snapshot is `outcome"
        );
        Ok(())
    }

    /// A declined `list` is `refused` in the relay's words, and an untrusted
    /// reply `suspect`; neither carries a snapshot.
    #[test]
    fn a_declined_or_untrusted_list_is_refused_or_suspect() -> Result<(), TestError> {
        let refused = RelayAnswer::from_sessions(addr()?, snapshot("refused", Some("no")))
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            refused.outcome, "refused",
            "A declined `list` is `refused` in the relay's words, and an untrusted reply `suspect`"
        );
        assert_eq!(
            refused.refusal.as_deref(),
            Some("no"),
            "A declined `list` is `refused` in the relay's words, and an untrusted reply `suspect`"
        );
        assert!(
            refused.sessions.is_none(),
            "A declined `list` is `refused` in the relay's words, and an untrusted reply `suspect`"
        );
        let suspect = RelayAnswer::from_sessions(addr()?, snapshot("suspect", Some("bad")))
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            suspect.outcome, "suspect",
            "A declined `list` is `refused` in the relay's words, and an untrusted reply `suspect`"
        );
        assert_eq!(
            suspect.detail.as_deref(),
            Some("bad"),
            "A declined `list` is `refused` in the relay's words, and an untrusted reply `suspect`"
        );
        Ok(())
    }

    /// An unanswered `list` is the error every relay tool returns when
    /// nothing is known, never an empty snapshot.
    #[test]
    fn an_unanswered_list_is_an_internal_error() -> Result<(), TestError> {
        let err = RelayAnswer::from_sessions(addr()?, snapshot("unreachable", Some("timed out")))
            .err()
            .ok_or("an unanswered list is an error")?;
        assert_eq!(
            err.code,
            rmcp::model::ErrorCode::INTERNAL_ERROR,
            "An unanswered `list` is the error every relay tool returns when nothing is known, never an empty snapshot"
        );
        assert!(err.message.contains("timed out"), "{}", err.message);
        Ok(())
    }

    /// The declared output schema names the new field, so a client
    /// validating against it can read the snapshot.
    #[test]
    fn the_declared_schema_names_sessions() -> Result<(), TestError> {
        let schema = serde_json::to_value(rmcp::schemars::schema_for!(RelayAnswer))?;
        let text = schema.to_string();
        for field in ["\"sessions\"", "never_received", "not_queried"] {
            assert!(text.contains(field), "the schema omits {field}");
        }
        Ok(())
    }
}
