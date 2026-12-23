// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Endpoint tools: questions about one PARTICIPANT rather than one call.
//!
//! Every other tool on this surface is keyed by Call-ID, which is the right
//! shape for "why did this call fail" and the wrong shape for the question that
//! comes before it. An operator handed a complaint has a phone, a trunk or a
//! subscriber — an address and a name — and wants to know what that thing has
//! been doing. Answering that from a dialog-centric surface means listing every
//! dialog, filtering client-side, and re-deriving per-entity facts the stores
//! already hold.

use crate::mcp::errors::{self, Reason};
use std::collections::BTreeMap;

use crate::mcp::schema::schema_for_input;
use crate::mcp::server::SipnabMcp;
use crate::mcp::shape::{
    fence, fence_field, fenced_dialog_summary, resolve_limit_with_cap, truncate_string,
};
use crate::output::model::DialogSummary;
// The talker-ranking rule lives outside the `mcp` feature so the REST
// `/v1/talkers` route ranks the same store the same way. This surface fences
// the `ua` keys and renders the shared result; `banner_of` is shared with
// `describe_endpoint` here too.
use crate::sip::talkers::{TalkerAccumulator, TalkerDimension};
// The endpoint scan (Selector, the describe pass, the stream rollup) is shared
// with the REST `/v1/endpoints` route. This surface fences and adds findings.
use crate::sip::endpoint::Selector;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars::JsonSchema;
use rmcp::{tool, tool_router};
use serde::{Deserialize, Serialize};

/// Parameters for `describe_endpoint`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct DescribeEndpointParams {
    /// The endpoint's IP address. Mutually exclusive with `user`.
    #[serde(default)]
    pub ip: Option<String>,
    /// The user part of a SIP URI, e.g. `alice` from `sip:alice@example.com`.
    /// Mutually exclusive with `ip`.
    #[serde(default)]
    pub user: Option<String>,
    /// Maximum dialog summaries to return. Clamped to the server's row cap.
    /// The counts above them always describe every match, not this page.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// A `User-Agent` or `Server` banner this endpoint sent, and how often.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct EndpointBanner {
    /// Which header carried it — `User-Agent` on a request, `Server` on a
    /// response. Kept apart because they identify different roles:
    /// [RFC 3261 section 20.41](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.41) has the UAC naming itself,
    /// [section 20.35](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.35) has the UAS.
    pub header: String,
    /// The banner text, fenced: it is a string the sender chose.
    pub value: String,
    /// Messages carrying it.
    pub count: usize,
}

/// REGISTER activity for this endpoint.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct EndpointRegistration {
    /// False when the endpoint sent no REGISTER at all, in which case every
    /// count below is zero for want of input rather than for want of failures.
    pub applicable: bool,
    /// Dialogs carrying a REGISTER request.
    pub dialogs: usize,
    /// Of those, how many drew a 2xx.
    pub succeeded: usize,
    /// Of those, how many the signaling diagnosis calls a registration failure
    /// — rejected outright, or granted a shorter expiry than asked for.
    pub failed: usize,
    /// Of those, how many are looping on authentication: challenged repeatedly
    /// with no 2xx.
    pub auth_loops: usize,
    /// Call-IDs of the REGISTER dialogs that failed or looped, bounded by the
    /// request's `limit`, so the detail is one `diagnose_registration` away.
    pub problem_call_ids: Vec<String>,
}

/// Call outcomes for this endpoint.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct EndpointCallOutcomes {
    /// INVITE dialogs involving this endpoint.
    pub invites: usize,
    /// Of those, how many reached a final INVITE response.
    pub with_final_status: usize,
    /// Of those, how many ended 4xx, 5xx or 6xx.
    pub failed: usize,
    /// `failed` over `with_final_status`, as a percentage.
    ///
    /// `None` when nothing has reached a final status yet. A zero there would
    /// report a perfect endpoint on a capture holding no completed call.
    pub failure_rate_pct: Option<f64>,
    /// Count per final INVITE status code, so a dominant cause is visible
    /// without fetching a dialog.
    pub by_final_status: BTreeMap<String, usize>,
}

/// RTP this endpoint sent or received.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct EndpointStreams {
    /// Streams attributed to this endpoint.
    pub count: usize,
    /// Of those, how many are not linked to any dialog. An orphan is what a
    /// NAT fault or a one-way-audio path looks like from the media side.
    pub orphaned: usize,
    /// Total RTP packets across them.
    pub packets: u64,
    /// Total packets the sequence gaps say were lost.
    pub lost_packets: u64,
    /// Worst interarrival jitter seen on any of them, milliseconds.
    pub max_jitter_ms: Option<f64>,
    /// Codecs observed, sorted. A codec sipnab could not name is omitted
    /// rather than reported as a guess.
    pub codecs: Vec<String>,
}

/// One security finding filed against this endpoint.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct EndpointFinding {
    /// The rule that fired.
    pub rule_name: String,
    /// The rule's detail line, bounded by the server's body cap.
    pub detail: String,
    /// When it fired, RFC 3339.
    pub timestamp: String,
}

/// What the alert engine had to say about this endpoint.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct EndpointFindings {
    /// Whether findings could be selected for this endpoint at all.
    ///
    /// False for a `user` lookup: the alert engine files every finding against
    /// a source IP, so there is no key to select a user by. An empty list with
    /// this flag set false means "not askable", which is a different answer
    /// from "asked, nothing found".
    pub selectable: bool,
    /// The findings themselves, newest first, bounded by the request's `limit`.
    pub findings: Vec<EndpointFinding>,
    /// Findings matching before `limit` truncated the list.
    pub total_matched: usize,
    /// Detectors armed on this server. Empty means nothing was watching.
    pub armed_kinds: Vec<String>,
    /// Why an empty list may mean nothing rather than something. Present only
    /// when it does.
    pub note: Option<String>,
}

/// Response of `describe_endpoint`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct DescribeEndpointResponse {
    /// Schema version of this response shape.
    pub schema_version: u32,
    /// Which selector was used — `ip` or `user`.
    pub endpoint_kind: String,
    /// The selector's value, echoed verbatim as the caller sent it.
    pub endpoint: String,
    /// Dialogs this endpoint took part in.
    pub dialogs: usize,
    /// Dialog count per method, e.g. `INVITE`, `REGISTER`, `OPTIONS`.
    pub by_method: BTreeMap<String, usize>,
    /// Dialog count per dialog state.
    pub by_state: BTreeMap<String, usize>,
    /// SIP messages this endpoint SENT. Zero for a `user` lookup, where the
    /// selector names a URI rather than a socket.
    pub messages_sent: usize,
    /// SIP messages addressed TO this endpoint. Zero for a `user` lookup, for
    /// the same reason.
    pub messages_received: usize,
    /// Call outcomes.
    pub calls: EndpointCallOutcomes,
    /// Registration state.
    pub registration: EndpointRegistration,
    /// Banners the endpoint sent, most frequent first.
    pub user_agents: Vec<EndpointBanner>,
    /// Whether a private `Contact` this endpoint registered was rewritten, or
    /// left later requests undeliverable.
    ///
    /// Absent when the endpoint sent no REGISTER. The FINDING lives here
    /// rather than on `diagnose_registration` because settling it needs what
    /// happened across the endpoint's other dialogs, and one dialog cannot
    /// see that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_rewrite: Option<crate::sip::contact_rewrite::ContactRewriteFinding>,
    /// Which signaling stack built this endpoint's requests, read off their
    /// own syntax rather than off the banner beside it.
    ///
    /// A banner names a product and one product ships more than one stack.
    /// `Asterisk PBX 20.15.2` at 100% share across 507 dialogs was eighteen
    /// source addresses running two stacks, and which one an endpoint runs
    /// decides the whole debugging path — different configuration, different
    /// NAT handling, different re-INVITE behavior.
    pub stack: crate::sip::stack_fingerprint::StackFingerprint,
    /// Media attributed to the endpoint.
    pub streams: EndpointStreams,
    /// Security findings filed against it.
    pub findings: EndpointFindings,
    /// The most recent dialogs, newest first, bounded by `limit`.
    pub recent_dialogs: Vec<DialogSummary>,
    /// True when `dialogs` exceeds what `recent_dialogs` carries.
    pub truncated: bool,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// Parameters for `top_talkers`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct TopTalkersParams {
    /// Which kind of talker to rank: `ip`, `ua` or `prefix`.
    ///
    /// One dimension, never several. Two at once is a cross-product whose
    /// rows describe pairs rather than talkers, and the ranking of a pair
    /// answers a different question from the ranking of either half.
    pub by: String,
    /// Maximum rows to return. Clamped to the server's row cap.
    ///
    /// `distinct_talkers` beside them always counts every talker, so a page
    /// cannot be mistaken for the whole ranking.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Filter DSL expression narrowing which dialogs count, e.g.
    /// `state == Failed`. Omitted, every dialog counts.
    /// Values may be bare or quoted.
    ///
    /// The same vocabulary every other filtering tool takes, so an agent that
    /// learned it once can ask "who is failing most" without learning a
    /// second one.
    #[serde(default)]
    pub filter: Option<String>,
    /// A `[filters]` name or alias, instead of `filter`.
    pub named: Option<String>,
    /// Leading digits of the dialed number that make one `prefix` bucket.
    /// Default 4. Ignored for every other `by`.
    ///
    /// No single right value: a national plan's routing decision is often
    /// three or four digits, an international one starts at the country code.
    /// The default is the one that groups a typical NPA-NXX range without
    /// collapsing every destination into one row.
    #[serde(default)]
    pub prefix_digits: Option<u32>,
}

/// One ranked talker.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct TopTalker {
    /// The address, banner or prefix this row is about. Fenced for `ua` alone,
    /// which is the only dimension carrying text the packet's sender wrote.
    ///
    /// An address is a value sipnab derived. So is a prefix, and structurally
    /// so: `prefix_key` collects `take_while(char::is_ascii_digit)` or returns
    /// one of two sipnab-authored literals, so a prefix key cannot carry a
    /// sender's bytes even in principle. `render_key` fences `Ua` and nothing
    /// else, and this comment said otherwise until 2026-09-06.
    pub key: String,
    /// Dialogs this talker took part in.
    pub dialogs: usize,
    /// Messages attributed to it: messages SENT for an `ip`, messages
    /// carrying the banner for a `ua`, every message of the dialog for a
    /// `prefix`.
    pub messages: usize,
    /// Of `dialogs`, how many were INVITE dialogs.
    pub invites: usize,
    /// Of `invites`, how many reached a 2xx.
    pub answered: usize,
    /// Of `invites`, how many ended 4xx, 5xx or 6xx.
    pub failed: usize,
    /// `dialogs` as a percentage of `total_matched`.
    ///
    /// The share of matched dialogs this talker APPEARED IN, not a partition
    /// of them: a call has two ends, so both ends' shares count it. `null`
    /// when nothing matched, rather than a zero that would read as a talker
    /// measured to be idle.
    pub share_pct: Option<f64>,
}

/// Answer shape for `top_talkers`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct TopTalkersResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// Echo of the dimension ranked on, so an answer is self-describing.
    pub by: String,
    /// Talkers, busiest first, bounded by `limit`.
    pub talkers: Vec<TopTalker>,
    /// Distinct talkers seen, whether or not each got a row.
    pub distinct_talkers: usize,
    /// Dialogs the filter matched across the whole store.
    ///
    /// The rows do NOT sum to this for `ip` and `ua`, and that is the tool
    /// working: one dialog has two ends and counts for both.
    pub total_matched: usize,
    /// True when `distinct_talkers` exceeds the rows returned.
    pub truncated: bool,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

#[tool_router(router = endpoints_router, vis = "pub(crate)")]
impl SipnabMcp {
    /// Everything the capture holds about one participant.
    ///
    /// # Which messages count as "this endpoint"
    ///
    /// An `ip` selector matches on MESSAGES, not on the dialog's opening
    /// addresses: a dialog records the socket pair its first message arrived
    /// on, so a proxy that re-originates mid-dialog, a re-INVITE from a second
    /// interface, or a BYE from the far side all belong to the call while
    /// carrying different addresses. Matching the dialog record alone would
    /// silently drop them, and the dropped ones are exactly the transfers and
    /// hand-offs an operator is looking for.
    ///
    /// A `user` selector matches the dialog's From or To user part, compared
    /// EXACTLY. [RFC 3261 section 19.1.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-19.1.4) makes the user part of a SIP URI
    /// case-sensitive, so `Alice` and `alice` are two URIs, and case-folding
    /// them here would report one endpoint's traffic under another's name.
    ///
    /// # What a banner is attributed to
    ///
    /// For an `ip`, `User-Agent` is read off requests the address SENT and
    /// `Server` off responses it sent — both name the sender ([RFC 3261 section 20.41](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.41),
    /// [section 20.35](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.35)), so reading them off received messages would attribute the far
    /// end's software to this endpoint. For a `user`, only `User-Agent` on
    /// requests whose From user matches, which is the one case where the URI
    /// identifies the party that wrote the header.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when neither `ip` nor `user` is given, when
    /// both are, or when `ip` is not a valid address. Both at once is refused
    /// rather than guessed: a caller means either intersection or union, the
    /// two give different answers, and picking one silently would answer a
    /// question nobody asked.
    #[tool(
        name = "describe_endpoint",
        description = "Everything one endpoint did, selected by ip OR user \
                       (exactly one). Returns dialog counts by method and \
                       state, INVITE outcomes with a failure rate, REGISTER \
                       state, the User-Agent and Server banners it sent, its \
                       RTP streams, security findings filed against it, and a \
                       bounded page of its most recent dialogs. The counts \
                       cover every match; only the dialog page is limited. \
                       Findings are selectable by ip only, because the alert \
                       engine files them against a source address.",
        input_schema = schema_for_input::<DescribeEndpointParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn describe_endpoint(
        &self,
        Parameters(params): Parameters<DescribeEndpointParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);
        let selector =
            crate::sip::endpoint::Selector::parse(params.ip.as_deref(), params.user.as_deref())
                .map_err(|e| match (params.ip.is_some(), params.user.is_some()) {
                    (false, false) => errors::refuse(Reason::MissingParam, e),
                    (true, true) => errors::refuse(Reason::ConflictingParams, e),
                    _ => errors::refuse_param(Reason::InvalidValue, "ip", e),
                })?;

        // The scan is shared with the REST `/v1/endpoints` route in
        // `crate::sip::endpoint`. This surface fences the sender-authored
        // strings and adds the security findings, which the REST server has no
        // ring for.
        let findings = self.endpoint_findings(&selector, limit);
        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The description and the identity stamped on it
            // must describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let report = crate::sip::endpoint::describe(&ds, &ss, &selector, limit);
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());

            let user_agents: Vec<EndpointBanner> = report
                .banners
                .iter()
                .map(|b| EndpointBanner {
                    header: b.header.clone(),
                    value: fence(&b.value),
                    count: b.count,
                })
                .collect();
            let streams = EndpointStreams {
                count: report.streams.count,
                orphaned: report.streams.orphaned,
                packets: report.streams.packets,
                lost_packets: report.streams.lost_packets,
                max_jitter_ms: report.streams.max_jitter_ms,
                codecs: report
                    .streams
                    .codecs
                    .iter()
                    .map(|c| fence_field(c))
                    .collect(),
            };
            let recent_dialogs: Vec<DialogSummary> = report
                .recent_call_ids
                .iter()
                .filter_map(|id| ds.get(id))
                .map(fenced_dialog_summary)
                .collect();
            let truncated = report.truncated;

            DescribeEndpointResponse {
                schema_version: 1,
                endpoint_kind: report.kind.to_string(),
                endpoint: report.value,
                dialogs: report.dialogs,
                by_method: report.by_method,
                by_state: report.by_state,
                messages_sent: report.messages_sent,
                messages_received: report.messages_received,
                calls: EndpointCallOutcomes {
                    invites: report.calls.invites,
                    with_final_status: report.calls.with_final_status,
                    failed: report.calls.failed,
                    failure_rate_pct: report.calls.failure_rate_pct,
                    by_final_status: report.calls.by_final_status,
                },
                registration: EndpointRegistration {
                    applicable: report.registration.applicable,
                    dialogs: report.registration.dialogs,
                    succeeded: report.registration.succeeded,
                    failed: report.registration.failed,
                    auth_loops: report.registration.auth_loops,
                    problem_call_ids: report.registration.problem_call_ids,
                },
                user_agents,
                stack: report.stack,
                contact_rewrite: report.contact_rewrite,
                streams,
                findings,
                truncated,
                recent_dialogs,
                capture_identity,
            }
        };

        Ok(CallToolResult::success(vec![
            ContentBlock::json(payload)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }

    /// The busiest participants in the capture, ranked.
    ///
    /// # Why this is not `aggregate_dialogs`
    ///
    /// `aggregate_dialogs` counts DIALOGS and puts each one in exactly one
    /// bucket, keyed off the dialog record — its opening source address, the
    /// first `User-Agent` it happened to carry. This counts PARTICIPANTS, and
    /// a dialog has more than one. An address that answers a call it did not
    /// open, a proxy that re-originates a leg mid-dialog, the far end's phone:
    /// none of them appear in the dialog's opening addresses, and all of them
    /// are talkers.
    ///
    /// So a dialog counts once for every talker that took part in it, and the
    /// per-talker shares therefore sum above 100 % — two endpoints on one call
    /// are both fully responsible for it. `share_pct` says what fraction of
    /// the matched dialogs each talker appeared in, which is the question an
    /// operator asks; it is not a partition of them. `prefix` is the one
    /// dimension where each dialog does land in a single bucket, because a
    /// dialog has one dialed number.
    ///
    /// # The three dimensions
    ///
    /// * `ip` — every address that SENT a message, read off the messages
    ///   rather than off the dialog, for the reason `describe_endpoint`
    ///   records.
    /// * `ua` — every `User-Agent` a request carried and every `Server` a
    ///   response carried, both of which name their own sender
    ///   ([RFC 3261 section 20.41](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.41), [section 20.35](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.35)). Software present on the wire, not software that
    ///   opened calls.
    /// * `prefix` — the leading digits of the dialed number, from the To user
    ///   part. The toll-fraud and routing question: a destination range
    ///   climbing the ranking is what a compromised account looks like before
    ///   anyone reads a single call.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown `by`, a `prefix_digits` of
    /// zero, or an unparseable `filter`.
    #[tool(
        name = "top_talkers",
        description = "Ranks the busiest PARTICIPANTS by ip, ua or prefix \
                       (the dialed number's leading digits), largest first. \
                       Each row carries dialogs, messages, INVITEs, answered, \
                       failed and the share of matched dialogs the talker \
                       appeared in. A dialog counts for every talker that took \
                       part in it, so ip and ua shares sum above 100%; \
                       aggregate_dialogs answers the one-bucket-per-dialog \
                       question instead.",
        input_schema = schema_for_input::<TopTalkersParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn top_talkers(
        &self,
        Parameters(params): Parameters<TopTalkersParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let dimension = TalkerDimension::parse(&params.by, params.prefix_digits).map_err(|e| {
            if TalkerDimension::NAMES.contains(&params.by.trim()) {
                errors::refuse_param(Reason::InvalidValue, "prefix_digits", e)
            } else {
                errors::refuse_choice("by", TalkerDimension::NAMES, e)
            }
        })?;
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);
        let filter = self.compile_selected(params.filter.as_deref(), params.named.as_deref())?;

        let (tally, total_matched, capture_identity) = {
            // Capture, dialogs, streams -- the order `CaptureState` documents.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            let delay = crate::rtp::quality::MosDelay::from_capture(&ss);
            let capture_media = crate::rtp::diagnosis::CaptureMedia::of_store(&ss);

            // Streams grouped by Call-ID once: one pass over the store for
            // every dialog this tool visits. (`streams_for` once scanned the
            // whole store per dialog, which was quadratic here; it now reads a
            // per-call index.)
            let mut by_call: std::collections::HashMap<&str, Vec<&crate::rtp::stream::RtpStream>> =
                std::collections::HashMap::new();
            for s in ss.iter() {
                if let Some(id) = s.associated_dialog.as_deref() {
                    by_call.entry(id).or_default().push(s);
                }
            }

            const NO_STREAMS: &[&crate::rtp::stream::RtpStream] = &[];
            let mut tally: BTreeMap<String, TalkerAccumulator> = BTreeMap::new();
            let mut total = 0usize;
            for d in ds.iter() {
                let streams = by_call
                    .get(d.call_id.as_str())
                    .map_or(NO_STREAMS, Vec::as_slice);
                if let Some(expr) = filter.as_ref()
                    && !expr.matches_dialog(d, streams, capture_media, delay)
                {
                    continue;
                }
                total += 1;
                dimension.credit(d, &mut tally);
            }
            (tally, total, capture_identity)
        };

        let distinct_talkers = tally.len();
        // Dialogs first, messages as the tie-break, then the key itself so the
        // same store always answers in the same order: the ordering REST and
        // `--talkers` apply too.
        let talkers: Vec<TopTalker> = crate::output::query::talkers::rank(tally)
            .into_iter()
            .take(limit)
            .map(|(key, acc)| TopTalker {
                // Only `ua` keys are sender-authored; the shared rule says which,
                // this surface fences them before a value reaches a model.
                key: if dimension.fences_key() {
                    fence(&key)
                } else {
                    key
                },
                dialogs: acc.dialogs,
                messages: acc.messages,
                invites: acc.invites,
                answered: acc.answered,
                failed: acc.failed,
                // Guarded rather than defaulted: a zero share on an empty
                // capture reads as a talker measured to be idle.
                share_pct: crate::output::query::talkers::share_pct(acc.dialogs, total_matched),
            })
            .collect();

        let payload = TopTalkersResponse {
            schema_version: 1,
            by: dimension.name().to_string(),
            truncated: distinct_talkers > talkers.len(),
            talkers,
            distinct_talkers,
            total_matched,
            capture_identity,
        };

        Ok(CallToolResult::success(vec![
            ContentBlock::json(payload)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }
}

impl SipnabMcp {
    /// Security findings filed against the endpoint.
    ///
    /// # Arguments
    ///
    /// * `selector` — the entity asked about; only an address is selectable.
    /// * `limit` — maximum findings to return; `total_matched` is unbounded.
    fn endpoint_findings(&self, selector: &Selector, limit: usize) -> EndpointFindings {
        let armed_kinds = self.armed_detections.clone();
        // Stated in the same words `security_findings` uses, because it is the
        // same trap: an empty list on a server with nothing armed means nobody
        // was watching, and an agent that reads it as "clean" has inverted the
        // answer.
        let note = armed_kinds.is_empty().then(|| {
            "No detection rule is armed on this server, so no finding could \
             have been recorded. An empty findings list here means nothing was \
             watching, NOT that this endpoint was clean. Arm a detector with \
             --kill-scanner, --fraud-detect, --digest-leak or --reg-flood and \
             re-run the capture."
                .to_string()
        });

        let Selector::Ip(ip) = selector else {
            return EndpointFindings {
                selectable: false,
                findings: Vec::new(),
                total_matched: 0,
                armed_kinds,
                note: Some(
                    "Findings are filed against a source IP, so a user selector \
                     cannot select any. Re-ask with the endpoint's address."
                        .to_string(),
                ),
            };
        };

        let (findings, total_matched) = match &self.alert_engine {
            Some(engine) => {
                let guard = engine.read();
                // The whole ring, not the first `limit`: a truncated scan
                // cannot report what it truncated, and the buffer is bounded by
                // --findings-history.
                let all = guard.iter_findings(&[], None, usize::MAX);
                let mine: Vec<&crate::security::alerting::Finding> =
                    all.into_iter().filter(|f| f.src_ip == *ip).collect();
                let total = mine.len();
                let page = mine
                    .iter()
                    .take(limit)
                    .map(|f| EndpointFinding {
                        rule_name: f.rule_name.clone(),
                        // The detail line quotes the scanner's own
                        // `User-Agent` back; fenced like the same field is in
                        // `security_findings` and `generate_fail2ban_rule`.
                        detail: fence(&truncate_string(&f.detail, self.body_cap)),
                        timestamp: f.timestamp.to_rfc3339(),
                    })
                    .collect();
                (page, total)
            }
            None => (Vec::new(), 0),
        };

        EndpointFindings {
            selectable: true,
            findings,
            total_matched,
            armed_kinds,
            note,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtp::stream_store::StreamStore;
    use crate::sip::dialog_store::DialogStore;
    use crate::sip::parser::parse_sip;
    use crate::test_utils::build_sip_message as build_sip;
    use parking_lot::RwLock;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// `10.0.0.<last>` as an `IpAddr`.
    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    /// A fixed base timestamp, so every fixture is deterministic.
    fn base_ts() -> Result<chrono::DateTime<chrono::Utc>, TestError> {
        Ok(
            chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("the timestamp is a single valid UTC instant")?,
        )
    }

    /// Parse `raw` as SIP from `src` to `dst` at `ts`.
    fn parse_between(
        raw: &[u8],
        src: IpAddr,
        dst: IpAddr,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        Ok(parse_sip(
            raw,
            ts,
            src,
            dst,
            5060,
            5060,
            crate::capture::parse::TransportProto::Udp,
        )
        .map_err(|e| format!("the fixture parses: {e:?}"))?)
    }

    /// An INVITE from `user` to `bob`, sent `src` -> `dst`.
    fn invite(
        call_id: &str,
        user: &str,
        src: IpAddr,
        dst: IpAddr,
        ua: &str,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK{call_id}"),
                &format!("From: <sip:{user}@example.com>;tag=t1"),
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                &format!("User-Agent: {ua}"),
                "Content-Length: 0",
            ],
            b"",
        );
        parse_between(&raw, src, dst, ts)
    }

    /// An INVITE dialing `number` rather than a name, for the `prefix`
    /// dimension.
    fn numeric_invite(
        call_id: &str,
        number: &str,
        src: IpAddr,
        dst: IpAddr,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            &format!("INVITE sip:{number}@example.com SIP/2.0"),
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK{call_id}"),
                "From: <sip:alice@example.com>;tag=t1",
                &format!("To: <sip:{number}@example.com>"),
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "User-Agent: Phone/1.0",
                "Content-Length: 0",
            ],
            b"",
        );
        parse_between(&raw, src, dst, ts)
    }

    /// A final response to `call_id`, sent `src` -> `dst`.
    fn response(
        call_id: &str,
        code: u16,
        reason: &str,
        method: &str,
        src: IpAddr,
        dst: IpAddr,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            &format!("SIP/2.0 {code} {reason}"),
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK{call_id}"),
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: 1 {method}"),
                "Contact: <sip:bob@10.0.0.2>",
                "Server: TestProxy/9.9",
                "Content-Length: 0",
            ],
            b"",
        );
        parse_between(&raw, src, dst, ts)
    }

    /// A REGISTER from `user`, sent `src` -> `dst`.
    fn register(
        call_id: &str,
        user: &str,
        src: IpAddr,
        dst: IpAddr,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            "REGISTER sip:example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK{call_id}"),
                &format!("From: <sip:{user}@example.com>;tag=t1"),
                &format!("To: <sip:{user}@example.com>"),
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 REGISTER",
                "Expires: 3600",
                "Content-Length: 0",
            ],
            b"",
        );
        parse_between(&raw, src, dst, ts)
    }

    /// A server over a store holding the given messages.
    fn server_with(messages: Vec<crate::sip::SipMessage>) -> SipnabMcp {
        let mut store = DialogStore::new(100, false);
        for m in messages {
            store.process_message(m);
        }
        SipnabMcp::new(
            Arc::new(RwLock::new(store)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        )
    }

    /// The JSON block of a tool result.
    fn json_of(result: &CallToolResult) -> Result<serde_json::Value, TestError> {
        let note = crate::mcp::shape::untrusted_note();
        let text = result
            .content
            .iter()
            .filter_map(|c| c.as_text())
            .map(|t| t.text.clone())
            .find(|t| *t != note)
            .ok_or("a payload block that is not the provenance note")?;
        Ok(serde_json::from_str(&text).map_err(|e| format!("the payload is JSON: {e:?}"))?)
    }

    /// One phone at 10.0.0.1 placing two calls through a proxy at 10.0.0.2:
    /// one answered, one rejected 403. Plus an unrelated call between two other
    /// addresses, which must never appear in the phone's answer.
    fn two_call_capture() -> Result<SipnabMcp, TestError> {
        Ok(server_with(vec![
            invite("ok@test", "alice", ip(1), ip(2), "Phone/1.0", base_ts()?)?,
            response(
                "ok@test",
                200,
                "OK",
                "INVITE",
                ip(2),
                ip(1),
                base_ts()? + chrono::Duration::seconds(1),
            )?,
            invite(
                "bad@test",
                "alice",
                ip(1),
                ip(2),
                "Phone/1.0",
                base_ts()? + chrono::Duration::seconds(10),
            )?,
            response(
                "bad@test",
                403,
                "Forbidden",
                "INVITE",
                ip(2),
                ip(1),
                base_ts()? + chrono::Duration::seconds(11),
            )?,
            invite(
                "other@test",
                "carol",
                ip(7),
                ip(8),
                "Other/2.0",
                base_ts()? + chrono::Duration::seconds(20),
            )?,
        ]))
    }

    /// Call the tool with an `ip` selector.
    async fn by_ip(srv: &SipnabMcp, addr: &str) -> Result<serde_json::Value, TestError> {
        json_of(
            &srv.describe_endpoint(Parameters(DescribeEndpointParams {
                ip: Some(addr.to_string()),
                user: None,
                limit: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )
    }

    /// An INVITE whose syntax carries a chosen stack's shapes.
    fn invite_with_stack(
        call_id: &str,
        branch: &str,
        from_tag: &str,
        src: IpAddr,
        dst: IpAddr,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}"),
                &format!("From: <sip:alice@example.com>;tag={from_tag}"),
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                // The identical banner both populations carry. It is the whole
                // reason the fingerprint exists.
                "User-Agent: Asterisk PBX 20.15.2",
                "Content-Length: 0",
            ],
            b"",
        );
        parse_between(&raw, src, dst, ts)
    }

    /// An INVITE addressed TO `to_user` — an inbound call to a registered AoR.
    ///
    /// The `invite` helper above sets the FROM user and always addresses
    /// `bob`, which is the wrong direction for a registration question: what
    /// settles whether a registrar rewrote is where requests aimed AT the
    /// registered user were sent.
    fn invite_to(
        call_id: &str,
        to_user: &str,
        src: IpAddr,
        dst: IpAddr,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            &format!("INVITE sip:{to_user}@example.com SIP/2.0"),
            &[
                "Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKin",
                "From: <sip:carol@example.com>;tag=t9",
                &format!("To: <sip:{to_user}@example.com>"),
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        parse_between(&raw, src, dst, ts)
    }

    /// A public address for the endpoint, so a NAT rewrite is really required.
    ///
    /// RFC 5737 documentation space. `ip(n)` yields `10.0.0.n`, which is
    /// private -- and a private source needs nothing rewritten, so a fixture
    /// built on it cannot exercise this rule at all.
    fn public() -> Result<IpAddr, TestError> {
        Ok("203.0.113.5"
            .parse()
            .map_err(|e| format!("documentation address: {e:?}"))?)
    }

    /// A REGISTER carrying a chosen `Contact`, from a chosen source.
    fn register_with_contact(
        call_id: &str,
        contact: &str,
        src: IpAddr,
        dst: IpAddr,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            "REGISTER sip:example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKreg",
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:alice@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 REGISTER",
                &format!("Contact: {contact}"),
                "Content-Length: 0",
            ],
            b"",
        );
        parse_between(&raw, src, dst, ts)
    }

    /// A private `Contact` alone is not a fault, and the corroboration says so.
    ///
    /// The falsifier this feature was written around. 74.6% of REGISTER
    /// contacts in the private corpus carry a private host, measured
    /// 2026-09-08, and that estate works — so a rule firing on the observation
    /// would report three quarters of it as broken. What separates the working
    /// case from the broken one is which address the rest of the estate then
    /// used.
    #[tokio::test]
    async fn a_rewritten_private_contact_is_reported_and_is_not_a_finding() -> Result<(), TestError>
    {
        let srv = server_with(vec![
            register_with_contact(
                "reg@test",
                "<sip:alice@192.168.1.50:5060>",
                public()?,
                ip(9),
                base_ts()?,
            )?,
            // The registrar rewrote: the later INVITE goes to the address the
            // REGISTER arrived from, not to the header's private host.
            invite_to(
                "call@test",
                "alice",
                ip(9),
                public()?,
                base_ts()? + chrono::Duration::seconds(30),
            )?,
        ]);

        let e = by_ip(&srv, "203.0.113.5").await?;
        let cr = &e["contact_rewrite"];
        assert_eq!(cr["observation"]["contact_host_private"], true);
        assert_eq!(
            cr["observation"]["rewrite_required"], true,
            "the observation is reported -- it is what a NAT rewrite is needed \
             for, and withholding it would hide the shape entirely"
        );
        assert_eq!(cr["verdict"], "rewritten");
        assert_eq!(
            cr["is_finding"], false,
            "a rewrite that happened is not a fault, however private the \
             Contact was"
        );
        Ok(())
    }

    /// A private `Contact` nobody rewrote is the finding.
    #[tokio::test]
    async fn a_private_contact_later_requests_still_use_is_a_finding() -> Result<(), TestError> {
        let srv = server_with(vec![
            register_with_contact(
                "reg@test",
                "<sip:alice@192.168.1.50:5060>",
                public()?,
                ip(9),
                base_ts()?,
            )?,
            // The proxy addressed the later INVITE to the header's private
            // host. Nobody on the public internet routes to it, so the phone
            // never rings.
            invite_to(
                "call@test",
                "alice",
                ip(9),
                "192.168.1.50"
                    .parse()
                    .map_err(|e| format!("private contact address: {e:?}"))?,
                base_ts()? + chrono::Duration::seconds(30),
            )?,
        ]);

        let e = by_ip(&srv, "203.0.113.5").await?;
        let cr = &e["contact_rewrite"];
        assert_eq!(cr["verdict"], "not-rewritten");
        assert_eq!(cr["is_finding"], true);
        assert_eq!(cr["requests_to_contact"], 1);
        Ok(())
    }

    /// An endpoint that never registered carries no block at all.
    #[tokio::test]
    async fn an_endpoint_that_never_registered_reports_no_contact_rewrite() -> Result<(), TestError>
    {
        let e = by_ip(&two_call_capture()?, "10.0.0.1").await?;
        assert!(
            e.get("contact_rewrite").is_none(),
            "absent, not null: there is no REGISTER to have observed, and a \
             null would read as an observation that found nothing"
        );
        Ok(())
    }

    /// Two endpoints behind one banner report different stacks.
    ///
    /// The wiring test for `sip::stack_fingerprint`: the module's own tests
    /// cover the classification, and this proves the fingerprint reaches the
    /// tool at all — and that it answers the question the banner cannot.
    /// Both endpoints below send `Asterisk PBX 20.15.2`, which is what
    /// `top_talkers by=ua` sees as one row at 100% share.
    #[tokio::test]
    async fn describe_endpoint_tells_two_stacks_apart_behind_one_banner() -> Result<(), TestError> {
        let srv = server_with(vec![
            invite_with_stack(
                "pj@test",
                "z9hG4bKPj5f2c9e1a3b4d",
                "5f2c9e1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
                ip(1),
                ip(9),
                base_ts()?,
            )?,
            invite_with_stack(
                "cs@test.example",
                "z9hG4bK1a2b3c4d",
                "as1a2b3c4d",
                ip(2),
                ip(9),
                base_ts()? + chrono::Duration::seconds(5),
            )?,
        ]);

        let pj = by_ip(&srv, "10.0.0.1").await?;
        assert_eq!(pj["stack"]["inference"], "pjproject");
        assert_eq!(pj["stack"]["branch_cookie"], "z9hG4bKPj");
        assert_eq!(pj["stack"]["tag_shape"], "uuid");
        assert_eq!(
            pj["stack"]["requests_read"], 1,
            "the denominator is reported"
        );
        assert_eq!(pj["stack"]["mixed"], false);

        let cs = by_ip(&srv, "10.0.0.2").await?;
        assert_eq!(cs["stack"]["inference"], "chan_sip");
        assert_eq!(cs["stack"]["branch_cookie"], "z9hG4bK");
        assert_eq!(cs["stack"]["tag_shape"], "as-hex");

        // The banner said the same thing about both, which is the defect.
        assert_eq!(
            pj["user_agents"][0]["value"], cs["user_agents"][0]["value"],
            "both endpoints must carry the identical banner, or this fixture \
             is not the case the fingerprint was written for"
        );
        Ok(())
    }

    /// The fingerprint is taken from requests, never from responses.
    ///
    /// A response echoes the request's branch, `From` tag and Call-ID
    /// verbatim, so reading one fingerprints the party that SENT the request
    /// as though it were the party that answered — and on any dialog those are
    /// two different stacks. The proxy below answers pjproject-shaped requests
    /// and originates none of its own.
    #[tokio::test]
    async fn the_stack_fingerprint_is_taken_from_requests_only() -> Result<(), TestError> {
        let srv = server_with(vec![
            invite_with_stack(
                "pj@test",
                "z9hG4bKPj5f2c9e1a3b4d",
                "5f2c9e1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
                ip(1),
                ip(9),
                base_ts()?,
            )?,
            response(
                "pj@test",
                200,
                "OK",
                "INVITE",
                ip(9),
                ip(1),
                base_ts()? + chrono::Duration::seconds(1),
            )?,
        ]);

        let answerer = by_ip(&srv, "10.0.0.9").await?;
        assert_eq!(
            answerer["stack"]["requests_read"], 0,
            "the answering party sent no requests, so there is nothing to \
             fingerprint -- and the caller's shapes, echoed back in the \
             response, must not be attributed to it"
        );
        assert!(
            answerer["stack"]["inference"].is_null(),
            "nothing was read, so nothing may be inferred: {}",
            answerer["stack"]
        );
        // And the caller, who really did send one, is fingerprinted.
        let caller = by_ip(&srv, "10.0.0.1").await?;
        assert_eq!(caller["stack"]["requests_read"], 1);
        assert_eq!(caller["stack"]["inference"], "pjproject");
        Ok(())
    }

    /// The endpoint's own traffic is counted and nobody else's is.
    #[tokio::test]
    async fn describe_endpoint_by_ip_counts_only_that_endpoints_dialogs() -> Result<(), TestError> {
        let v = by_ip(&two_call_capture()?, "10.0.0.1").await?;
        assert_eq!(
            v["dialogs"], 2,
            "the third call is between two other addresses and must not be \
             counted here: {v}"
        );
        assert_eq!(v["by_method"]["INVITE"], 2, "{v}");
        assert_eq!(
            v["messages_sent"], 2,
            "the phone sent two INVITEs and received two responses: {v}"
        );
        assert_eq!(v["messages_received"], 2, "{v}");
        Ok(())
    }

    /// The failure rate is a real ratio over completed calls.
    #[tokio::test]
    async fn describe_endpoint_reports_a_failure_rate_over_completed_calls() -> Result<(), TestError>
    {
        let v = by_ip(&two_call_capture()?, "10.0.0.1").await?;
        assert_eq!(v["calls"]["invites"], 2, "{v}");
        assert_eq!(v["calls"]["with_final_status"], 2, "{v}");
        assert_eq!(v["calls"]["failed"], 1, "{v}");
        assert_eq!(
            v["calls"]["failure_rate_pct"], 50.0,
            "one of two completed calls was rejected: {v}"
        );
        assert_eq!(
            v["calls"]["by_final_status"]["403"], 1,
            "the dominant cause has to be visible without fetching a dialog: {v}"
        );
        Ok(())
    }

    /// A rate over nothing is `null`, never `0`.
    #[tokio::test]
    async fn describe_endpoint_withholds_a_failure_rate_when_nothing_completed()
    -> Result<(), TestError> {
        // One INVITE, no final response: nothing has an outcome yet.
        let srv = server_with(vec![invite(
            "pending@test",
            "alice",
            ip(1),
            ip(2),
            "Phone/1.0",
            base_ts()?,
        )?]);
        let v = by_ip(&srv, "10.0.0.1").await?;
        assert_eq!(v["calls"]["invites"], 1, "{v}");
        assert_eq!(v["calls"]["with_final_status"], 0, "{v}");
        assert!(
            v["calls"]["failure_rate_pct"].is_null(),
            "0% over an empty denominator reads as a healthy endpoint; there is \
             no measurement here to report: {v}"
        );
        Ok(())
    }

    /// Banners are attributed to the SENDER, so the proxy's `Server` banner
    /// does not become the phone's.
    #[tokio::test]
    async fn describe_endpoint_attributes_a_banner_to_the_endpoint_that_sent_it()
    -> Result<(), TestError> {
        let srv = two_call_capture()?;
        let phone = by_ip(&srv, "10.0.0.1").await?;
        let uas = phone["user_agents"].as_array().ok_or("an array")?;
        assert_eq!(uas.len(), 1, "the phone sent exactly one banner: {phone}");
        assert_eq!(uas[0]["header"], "User-Agent", "{phone}");
        assert_eq!(
            uas[0]["value"],
            crate::mcp::shape::fence("Phone/1.0"),
            "a banner is text the sender chose and must arrive fenced: {phone}"
        );
        assert_eq!(uas[0]["count"], 2, "{phone}");

        let proxy = by_ip(&srv, "10.0.0.2").await?;
        let proxy_uas = proxy["user_agents"].as_array().ok_or("an array")?;
        assert!(
            proxy_uas
                .iter()
                .all(|b| b["header"] == "Server"
                    && b["value"] != crate::mcp::shape::fence("Phone/1.0")),
            "the proxy only ever sent responses, so the phone's User-Agent must \
             not be filed under it: {proxy}"
        );
        Ok(())
    }

    /// REGISTER state is reported, and a capture with no REGISTER says so
    /// rather than reporting a healthy registration.
    #[tokio::test]
    async fn describe_endpoint_separates_no_register_from_a_good_one() -> Result<(), TestError> {
        let none = by_ip(&two_call_capture()?, "10.0.0.1").await?;
        assert_eq!(
            none["registration"]["applicable"], false,
            "an endpoint that never registered must not read as registered: \
             {none}"
        );

        let srv = server_with(vec![
            register("reg@test", "alice", ip(1), ip(2), base_ts()?)?,
            response(
                "reg@test",
                200,
                "OK",
                "REGISTER",
                ip(2),
                ip(1),
                base_ts()? + chrono::Duration::seconds(1),
            )?,
        ]);
        let v = by_ip(&srv, "10.0.0.1").await?;
        assert_eq!(v["registration"]["applicable"], true, "{v}");
        assert_eq!(v["registration"]["dialogs"], 1, "{v}");
        assert_eq!(
            v["registration"]["succeeded"], 1,
            "a REGISTER answered 200 is a successful registration: {v}"
        );
        Ok(())
    }

    /// A rejected REGISTER is counted as a failure and named, so the detail is
    /// one `diagnose_registration` away.
    #[tokio::test]
    async fn describe_endpoint_names_the_register_dialogs_that_failed() -> Result<(), TestError> {
        let srv = server_with(vec![
            register("bad-reg@test", "alice", ip(1), ip(2), base_ts()?)?,
            response(
                "bad-reg@test",
                403,
                "Forbidden",
                "REGISTER",
                ip(2),
                ip(1),
                base_ts()? + chrono::Duration::seconds(1),
            )?,
        ]);
        let v = by_ip(&srv, "10.0.0.1").await?;
        assert_eq!(v["registration"]["failed"], 1, "{v}");
        assert_eq!(v["registration"]["succeeded"], 0, "{v}");
        assert_eq!(
            v["registration"]["problem_call_ids"][0], "bad-reg@test",
            "the failing dialog has to be nameable, or the count is a dead \
             end: {v}"
        );
        Ok(())
    }

    /// The user part is case-sensitive per [RFC 3261 section 19.1.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-19.1.4), so a differently
    /// cased name is a different endpoint.
    #[tokio::test]
    async fn describe_endpoint_by_user_matches_the_uri_case_exactly() -> Result<(), TestError> {
        let srv = two_call_capture()?;
        let exact = json_of(
            &srv.describe_endpoint(Parameters(DescribeEndpointParams {
                ip: None,
                user: Some("alice".to_string()),
                limit: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(exact["dialogs"], 2, "alice placed two calls: {exact}");
        assert_eq!(exact["endpoint_kind"], "user", "{exact}");

        let wrong_case = json_of(
            &srv.describe_endpoint(Parameters(DescribeEndpointParams {
                ip: None,
                user: Some("Alice".to_string()),
                limit: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(
            wrong_case["dialogs"], 0,
            "RFC 3261 §19.1.4 makes the user part case-sensitive; folding it \
             would report one subscriber's traffic under another's name: \
             {wrong_case}"
        );
        Ok(())
    }

    /// A user lookup says findings are not selectable rather than returning an
    /// empty list that reads as "nothing found".
    #[tokio::test]
    async fn describe_endpoint_by_user_says_findings_are_not_selectable() -> Result<(), TestError> {
        let v = json_of(
            &two_call_capture()?
                .describe_endpoint(Parameters(DescribeEndpointParams {
                    ip: None,
                    user: Some("alice".to_string()),
                    limit: None,
                }))
                .await
                .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(
            v["findings"]["selectable"], false,
            "the alert engine files findings against a source IP; an empty list \
             here must not read as 'asked, nothing found': {v}"
        );
        assert!(v["findings"]["note"].as_str().is_some(), "{v}");
        Ok(())
    }

    /// An IP lookup on a server with nothing armed carries the note that says
    /// an empty list means nobody was watching.
    #[tokio::test]
    async fn describe_endpoint_says_when_no_detector_was_armed() -> Result<(), TestError> {
        let v = by_ip(&two_call_capture()?, "10.0.0.1").await?;
        assert_eq!(v["findings"]["selectable"], true, "{v}");
        assert_eq!(v["findings"]["total_matched"], 0, "{v}");
        assert!(
            v["findings"]["note"]
                .as_str()
                .is_some_and(|n| n.contains("nothing was watching")),
            "an empty findings list on an unarmed server must say so, or it \
             reads as a clean endpoint: {v}"
        );
        Ok(())
    }

    /// Exactly one selector. Neither and both are refused, not guessed.
    #[tokio::test]
    async fn describe_endpoint_refuses_zero_or_two_selectors() -> Result<(), TestError> {
        let srv = two_call_capture()?;
        for params in [
            DescribeEndpointParams::default(),
            DescribeEndpointParams {
                ip: Some("10.0.0.1".to_string()),
                user: Some("alice".to_string()),
                limit: None,
            },
            DescribeEndpointParams {
                ip: Some("not-an-address".to_string()),
                user: None,
                limit: None,
            },
        ] {
            let err = srv
                .describe_endpoint(Parameters(params.clone()))
                .await
                .err()
                .ok_or("an ambiguous or unparseable selector must be refused")?;
            assert_eq!(
                err.code,
                rmcp::model::ErrorCode::INVALID_PARAMS,
                "refused with the wrong code for {params:?}"
            );
        }
        Ok(())
    }

    /// The dialog page is bounded; the counts above it are not.
    #[tokio::test]
    async fn describe_endpoint_bounds_the_page_but_not_the_counts() -> Result<(), TestError> {
        let v = json_of(
            &two_call_capture()?
                .describe_endpoint(Parameters(DescribeEndpointParams {
                    ip: Some("10.0.0.1".to_string()),
                    user: None,
                    limit: Some(1),
                }))
                .await
                .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(
            v["dialogs"], 2,
            "the count must describe every match, not the page: {v}"
        );
        assert_eq!(
            v["recent_dialogs"].as_array().map(Vec::len),
            Some(1),
            "the page is what `limit` bounds: {v}"
        );
        assert_eq!(v["truncated"], true, "{v}");
        assert_eq!(
            v["recent_dialogs"][0]["call_id"], "bad@test",
            "newest first: an operator chasing a complaint wants what just \
             happened: {v}"
        );
        Ok(())
    }

    // ── top_talkers ──────────────────────────────────────────────────

    /// Call `top_talkers` and hand back its JSON payload.
    async fn talkers(srv: &SipnabMcp, by: &str) -> Result<serde_json::Value, TestError> {
        json_of(
            &srv.top_talkers(Parameters(TopTalkersParams {
                by: by.to_string(),
                limit: None,
                filter: None,
                named: None,
                prefix_digits: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )
    }

    /// The rows, as `(key, dialogs)` pairs in the order they came back.
    fn ranking(v: &serde_json::Value) -> Result<Vec<(String, u64)>, TestError> {
        Ok(v["talkers"]
            .as_array()
            .ok_or("talkers is an array")?
            .iter()
            .map(|row| {
                (
                    row["key"].as_str().unwrap_or_default().to_string(),
                    row["dialogs"].as_u64().unwrap_or_default(),
                )
            })
            .collect())
    }

    /// The busiest address is first, and an address that only RECEIVED is not
    /// ranked above one that sent.
    #[tokio::test]
    async fn top_talkers_by_ip_ranks_the_busiest_sender_first() -> Result<(), TestError> {
        let v = talkers(&two_call_capture()?, "ip").await?;
        let rows = ranking(&v)?;
        assert_eq!(
            rows.first().map(|(k, _)| k.as_str()),
            Some("10.0.0.1"),
            "the phone opened two of the three calls: {v}"
        );
        assert_eq!(
            rows.iter().find(|(k, _)| k == "10.0.0.1").map(|(_, n)| *n),
            Some(2),
            "two dialogs, not four messages: a talker counts a dialog once: {v}"
        );
        Ok(())
    }

    /// A dialog counts for BOTH ends, which is what separates this tool from
    /// `aggregate_dialogs`. The phone and the proxy each carry the same two
    /// dialogs, so the rows sum above `total_matched`.
    #[tokio::test]
    async fn top_talkers_credits_a_dialog_to_every_participant() -> Result<(), TestError> {
        let v = talkers(&two_call_capture()?, "ip").await?;
        let rows = ranking(&v)?;
        let phone = rows.iter().find(|(k, _)| k == "10.0.0.1").map(|(_, n)| *n);
        let proxy = rows.iter().find(|(k, _)| k == "10.0.0.2").map(|(_, n)| *n);
        assert_eq!(phone, Some(2), "the phone sent in both of its calls: {v}");
        assert_eq!(
            proxy,
            Some(2),
            "the proxy answered both, so both are its dialogs too: {v}"
        );
        assert_eq!(v["total_matched"], 3, "three dialogs in the store: {v}");
        let summed: u64 = rows.iter().map(|(_, n)| *n).sum();
        assert!(
            summed > 3,
            "the rows must NOT partition the dialogs -- a call has two ends: {v}"
        );
        Ok(())
    }

    /// INVITE outcomes are attributed per talker: one answered, one 403.
    #[tokio::test]
    async fn top_talkers_reports_invite_outcomes_per_talker() -> Result<(), TestError> {
        let v = talkers(&two_call_capture()?, "ip").await?;
        let row = v["talkers"]
            .as_array()
            .ok_or("talkers is an array")?
            .iter()
            .find(|r| r["key"] == "10.0.0.1")
            .cloned()
            .ok_or("the phone is ranked")?;
        assert_eq!(row["invites"], 2, "{row}");
        assert_eq!(row["answered"], 1, "one call reached 200: {row}");
        assert_eq!(row["failed"], 1, "the other reached 403: {row}");
        Ok(())
    }

    /// Banners rank by the software that sent them, and the value is fenced
    /// because a `User-Agent` is a string a stranger chose.
    #[tokio::test]
    async fn top_talkers_by_ua_ranks_banners_and_fences_them() -> Result<(), TestError> {
        let v = talkers(&two_call_capture()?, "ua").await?;
        let rows = ranking(&v)?;
        let phone = rows
            .iter()
            .find(|(k, _)| k.contains("Phone/1.0"))
            .map(|(_, n)| *n);
        assert_eq!(phone, Some(2), "the phone's banner is on both calls: {v}");
        let fenced = rows
            .iter()
            .find(|(k, _)| k.contains("Phone/1.0"))
            .map(|(k, _)| k.clone())
            .unwrap_or_default();
        assert_ne!(
            fenced, "Phone/1.0",
            "a banner reaches a model fenced, exactly as a row fences it: {v}"
        );
        Ok(())
    }

    /// The dialed number's leading digits make one bucket per dialog, and a
    /// destination that is a name rather than a number is named rather than
    /// dropped.
    #[tokio::test]
    async fn top_talkers_by_prefix_buckets_the_dialed_number() -> Result<(), TestError> {
        let srv = server_with(vec![
            numeric_invite("n1@test", "15551234", ip(1), ip(2), base_ts()?)?,
            numeric_invite(
                "n2@test",
                "+15559999",
                ip(1),
                ip(2),
                base_ts()? + chrono::Duration::seconds(1),
            )?,
            numeric_invite(
                "n3@test",
                "16135551212",
                ip(1),
                ip(2),
                base_ts()? + chrono::Duration::seconds(2),
            )?,
            invite(
                "named@test",
                "alice",
                ip(1),
                ip(2),
                "Phone/1.0",
                base_ts()? + chrono::Duration::seconds(3),
            )?,
        ]);
        let v = talkers(&srv, "prefix").await?;
        let rows = ranking(&v)?;

        assert_eq!(
            rows.first().map(|(k, n)| (k.as_str(), *n)),
            Some(("1555", 2)),
            "the two 1555 numbers share a bucket, and the `+` does not split \
             one destination in two: {v}"
        );
        assert!(
            rows.iter().any(|(k, n)| k == "1613" && *n == 1),
            "the third number is its own prefix: {v}"
        );
        assert!(
            rows.iter().any(|(k, _)| k == "(non-numeric)"),
            "a destination with no digits is named, not dropped: {v}"
        );
        let summed: u64 = rows.iter().map(|(_, n)| *n).sum();
        assert_eq!(
            summed,
            v["total_matched"].as_u64().unwrap_or_default(),
            "a dialog has ONE dialed number, so prefix rows do partition: {v}"
        );
        Ok(())
    }

    /// `limit` bounds the rows and says so, while `distinct_talkers` keeps
    /// describing every talker.
    #[tokio::test]
    async fn top_talkers_limit_bounds_rows_without_hiding_the_total() -> Result<(), TestError> {
        let srv = two_call_capture()?;
        let v = json_of(
            &srv.top_talkers(Parameters(TopTalkersParams {
                by: "ip".to_string(),
                limit: Some(1),
                filter: None,
                named: None,
                prefix_digits: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(v["talkers"].as_array().map(Vec::len), Some(1), "{v}");
        assert_eq!(v["truncated"], true, "{v}");
        assert!(
            v["distinct_talkers"].as_u64().unwrap_or_default() > 1,
            "the count above the page describes every talker: {v}"
        );
        Ok(())
    }

    /// A filter narrows which dialogs count, so "who is failing" is one call.
    #[tokio::test]
    async fn top_talkers_honors_the_filter() -> Result<(), TestError> {
        let srv = two_call_capture()?;
        let v = json_of(
            &srv.top_talkers(Parameters(TopTalkersParams {
                by: "ip".to_string(),
                limit: None,
                filter: Some("response_code == 403".to_string()),
                named: None,
                prefix_digits: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(
            v["total_matched"], 1,
            "only the rejected call matches the filter: {v}"
        );
        assert_eq!(
            ranking(&v)?
                .iter()
                .find(|(k, _)| k == "10.0.0.1")
                .map(|(_, n)| *n),
            Some(1),
            "and the phone is credited with exactly that one: {v}"
        );
        Ok(())
    }

    /// An unknown dimension is refused by name rather than silently ranked by
    /// something else.
    #[tokio::test]
    async fn top_talkers_refuses_an_unknown_dimension() -> Result<(), TestError> {
        let err = two_call_capture()?
            .top_talkers(Parameters(TopTalkersParams {
                by: "codec".to_string(),
                limit: None,
                filter: None,
                named: None,
                prefix_digits: None,
            }))
            .await
            .err()
            .ok_or("an unknown dimension is refused")?;
        assert!(
            err.message.contains("ip, ua, prefix"),
            "the refusal must name the vocabulary: {}",
            err.message
        );
        Ok(())
    }

    /// A zero-digit prefix is refused: it is one bucket for every
    /// destination, so the ranking would have a single meaningless row.
    #[tokio::test]
    async fn top_talkers_refuses_a_zero_width_prefix() -> Result<(), TestError> {
        let err = two_call_capture()?
            .top_talkers(Parameters(TopTalkersParams {
                by: "prefix".to_string(),
                limit: None,
                filter: None,
                named: None,
                prefix_digits: Some(0),
            }))
            .await
            .err()
            .ok_or("a zero-width prefix is refused")?;
        assert!(
            err.message.contains("prefix_digits"),
            "the refusal must name the parameter: {}",
            err.message
        );
        Ok(())
    }

    /// MCP-07: each refusal carries the `data.reason` the documented taxonomy
    /// defines (docs/mcp-tools.md), with `param` and, for a choice,
    /// `valid_values`. These four answered `invalid_value`.
    #[tokio::test]
    async fn endpoint_refusals_carry_the_documented_reason() -> Result<(), TestError> {
        let data = |e: rmcp::ErrorData| e.data.unwrap_or_default();
        let srv = two_call_capture()?;
        let endpoint = |ip: Option<&str>, user: Option<&str>| DescribeEndpointParams {
            ip: ip.map(str::to_string),
            user: user.map(str::to_string),
            limit: None,
        };
        let talkers = |by: &str, prefix_digits: Option<u32>| TopTalkersParams {
            by: by.to_string(),
            limit: None,
            filter: None,
            named: None,
            prefix_digits,
        };

        let neither = data(
            srv.describe_endpoint(Parameters(endpoint(None, None)))
                .await
                .err()
                .ok_or("neither is refused")?,
        );
        assert_eq!(neither["reason"], "missing_param", "{neither}");
        let both = data(
            srv.describe_endpoint(Parameters(endpoint(Some("192.0.2.1"), Some("alice"))))
                .await
                .err()
                .ok_or("both are refused")?,
        );
        assert_eq!(both["reason"], "conflicting_params", "{both}");
        let bad_ip = data(
            srv.describe_endpoint(Parameters(endpoint(Some("nope"), None)))
                .await
                .err()
                .ok_or("a bad address is refused")?,
        );
        assert_eq!(bad_ip["reason"], "invalid_value", "{bad_ip}");
        assert_eq!(bad_ip["param"], "ip", "{bad_ip}");

        let by = data(
            srv.top_talkers(Parameters(talkers("bogus", None)))
                .await
                .err()
                .ok_or("an unknown dimension is refused")?,
        );
        assert_eq!(by["reason"], "invalid_choice", "{by}");
        assert_eq!(by["param"], "by", "{by}");
        assert_eq!(
            by["valid_values"],
            serde_json::json!(["ip", "ua", "prefix"]),
            "{by}"
        );
        let digits = data(
            srv.top_talkers(Parameters(talkers("prefix", Some(0))))
                .await
                .err()
                .ok_or("a zero-width prefix is refused")?,
        );
        assert_eq!(digits["reason"], "invalid_value", "{digits}");
        assert_eq!(digits["param"], "prefix_digits", "{digits}");
        Ok(())
    }

    /// `share_pct` is null rather than zero on an empty capture: a zero there
    /// reads as a talker that was measured and found idle.
    #[tokio::test]
    async fn top_talkers_on_an_empty_capture_ranks_nobody() -> Result<(), TestError> {
        let v = talkers(&server_with(vec![]), "ip").await?;
        assert_eq!(v["total_matched"], 0, "{v}");
        assert_eq!(v["distinct_talkers"], 0, "{v}");
        assert_eq!(v["truncated"], false, "{v}");
        assert_eq!(
            v["talkers"].as_array().map(Vec::len),
            Some(0),
            "nothing to rank: {v}"
        );
        Ok(())
    }
}
