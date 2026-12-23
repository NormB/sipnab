// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Inspection tools: look at the SHAPE of something before fetching it.
//!
//! Both tools here answer a question an agent otherwise has to answer by
//! guessing and paying for the guess. `get_call_tree` says how many legs a call
//! actually has and how each was linked, so the agent knows whether one
//! `get_dialog` is the whole story or a quarter of it. `validate_filter` says
//! whether a Filter DSL expression parses and how many dialogs it selects,
//! which is the difference between one cheap call and a page fetch that comes
//! back empty for a reason the agent cannot see.

use crate::mcp::errors::{self, Reason};
use crate::mcp::schema::{schema_for_input, schema_for_output};
use crate::mcp::server::SipnabMcp;
use crate::mcp::shape::resolve_limit_with_cap;
use crate::output::model::DialogSummary;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars::JsonSchema;
use rmcp::{tool, tool_router};
use serde::{Deserialize, Serialize};

/// Parameters for `get_call_tree`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CallTreeParams {
    /// Call-ID of any leg of the call. The walk is symmetric, so naming the
    /// B-leg returns the same tree as naming the A-leg, rooted differently.
    pub call_id: String,
    /// Maximum legs to return, root included. Clamped to the server's row cap.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// One leg of a call tree: a dialog, and how the walk reached it.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CallTreeLeg {
    /// Call-ID of this leg.
    pub call_id: String,
    /// Hops from the root. Zero for the root itself.
    pub depth: u32,
    /// The leg this one was correlated FROM. `None` for the root.
    pub parent_call_id: Option<String>,
    /// Confidence of the edge from the parent, 0-100. `None` for the root.
    pub score: Option<u8>,
    /// Which correlation strategy matched this edge. `None` for the root.
    pub strategy: Option<String>,
    /// How the edge was made: `decoded` (an OpenSIPS topology-hiding Call-ID
    /// decoded with the configured secret), `mapping` (an OpenSIPS
    /// `E_SIPNAB_TH_MAP` event named both legs), `header` (a SIP header both
    /// legs carry), `sdp` (the SDP origin) or `timing` (the guess). `None` for
    /// the root.
    pub method: Option<String>,
    /// Whether the edge is an identifier comparison rather than a guess.
    ///
    /// `None` for the root, which was named by the caller rather than matched.
    pub identifier_match: Option<bool>,
    /// Whether the walk continued THROUGH this leg.
    ///
    /// False on a leg reached by `timing_heuristic`, and on any leg the row cap
    /// cut the walk short of. Reported rather than left implicit because the
    /// two produce the same shape — a leaf — for opposite reasons, and an agent
    /// deciding whether the tree is complete needs to tell them apart.
    pub followed: bool,
    /// This leg's own OpenSIPS topology-hiding status: `decoded`,
    /// `no_secret`, `undecodable`, `unmatched`, `mapped` or `conflict`.
    /// `None` when the leg is not a hidden leg.
    pub th_callid: Option<crate::sip::dialog_store::ThCallidStatus>,
    /// The dialog itself, with its capture-derived free text fenced.
    pub dialog: DialogSummary,
}

/// Response of `get_call_tree`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CallTreeResponse {
    /// Schema version of this response shape.
    pub schema_version: u32,
    /// Call-ID the walk started from, echoed verbatim.
    pub root_call_id: String,
    /// Every leg found, ordered by depth then creation time.
    pub legs: Vec<CallTreeLeg>,
    /// Number of legs returned, root included.
    pub total_legs: usize,
    /// Deepest hop count reached.
    pub max_depth: u32,
    /// True when the row cap stopped the walk before it ran out of legs.
    pub truncated: bool,
    /// How many edges in the tree are `timing_heuristic` guesses.
    ///
    /// Zero means every link is an identifier both legs carried.
    pub heuristic_edges: usize,
    /// Total SIP messages across every leg — the size of the merged ladder the
    /// TUI's extended flow renders.
    pub total_messages: usize,
    /// Earliest leg creation time in the tree, RFC 3339.
    pub first_activity: Option<String>,
    /// Latest leg update time in the tree, RFC 3339.
    pub last_activity: Option<String>,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// Parameters for `validate_filter`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ValidateFilterParams {
    /// The Filter DSL expression to compile and count, e.g.
    /// `state == Failed and rtp.mos < 3.5`. Diagnostic aliases such as
    /// `problems` expand the same way they do in `list_dialogs`.
    /// Values may be bare or quoted.
    pub expr: String,
}

/// Response of `validate_filter`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ValidateFilterResponse {
    /// Schema version of this response shape.
    pub schema_version: u32,
    /// The expression as submitted, echoed verbatim.
    pub expr: String,
    /// Whether the expression compiled.
    pub valid: bool,
    /// The parser's own message when it did not. `None` when it did.
    pub error: Option<String>,
    /// Where the parser stopped: the 0-based character column in `expr` with
    /// its leading and trailing whitespace removed, the number `error` prints
    /// after `at position`. `None` when the expression compiled, when the
    /// parser names no place (an empty expression, an undefined `@name`, a
    /// depth or size limit), and when the error is inside the expansion of an
    /// alias or an `@name`. The `position` `GET /v1/filters/validate` reports.
    pub position: Option<usize>,
    /// Dialogs the expression selects. `None` when the expression did not
    /// compile — a zero there would read as "parsed, matched nothing".
    pub total_matched: Option<usize>,
    /// Dialogs in the store the expression was run against.
    ///
    /// The denominator, and it is returned even on a parse failure: `0` matches
    /// out of `0` dialogs is an empty capture, `0` out of `4000` is an
    /// expression that selects nothing, and no single number distinguishes
    /// them.
    pub total_dialogs: usize,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

#[tool_router(router = inspect_router, vis = "pub(crate)")]
impl SipnabMcp {
    /// Walk the whole call, not one leg of it.
    ///
    /// The TUI has had this since the `x` key: take a dialog, pull in the legs
    /// that correlate with it, and show them as one call. Nothing on the MCP
    /// surface reached it. `find_correlated` answers one hop from one Call-ID
    /// and returns bare identifiers; a carrier call crossing an SBC and a PBX
    /// is three or four dialogs deep, and reassembling it meant the agent
    /// calling `find_correlated` on each result and stitching the graph itself.
    ///
    /// # Why the walk stops at a timing guess
    ///
    /// [`CorrelationReason::strategy`] splits the seven strategies into
    /// identifier comparisons and one guess. The walk expands identifier edges
    /// transitively and treats a `timing_heuristic` match as a LEAF.
    ///
    /// Chaining guesses is not a smaller version of the same answer, it is a
    /// different answer: the timing heuristic links two INVITE dialogs that
    /// share an endpoint IP and started within the leg-correlation window, so
    /// on a proxy carrying ten calls a second every dialog is within a guess of
    /// every other. Expanded transitively that is not a call tree, it is the
    /// capture. Each such edge is still REPORTED, with `followed: false`, so an
    /// agent that wants the next hop can call `get_call_tree` again rooted
    /// there and see for itself what it is buying.
    ///
    /// [`CorrelationReason::strategy`]: crate::sip::dialog_store::CorrelationReason::strategy
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `call_id` names no dialog in the store.
    /// An unknown root is a different answer from a call with no other legs,
    /// and returning an empty tree for both would collapse them.
    #[tool(
        name = "get_call_tree",
        description = "Returns every leg of one call as a tree: the named \
                       dialog, the legs correlated to it, the legs correlated \
                       to those, each with its parent, depth, score and the \
                       strategy that matched the edge. Identifier matches are \
                       walked transitively; a timing_heuristic edge is reported \
                       with followed=false and not walked, because it is \
                       inferred from endpoint overlap and elapsed time rather \
                       than from a value both legs carry. Multi-leg is the \
                       normal case behind a B2BUA, SBC or PBX, where \
                       get_dialog returns one quarter of the call.",
        input_schema = schema_for_input::<CallTreeParams>(),
        output_schema = schema_for_output::<CallTreeResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn get_call_tree(
        &self,
        Parameters(params): Parameters<CallTreeParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);

        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The tree and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            // The one walk, shared with the REST tree route so they cannot
            // disagree about the shape of a call. This tool attaches the fenced
            // dialog projection to each leg the walk found.
            let tree = ds.correlation_tree(&params.call_id, limit).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;

            let legs: Vec<CallTreeLeg> = tree
                .legs
                .iter()
                .filter_map(|leg| {
                    // Every leg's Call-ID came from the store under this same
                    // read lock, so the lookup succeeds; a leg whose dialog
                    // vanished is skipped rather than rendered empty.
                    let dialog = ds.get(&leg.call_id)?;
                    Some(CallTreeLeg {
                        call_id: leg.call_id.clone(),
                        depth: leg.depth,
                        parent_call_id: leg.parent_call_id.clone(),
                        score: leg.score,
                        strategy: leg.strategy.map(str::to_string),
                        method: leg.method.map(|m| m.as_str().to_string()),
                        identifier_match: leg.identifier_match,
                        followed: leg.followed,
                        th_callid: leg.th_callid,
                        dialog: crate::mcp::shape::fenced_dialog_summary(dialog),
                    })
                })
                .collect();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);

            CallTreeResponse {
                schema_version: 1,
                root_call_id: params.call_id.clone(),
                total_legs: legs.len(),
                legs,
                max_depth: tree.max_depth,
                truncated: tree.truncated,
                heuristic_edges: tree.heuristic_edges,
                total_messages: tree.total_messages,
                first_activity: tree.first_activity.map(|t| t.to_rfc3339()),
                last_activity: tree.last_activity.map(|t| t.to_rfc3339()),
                capture_identity,
            }
        };

        Ok(CallToolResult::success(vec![
            ContentBlock::json(payload)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }

    /// The `[filters]` table this run started with: each entry's name and
    /// its definition as the config file writes it.
    ///
    /// The names are what every filtering tool's `named` argument takes and
    /// what `@name` refers to inside a `filter`, so an agent can learn the
    /// operator's vocabulary instead of guessing it. The answer is the one
    /// `GET /v1/filters` serializes. It reads no capture store, so it sits
    /// before `validate_filter` here: the completeness test's source scan
    /// reads each tool from its attribute to the next tool's, and the last
    /// tool in a file would take in the store-reading helper below.
    ///
    /// # Errors
    ///
    /// Nothing this tool raises. A `Result` is kept because the response
    /// serializer returns one.
    #[tool(
        name = "list_named_filters",
        description = "Lists the operator's named filters (the [filters] \
                       table): each name and its definition as written. Pass \
                       a name as `named` to a tool that takes `filter`, or \
                       write `@name` inside a filter.",
        output_schema = schema_for_output::<
            crate::output::query::named_filters::NamedFilterList,
        >(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_named_filters(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        // No untrusted-data note: the definitions are the operator's own
        // config, and nothing here was read off the wire.
        Ok(CallToolResult::success(vec![ContentBlock::json(
            crate::output::query::named_filters::named_filter_list(
                &crate::sip::named_filters::installed(),
            ),
        )?]))
    }

    /// Compile a Filter DSL expression and count what it selects, returning
    /// neither rows nor a tool failure.
    ///
    /// A malformed filter reaches every other tool as `invalid_params`, which
    /// is right there and wrong here: the whole point of this tool is to be
    /// told what is wrong with an expression, and an error response carries the
    /// message where a model is least likely to act on it. So a parse failure
    /// is a SUCCESSFUL call reporting `valid: false` with the parser's own
    /// text, and the only error this tool raises is one it did not expect.
    ///
    /// The count is the other half. `list_dialogs` already returns
    /// `total_matched`, but reaching it means paying for a page of fenced
    /// summaries; iterating on an expression — widen it, narrow it, try the
    /// other field name — costs one page per attempt, and the rows are thrown
    /// away every time.
    ///
    /// # Errors
    ///
    /// Nothing this tool raises. A `Result` is kept because the response
    /// serializer returns one.
    #[tool(
        name = "validate_filter",
        description = "Compiles a Filter DSL expression and reports whether it \
                       parsed, the parser's message when it did not, and how \
                       many dialogs it selects — with no rows returned. A \
                       malformed expression comes back as valid=false rather \
                       than as a tool error. total_dialogs is the denominator, \
                       so zero matches on an empty capture is distinguishable \
                       from zero matches on a full one.",
        input_schema = schema_for_input::<ValidateFilterParams>(),
        output_schema = schema_for_output::<ValidateFilterResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn validate_filter(
        &self,
        Parameters(params): Parameters<ValidateFilterParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // The same compile step every other tool's `filter` goes through
        // (`compile_filter` is this step and the same refusal text), alias
        // and `@name` expansion included. A second parser here would validate
        // an expression that `list_dialogs` then rejects, which is worse than
        // no tool. Called directly so the parser's position is kept.
        let compiled = crate::sip::filter_request::check_expression(
            &params.expr,
            &crate::sip::named_filters::installed(),
            &self.alias_thresholds,
        );

        let payload = match compiled {
            Err(rejection) => {
                // Counted with no expression, which is the denominator alone,
                // so even a parse failure names the capture it was read against.
                let count = self.count_matching_dialogs(None);
                ValidateFilterResponse {
                    schema_version: 1,
                    expr: params.expr.clone(),
                    valid: false,
                    error: Some(crate::mcp::server::invalid_filter_message(
                        &params.expr,
                        &rejection.message,
                    )),
                    position: rejection.position,
                    total_matched: None,
                    total_dialogs: count.total,
                    capture_identity: count.capture_identity,
                }
            }
            Ok(expr) => {
                let count = self.count_matching_dialogs(Some(&expr));
                ValidateFilterResponse {
                    schema_version: 1,
                    expr: params.expr.clone(),
                    valid: true,
                    error: None,
                    position: None,
                    total_matched: Some(count.matched),
                    total_dialogs: count.total,
                    capture_identity: count.capture_identity,
                }
            }
        };

        // No untrusted-data note: this response carries the caller's own
        // expression and two integers, and nothing read off the wire.
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }
}

impl SipnabMcp {
    /// Count dialogs matching `expr`, and how many there were to match.
    ///
    /// Deliberately not `dialog_page`: that one exists to build a PAGE — it
    /// sorts, applies a cursor and projects every survivor into a fenced
    /// summary — and `validate_filter` throws all three away. What is shared is
    /// the part that has to agree, which is the predicate: the same
    /// [`FilterExpr::matches_dialog`], the same per-dialog stream slice, and
    /// the same two run-level facts (`CaptureMedia`, `MosDelay`) read once for
    /// the whole scan rather than per dialog.
    ///
    /// # Arguments
    ///
    /// * `expr` — the compiled expression, or `None` to count everything.
    ///
    /// # Returns
    ///
    /// A [`FilterCount`] over the whole store; no cursor, no truncation.
    ///
    /// [`FilterExpr::matches_dialog`]: crate::sip::dsl::FilterExpr::matches_dialog
    fn count_matching_dialogs(&self, expr: Option<&crate::sip::dsl::FilterExpr>) -> FilterCount {
        // Capture lock first, stores second, all three held together — see
        // `CaptureState`. The counts and the identity stamped on them must
        // describe one capture.
        let state = self.capture.read();
        let ds = self.dialog_store.read();
        let ss = self.stream_store.read();
        let total = ds.len();
        let capture_identity = state.identity.etag(ds.generation(), ss.generation());
        let Some(expr) = expr else {
            return FilterCount {
                matched: total,
                total,
                capture_identity,
            };
        };

        // Grouped once. `streams_for` walks the whole stream store per call, so
        // calling it inside a scan of every dialog is quadratic.
        let mut by_call: std::collections::HashMap<&str, Vec<&crate::rtp::stream::RtpStream>> =
            std::collections::HashMap::new();
        for s in ss.iter() {
            if let Some(id) = s.associated_dialog.as_deref() {
                by_call.entry(id).or_default().push(s);
            }
        }
        const NO_STREAMS: &[&crate::rtp::stream::RtpStream] = &[];
        let capture = crate::rtp::diagnosis::CaptureMedia::of_store(&ss);
        let delay = crate::rtp::quality::MosDelay::from_capture(&ss);

        let matched = ds
            .iter()
            .filter(|d| {
                let streams = by_call
                    .get(d.call_id.as_str())
                    .map_or(NO_STREAMS, Vec::as_slice);
                expr.matches_dialog(d, streams, capture, delay)
            })
            .count();
        FilterCount {
            matched,
            total,
            capture_identity,
        }
    }
}

/// What [`SipnabMcp::count_matching_dialogs`] counted, and over which capture.
struct FilterCount {
    /// Dialogs the expression selects.
    matched: usize,
    /// Dialogs in the store.
    total: usize,
    /// The capture both counts were read from.
    capture_identity: crate::provenance::CaptureEtag,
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

    /// 127.0.0.1 as an `IpAddr`.
    fn localhost() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// A fixed base timestamp, so every fixture is deterministic.
    fn base_ts() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_718_452_800) // 2024-06-15T12:00:00Z
    }

    /// Parse `raw` as SIP between localhost endpoints at `ts`.
    fn parse_at(
        raw: &[u8],
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        Ok(parse_sip(
            raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            crate::capture::parse::TransportProto::Udp,
        )
        .map_err(|e| format!("the fixture parses: {e:?}"))?)
    }

    /// An INVITE for `call_id` carrying one extra header, at `ts`.
    ///
    /// The Via branch is derived from the Call-ID so two fixtures never share
    /// one: a `via_branch` match would otherwise be what a `Session-ID` test is
    /// really observing.
    fn invite(
        call_id: &str,
        extra: &[&str],
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let mut headers = vec![
            format!("Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{call_id}"),
            "From: Alice <sip:alice@example.com>;tag=t1".to_string(),
            "To: <sip:bob@example.com>".to_string(),
            format!("Call-ID: {call_id}"),
            "CSeq: 1 INVITE".to_string(),
            "Content-Length: 0".to_string(),
        ];
        headers.extend(extra.iter().map(|h| (*h).to_string()));
        let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
        parse_at(
            &build_sip("INVITE sip:bob@example.com SIP/2.0", &refs, b""),
            ts,
        )
    }

    /// A server over a store holding the given messages.
    ///
    /// The chain fixtures correlate through `X-Call-ID`, which is no longer a
    /// built-in default (RFC 6648: sipnab picks no `X-` name for an operator),
    /// so these tests configure it the way an estate that stamps it would.
    fn server_with(messages: Vec<crate::sip::SipMessage>) -> SipnabMcp {
        let mut store =
            DialogStore::new(100, false).with_xcid_headers(vec!["X-Call-ID".to_string()]);
        for m in messages {
            store.process_message(m);
        }
        SipnabMcp::new(
            Arc::new(RwLock::new(store)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        )
    }

    /// T13 (MCP `get_call_tree`): a topology-hidden call is one tree, its
    /// edge says `decoded`, and the walk follows it as an identifier match.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn get_call_tree_follows_a_decoded_topology_hiding_edge() -> Result<(), TestError> {
        let (ds, caller, hidden) = crate::test_utils::th_hidden_call_store("right", Some("right"))?;
        let srv = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let v = json_of(
            &srv.get_call_tree(Parameters(CallTreeParams {
                call_id: caller.clone(),
                limit: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        let legs = v["legs"].as_array().ok_or("legs is an array")?;
        let edge = legs
            .iter()
            .find(|l| l["call_id"] == hidden.as_str())
            .ok_or("the hidden leg is in the tree")?;
        assert_eq!(edge["strategy"], "th_callid_decoded", "{v}");
        assert_eq!(edge["method"], "decoded", "{v}");
        assert_eq!(edge["identifier_match"], true, "{v}");
        assert_eq!(edge["followed"], true, "{v}");
        assert_eq!(
            edge["th_callid"], "decoded",
            "the hidden leg names its own topology-hiding status: {v}"
        );
        let root = legs.iter().find(|l| l["depth"] == 0).ok_or("root")?;
        assert!(root["method"].is_null(), "the root has no edge: {v}");
        assert!(
            root["th_callid"].is_null(),
            "the caller root is not a hidden leg: {v}"
        );
        Ok(())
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

    /// Three legs chained by `X-Call-ID`: a -> b -> c, where a and c share no
    /// header at all. One hop of `find_correlated` cannot see c from a.
    fn three_leg_chain() -> Result<SipnabMcp, TestError> {
        Ok(server_with(vec![
            invite("a@test", &[], base_ts())?,
            invite(
                "b@test",
                &["X-Call-ID: a@test"],
                base_ts() + chrono::Duration::seconds(60),
            )?,
            invite(
                "c@test",
                &["X-Call-ID: b@test"],
                base_ts() + chrono::Duration::seconds(120),
            )?,
        ]))
    }

    /// Two legs hanging off one root, an hour apart so nothing pairs them by
    /// timing. With the cap at two the walk has to abandon a leg it enqueued
    /// but never reached.
    fn one_root_two_children() -> Result<SipnabMcp, TestError> {
        Ok(server_with(vec![
            invite("root@test", &[], base_ts())?,
            invite(
                "kid1@test",
                &["X-Call-ID: root@test"],
                base_ts() + chrono::Duration::seconds(60),
            )?,
            invite(
                "kid2@test",
                &["X-Call-ID: root@test"],
                base_ts() + chrono::Duration::seconds(120),
            )?,
        ]))
    }

    // ── get_call_tree ─────────────────────────────────────────────────

    /// The whole point of the tool: the third leg is reachable only by
    /// following the second, so a one-hop answer misses it.
    #[tokio::test]
    async fn call_tree_reaches_a_leg_no_single_hop_can_see() -> Result<(), TestError> {
        let srv = three_leg_chain()?;
        let v = json_of(
            &srv.get_call_tree(Parameters(CallTreeParams {
                call_id: "a@test".to_string(),
                limit: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;

        let ids: Vec<&str> = v["legs"]
            .as_array()
            .ok_or("legs is an array")?
            .iter()
            .filter_map(|l| l["call_id"].as_str())
            .collect();
        assert_eq!(
            ids,
            vec!["a@test", "b@test", "c@test"],
            "the walk must be transitive: c@test names b@test, never a@test, so \
             only a second hop reaches it: {v}"
        );
        assert_eq!(v["max_depth"], 2, "c@test sits two hops from the root: {v}");
        assert_eq!(
            v["legs"][2]["parent_call_id"], "b@test",
            "the tree has to say which leg c@test was reached FROM: {v}"
        );
        assert_eq!(
            v["legs"][2]["strategy"], "x_call_id",
            "and by which strategy: {v}"
        );
        assert_eq!(
            v["heuristic_edges"], 0,
            "every edge here is an identifier match: {v}"
        );
        assert_eq!(
            v["total_messages"], 3,
            "the merged ladder is three messages, one per leg: {v}"
        );
        Ok(())
    }

    /// A timing-heuristic edge is REPORTED and not WALKED. Both halves matter:
    /// dropping it would hide a real link, walking it would let one busy second
    /// of traffic swallow the capture.
    #[tokio::test]
    async fn call_tree_reports_a_timing_edge_but_does_not_walk_through_it() -> Result<(), TestError>
    {
        // Three INVITEs a few hundred ms apart between the same endpoints and
        // sharing nothing else — the timing heuristic's exact shape.
        let srv = server_with(vec![
            invite("t1@test", &[], base_ts())?,
            invite(
                "t2@test",
                &[],
                base_ts() + chrono::Duration::milliseconds(200),
            )?,
            invite(
                "t3@test",
                &[],
                base_ts() + chrono::Duration::milliseconds(400),
            )?,
        ]);
        let v = json_of(
            &srv.get_call_tree(Parameters(CallTreeParams {
                call_id: "t1@test".to_string(),
                limit: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;

        let legs = v["legs"].as_array().ok_or("legs is an array")?;
        let heuristic: Vec<&serde_json::Value> = legs
            .iter()
            .filter(|l| l["strategy"] == "timing_heuristic")
            .collect();
        assert!(
            !heuristic.is_empty(),
            "a timing-heuristic leg must still be REPORTED, or the agent never \
             learns the link was suspected: {v}"
        );
        for leg in &heuristic {
            assert_eq!(
                leg["identifier_match"], false,
                "the guess must be labeled a guess: {v}"
            );
            assert_eq!(
                leg["followed"], false,
                "the walk must stop at a guess rather than chaining guesses: {v}"
            );
            assert_eq!(
                leg["depth"], 1,
                "a leg reached by a guess is a leaf, so nothing can sit under \
                 it: {v}"
            );
        }
        assert!(
            v["heuristic_edges"].as_u64().unwrap_or(0) > 0,
            "the count of guessed edges is what tells an agent how much of this \
             tree is inference: {v}"
        );
        Ok(())
    }

    /// The row cap bounds the answer AND says so, and a leg the cap stopped the
    /// walk short of is not reported as searched.
    #[tokio::test]
    async fn call_tree_truncates_at_the_limit_without_claiming_it_walked_further()
    -> Result<(), TestError> {
        let srv = one_root_two_children()?;
        let v = json_of(
            &srv.get_call_tree(Parameters(CallTreeParams {
                call_id: "root@test".to_string(),
                limit: Some(2),
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;

        assert_eq!(v["total_legs"], 2, "the cap includes the root: {v}");
        assert_eq!(
            v["truncated"], true,
            "a cut walk must say it was cut, or the tree reads as complete: {v}"
        );
        assert_eq!(
            v["legs"][1]["identifier_match"], true,
            "kid1@test is an identifier match, so `followed` cannot simply be \
             restating the strategy: {v}"
        );
        assert_eq!(
            v["legs"][1]["followed"], false,
            "the cap ended the walk while kid1@test was still queued, so it was \
             never expanded; reporting it as followed would claim its subtree \
             was searched and came back empty: {v}"
        );
        Ok(())
    }

    /// An unknown Call-ID is an error, not an empty tree — the two are
    /// different answers.
    #[tokio::test]
    async fn call_tree_rejects_an_unknown_call_id() -> Result<(), TestError> {
        let srv = three_leg_chain()?;
        let err = srv
            .get_call_tree(Parameters(CallTreeParams {
                call_id: "nope@test".to_string(),
                limit: None,
            }))
            .await
            .err()
            .ok_or("an unknown root must not return a tree")?;
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        Ok(())
    }

    /// A call with no other legs still returns itself, with no edge fields set.
    #[tokio::test]
    async fn call_tree_of_a_lone_dialog_is_the_dialog() -> Result<(), TestError> {
        let srv = server_with(vec![invite("lone@test", &[], base_ts())?]);
        let v = json_of(
            &srv.get_call_tree(Parameters(CallTreeParams {
                call_id: "lone@test".to_string(),
                limit: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(v["total_legs"], 1, "{v}");
        assert_eq!(v["max_depth"], 0, "{v}");
        assert!(v["legs"][0]["strategy"].is_null(), "{v}");
        assert_eq!(
            v["legs"][0]["followed"], true,
            "the root is always walked, even when the walk finds nothing: {v}"
        );
        Ok(())
    }

    /// Capture-derived free text in the leg summaries is fenced, and the
    /// response carries the provenance note that explains the marks.
    #[tokio::test]
    async fn call_tree_fences_the_capture_text_in_its_leg_summaries() -> Result<(), TestError> {
        let srv = three_leg_chain()?;
        let result = srv
            .get_call_tree(Parameters(CallTreeParams {
                call_id: "a@test".to_string(),
                limit: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?;
        let v = json_of(&result)?;
        assert_eq!(
            v["legs"][0]["dialog"]["from_user"],
            crate::mcp::shape::fence("alice"),
            "a From user is text the sender chose and must arrive fenced: {v}"
        );
        let note = crate::mcp::shape::untrusted_note();
        assert!(
            result
                .content
                .iter()
                .filter_map(|c| c.as_text())
                .any(|t| t.text == note),
            "a response carrying fenced text must carry the note that says what \
             the fence means"
        );
        Ok(())
    }

    // ── validate_filter ───────────────────────────────────────────────

    /// A malformed expression is a successful call reporting the parse error,
    /// never a tool failure.
    #[tokio::test]
    async fn validate_filter_returns_the_parse_error_rather_than_failing() -> Result<(), TestError>
    {
        let srv = three_leg_chain()?;
        let result = srv
            .validate_filter(Parameters(ValidateFilterParams {
                expr: "state = ".to_string(),
            }))
            .await
            .map_err(|e| format!("a bad expression must NOT make the tool fail: {e:?}"))?;
        let v = json_of(&result)?;
        assert_eq!(v["valid"], false, "{v}");
        assert!(
            v["error"].as_str().is_some_and(|e| !e.is_empty()),
            "the parser's own message is the whole product of this call: {v}"
        );
        assert!(
            v["total_matched"].is_null(),
            "a count for an expression that never compiled would read as \
             'parsed, matched nothing': {v}"
        );
        assert_eq!(
            v["total_dialogs"], 3,
            "the denominator is reported even on a parse failure: {v}"
        );
        Ok(())
    }

    /// A valid expression is counted against the store, with no rows returned.
    #[tokio::test]
    async fn validate_filter_counts_matches_without_returning_rows() -> Result<(), TestError> {
        let srv = three_leg_chain()?;
        let v = json_of(
            &srv.validate_filter(Parameters(ValidateFilterParams {
                expr: "call_id == \"b@test\"".to_string(),
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(v["valid"], true, "{v}");
        assert_eq!(
            v["total_matched"], 1,
            "exactly one of the three dialogs is b@test: {v}"
        );
        assert_eq!(v["total_dialogs"], 3, "{v}");
        assert!(
            v.get("dialogs").is_none() && v.get("legs").is_none(),
            "the tool exists to avoid paying for rows; it must not return \
             any: {v}"
        );
        Ok(())
    }

    /// Zero matches on a populated store is distinguishable from zero matches
    /// on an empty one, which is what `total_dialogs` is for.
    #[tokio::test]
    async fn validate_filter_separates_no_matches_from_no_dialogs() -> Result<(), TestError> {
        let populated = json_of(
            &three_leg_chain()?
                .validate_filter(Parameters(ValidateFilterParams {
                    expr: "call_id == \"absent@test\"".to_string(),
                }))
                .await
                .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        let empty = json_of(
            &server_with(Vec::new())
                .validate_filter(Parameters(ValidateFilterParams {
                    expr: "call_id == \"absent@test\"".to_string(),
                }))
                .await
                .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;

        assert_eq!(populated["total_matched"], 0, "{populated}");
        assert_eq!(empty["total_matched"], 0, "{empty}");
        assert_ne!(
            populated["total_dialogs"], empty["total_dialogs"],
            "both matched nothing; only the denominator tells an agent whether \
             the expression is wrong or the capture is empty"
        );
        Ok(())
    }

    /// The tool compiles through the same path `list_dialogs` does, so a
    /// diagnostic alias resolves here too.
    #[tokio::test]
    async fn validate_filter_accepts_the_same_aliases_the_other_tools_take() -> Result<(), TestError>
    {
        let v = json_of(
            &three_leg_chain()?
                .validate_filter(Parameters(ValidateFilterParams {
                    expr: "problems".to_string(),
                }))
                .await
                .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(
            v["valid"], true,
            "an alias `list_dialogs` accepts must not be reported as a syntax \
             error here, or the tool sends agents away from working filters: {v}"
        );
        Ok(())
    }

    // ── validate_filter: position ───────────────────────────────────

    /// The `validate_filter` payload for `expr` on the three-leg chain.
    async fn validated(expr: &str) -> Result<serde_json::Value, TestError> {
        json_of(
            &three_leg_chain()?
                .validate_filter(Parameters(ValidateFilterParams {
                    expr: expr.to_string(),
                }))
                .await
                .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )
    }

    #[tokio::test]
    async fn validate_filter_reports_the_parsers_position() -> Result<(), TestError> {
        let v = validated("state == InCall )").await?;
        assert_eq!(v["valid"], false, "{v}");
        assert_eq!(v["position"], 16, "the ')' column: {v}");
        Ok(())
    }

    #[tokio::test]
    async fn validate_filter_position_is_null_when_valid() -> Result<(), TestError> {
        let v = validated("method == INVITE").await?;
        assert_eq!(v["valid"], true, "{v}");
        assert!(v["position"].is_null(), "no place: {v}");
        assert!(
            v.get("position").is_some(),
            "present as null, not absent: {v}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn validate_filter_position_counts_characters() -> Result<(), TestError> {
        let v = validated("from.user == 'é' )").await?;
        assert_eq!(v["position"], 17, "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn validate_filter_position_ignores_leading_whitespace() -> Result<(), TestError> {
        let v = validated("   state == InCall )").await?;
        assert_eq!(v["position"], 16, "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn validate_filter_position_is_null_for_an_undefined_name() -> Result<(), TestError> {
        let v = validated("@nope").await?;
        assert_eq!(v["valid"], false, "{v}");
        assert!(v["position"].is_null(), "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn validate_filter_position_is_null_for_an_empty_expression() -> Result<(), TestError> {
        let v = validated("").await?;
        assert_eq!(v["valid"], false, "{v}");
        assert!(v["position"].is_null(), "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn validate_filter_position_is_null_inside_an_expansion() -> Result<(), TestError> {
        let v = validated("@problems )").await?;
        assert_eq!(v["valid"], false, "{v}");
        assert!(v["position"].is_null(), "a column in the expansion: {v}");
        Ok(())
    }

    /// The error text keeps its shape: `invalid filter '<expr>': ` and the
    /// parser's message, as before the position was added.
    #[tokio::test]
    async fn validate_filter_error_text_is_unchanged() -> Result<(), TestError> {
        let expr = "state == InCall )";
        let v = validated(expr).await?;
        let parser = match crate::sip::dsl::parse_filter(expr, &Default::default()) {
            Ok(_) => return Err("the parser accepted it".into()),
            Err(e) => e.to_string(),
        };
        assert_eq!(
            v["error"],
            format!("invalid filter '{expr}': {parser}"),
            "the established text"
        );
        Ok(())
    }

    /// The MCP position and the REST validation's position are one number,
    /// for every expression.
    #[tokio::test]
    async fn validate_filter_position_matches_the_rest_validation() -> Result<(), TestError> {
        for expr in [
            "state == InCall )",
            "method ==",
            ") x",
            "from.user == 'é' )",
            "@nope",
            "",
            "problems",
            "(method == INVITE",
        ] {
            let v = validated(expr).await?;
            let rest = crate::output::query::named_filters::filter_validation(
                expr,
                &crate::sip::named_filters::installed(),
                &Default::default(),
            );
            assert_eq!(
                v["position"],
                serde_json::to_value(rest.position)?,
                "'{expr}': {v}"
            );
            assert_eq!(v["valid"], rest.valid, "'{expr}'");
        }
        Ok(())
    }

    #[tokio::test]
    async fn validate_filter_position_is_zero_at_the_start() -> Result<(), TestError> {
        let v = validated(") state == InCall").await?;
        assert_eq!(v["position"], 0, "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn validate_filter_still_counts_when_it_reports_a_position() -> Result<(), TestError> {
        let v = validated("state == InCall )").await?;
        assert_eq!(v["total_dialogs"], 3, "the denominator stays: {v}");
        assert!(v["total_matched"].is_null(), "{v}");
        Ok(())
    }

    #[test]
    fn validate_filter_output_schema_declares_position() -> Result<(), TestError> {
        let router = SipnabMcp::inspect_router();
        let tool = router.get("validate_filter").ok_or("registered")?;
        let schema = serde_json::to_value(tool.output_schema.as_ref().ok_or("an output schema")?)?;
        assert!(
            schema["properties"]["position"].is_object(),
            "position is declared: {schema}"
        );
        Ok(())
    }

    // ── list_named_filters ──────────────────────────────────────────

    #[tokio::test]
    async fn list_named_filters_is_empty_with_no_table() -> Result<(), TestError> {
        let v = json_of(
            &three_leg_chain()?
                .list_named_filters()
                .await
                .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        assert_eq!(
            v,
            serde_json::json!({"schema_version": 1, "filters": []}),
            "no entries"
        );
        Ok(())
    }

    #[tokio::test]
    async fn list_named_filters_answers_the_rest_list() -> Result<(), TestError> {
        let v = json_of(
            &three_leg_chain()?
                .list_named_filters()
                .await
                .map_err(|e| format!("the call succeeds: {e:?}"))?,
        )?;
        let rest = crate::output::query::named_filters::named_filter_list(
            &crate::sip::named_filters::installed(),
        );
        assert_eq!(
            v,
            serde_json::to_value(rest)?,
            "one answer on both surfaces"
        );
        Ok(())
    }

    #[test]
    fn list_named_filters_is_registered_and_annotated_read_only() -> Result<(), TestError> {
        let router = SipnabMcp::inspect_router();
        let tool = router
            .get("list_named_filters")
            .ok_or("list_named_filters must be registered")?;
        let annotations = tool.annotations.as_ref().ok_or("annotated")?;
        assert_eq!(annotations.read_only_hint, Some(true), "read-only");
        assert_eq!(annotations.open_world_hint, Some(false), "closed world");
        assert!(tool.output_schema.is_some(), "an output schema");
        Ok(())
    }

    // ── `named` on every tool that takes a `filter` ─────────────────

    /// The tools that take a `filter`, with the arguments each also needs.
    fn filter_tools() -> Vec<(&'static str, serde_json::Value)> {
        let mut tools = vec![
            ("list_dialogs", serde_json::json!({})),
            (
                "aggregate_dialogs",
                serde_json::json!({"group_by": "state"}),
            ),
            ("find_problems", serde_json::json!({})),
            (
                "search_by_time",
                serde_json::json!({"start": "2024-06-15T00:00:00Z"}),
            ),
            ("top_talkers", serde_json::json!({"by": "ip"})),
            ("group_dialogs", serde_json::json!({"by": "state"})),
        ];
        if cfg!(feature = "vcon") {
            tools.push(("export_vcon", serde_json::json!({})));
        }
        tools
    }

    /// Call `tool` with `base` plus `extra`: the payload, or the error.
    async fn call_tool(
        srv: &SipnabMcp,
        tool: &str,
        base: &serde_json::Value,
        extra: serde_json::Value,
    ) -> Result<Result<serde_json::Value, rmcp::ErrorData>, TestError> {
        let mut args = base.clone();
        let (Some(args_map), Some(extra_map)) = (args.as_object_mut(), extra.as_object()) else {
            return Err("arguments are objects".into());
        };
        for (k, v) in extra_map {
            args_map.insert(k.clone(), v.clone());
        }
        let result = match tool {
            "list_dialogs" => {
                srv.list_dialogs(Parameters(serde_json::from_value(args)?))
                    .await
            }
            "aggregate_dialogs" => {
                srv.aggregate_dialogs(Parameters(serde_json::from_value(args)?))
                    .await
            }
            "find_problems" => {
                srv.find_problems(Parameters(serde_json::from_value(args)?))
                    .await
            }
            "search_by_time" => {
                srv.search_by_time(Parameters(serde_json::from_value(args)?))
                    .await
            }
            "top_talkers" => {
                srv.top_talkers(Parameters(serde_json::from_value(args)?))
                    .await
            }
            "group_dialogs" => {
                srv.group_dialogs(Parameters(serde_json::from_value(args)?))
                    .await
            }
            #[cfg(feature = "vcon")]
            "export_vcon" => {
                srv.export_vcon(Parameters(serde_json::from_value(args)?))
                    .await
            }
            other => return Err(format!("no tool {other} in this table").into()),
        };
        Ok(match result {
            Ok(r) => Ok(json_of(&r)?),
            Err(e) => Err(e),
        })
    }

    /// The refusal `tool` gives for `extra`, which must be one.
    async fn refusal(
        tool: &str,
        base: &serde_json::Value,
        extra: serde_json::Value,
    ) -> Result<rmcp::ErrorData, TestError> {
        match call_tool(&three_leg_chain()?, tool, base, extra).await? {
            Ok(v) => Err(format!("{tool} answered: {v}").into()),
            Err(e) => Ok(e),
        }
    }

    #[tokio::test]
    async fn named_alias_answers_what_filter_alias_answers_on_every_tool() -> Result<(), TestError>
    {
        let srv = three_leg_chain()?;
        for (tool, base) in filter_tools() {
            for alias in ["problems", "one-way"] {
                let by_name =
                    call_tool(&srv, tool, &base, serde_json::json!({"named": alias})).await?;
                let by_filter =
                    call_tool(&srv, tool, &base, serde_json::json!({"filter": alias})).await?;
                assert_eq!(
                    by_name.map_err(|e| e.message.to_string()),
                    by_filter.map_err(|e| e.message.to_string()),
                    "{tool}: named={alias} is filter={alias}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn named_narrows_the_dialog_list() -> Result<(), TestError> {
        let srv = three_leg_chain()?;
        let base = serde_json::json!({});
        let all = call_tool(&srv, "list_dialogs", &base, serde_json::json!({}))
            .await?
            .map_err(|e| e.message.to_string())?;
        let narrowed = call_tool(
            &srv,
            "list_dialogs",
            &base,
            serde_json::json!({"named": "one-way"}),
        )
        .await?
        .map_err(|e| e.message.to_string())?;
        let by_filter = call_tool(
            &srv,
            "list_dialogs",
            &base,
            serde_json::json!({"filter": "one_way == true"}),
        )
        .await?
        .map_err(|e| e.message.to_string())?;
        assert_eq!(
            narrowed["total_matched"], by_filter["total_matched"],
            "{narrowed}"
        );
        assert_eq!(all["total_matched"], 3, "{all}");
        Ok(())
    }

    #[tokio::test]
    async fn filter_and_named_together_are_refused_on_every_tool() -> Result<(), TestError> {
        for (tool, base) in filter_tools() {
            let e = refusal(
                tool,
                &base,
                serde_json::json!({"filter": "problems", "named": "one-way"}),
            )
            .await?;
            assert_eq!(e.code.0, -32602, "{tool}: invalid_params");
            let data = e.data.ok_or("data")?;
            assert_eq!(data["reason"], "conflicting_params", "{tool}: {data}");
            assert_eq!(
                e.message,
                crate::sip::filter_request::CONFLICT_MESSAGE,
                "{tool}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unknown_name_is_refused_on_every_tool() -> Result<(), TestError> {
        let want = crate::sip::named_filters::unknown_reference_message(
            "support",
            &crate::sip::named_filters::installed(),
        );
        for (tool, base) in filter_tools() {
            let e = refusal(tool, &base, serde_json::json!({"named": "support"})).await?;
            assert_eq!(e.message, want, "{tool}: the reason");
            let data = e.data.ok_or("data")?;
            assert_eq!(data["reason"], "invalid_choice", "{tool}: {data}");
            assert_eq!(data["param"], "named", "{tool}: {data}");
            let values = data["valid_values"].as_array().ok_or("valid_values")?;
            assert!(
                values.iter().any(|v| v == "problems"),
                "{tool}: the aliases are offered: {data}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_empty_name_is_refused_on_every_tool() -> Result<(), TestError> {
        for (tool, base) in filter_tools() {
            let e = refusal(tool, &base, serde_json::json!({"named": ""})).await?;
            assert_eq!(
                e.message,
                crate::sip::filter_request::EMPTY_NAME_MESSAGE,
                "{tool}"
            );
            let data = e.data.ok_or("data")?;
            assert_eq!(data["reason"], "invalid_value", "{tool}: {data}");
            assert_eq!(data["param"], "named", "{tool}: {data}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_invalid_filter_keeps_its_refusal_on_every_tool() -> Result<(), TestError> {
        let expr = "state == InCall )";
        let parser = match crate::sip::dsl::parse_filter(expr, &Default::default()) {
            Ok(_) => return Err("the parser accepted it".into()),
            Err(e) => e.to_string(),
        };
        for (tool, base) in filter_tools() {
            let e = refusal(tool, &base, serde_json::json!({"filter": expr})).await?;
            assert_eq!(
                e.message,
                format!("invalid filter '{expr}': {parser}"),
                "{tool}: unchanged"
            );
            let data = e.data.ok_or("data")?;
            assert_eq!(data["reason"], "invalid_filter", "{tool}: {data}");
            assert_eq!(data["param"], "filter", "{tool}: {data}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_leading_at_sign_in_named_is_accepted_by_the_tools() -> Result<(), TestError> {
        let srv = three_leg_chain()?;
        let base = serde_json::json!({});
        let with_at = call_tool(
            &srv,
            "list_dialogs",
            &base,
            serde_json::json!({"named": "@one-way"}),
        )
        .await?
        .map_err(|e| e.message.to_string())?;
        let bare = call_tool(
            &srv,
            "list_dialogs",
            &base,
            serde_json::json!({"named": "one-way"}),
        )
        .await?
        .map_err(|e| e.message.to_string())?;
        assert_eq!(with_at, bare, "the @ is optional");
        assert_eq!(
            with_at["total_matched"], 0,
            "narrowed, not all three: {with_at}"
        );
        Ok(())
    }

    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn export_vcon_refuses_call_id_with_named() -> Result<(), TestError> {
        let e = refusal(
            "export_vcon",
            &serde_json::json!({}),
            serde_json::json!({"call_id": "a@test", "named": "problems"}),
        )
        .await?;
        let data = e.data.ok_or("data")?;
        assert_eq!(data["reason"], "conflicting_params", "{data}");
        assert!(e.message.contains("`named`"), "{}", e.message);
        Ok(())
    }

    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn export_vcon_selects_by_name() -> Result<(), TestError> {
        let srv = three_leg_chain()?;
        let base = serde_json::json!({});
        let by_name = call_tool(
            &srv,
            "export_vcon",
            &base,
            serde_json::json!({"named": "@problems"}),
        )
        .await?
        .map_err(|e| e.message.to_string());
        let by_filter = call_tool(
            &srv,
            "export_vcon",
            &base,
            serde_json::json!({"filter": "problems"}),
        )
        .await?
        .map_err(|e| e.message.to_string());
        assert_eq!(by_name, by_filter, "named selects as filter does");
        Ok(())
    }

    #[test]
    fn every_filter_tool_advertises_named() -> Result<(), TestError> {
        use crate::mcp::server::{
            AggregateDialogsParams, FindProblemsParams, ListDialogsParams, SearchByTimeParams,
        };
        use crate::mcp::tools::aggregation::GroupDialogsParams;
        use crate::mcp::tools::endpoints::TopTalkersParams;
        let schemas = vec![
            (
                "list_dialogs",
                rmcp::schemars::schema_for!(ListDialogsParams),
            ),
            (
                "aggregate_dialogs",
                rmcp::schemars::schema_for!(AggregateDialogsParams),
            ),
            (
                "find_problems",
                rmcp::schemars::schema_for!(FindProblemsParams),
            ),
            (
                "search_by_time",
                rmcp::schemars::schema_for!(SearchByTimeParams),
            ),
            ("top_talkers", rmcp::schemars::schema_for!(TopTalkersParams)),
            (
                "group_dialogs",
                rmcp::schemars::schema_for!(GroupDialogsParams),
            ),
        ];
        // Shadowed rather than pushed, so no binding is mutable in a build
        // without `vcon`.
        #[cfg(feature = "vcon")]
        let schemas = {
            let mut with_vcon = schemas;
            with_vcon.push((
                "export_vcon",
                rmcp::schemars::schema_for!(crate::mcp::tools::vcon::ExportVconParams),
            ));
            with_vcon
        };
        assert_eq!(schemas.len(), filter_tools().len(), "one schema per tool");
        for (tool, schema) in schemas {
            let schema = serde_json::to_value(&schema)?;
            let named = &schema["properties"]["named"];
            assert!(named.is_object(), "{tool} declares `named`: {schema}");
            assert!(
                !schema["required"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|n| n == "named")),
                "{tool}: `named` is optional"
            );
        }
        Ok(())
    }
}
