// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Aggregation tools: questions about a SET of dialogs rather than one.

use crate::mcp::errors::{self, Reason};
use crate::mcp::schema::{schema_for_input, schema_for_output};
use crate::mcp::server::SipnabMcp;
use crate::mcp::shape::resolve_limit_with_cap;
// The per-group metric rule lives outside the `mcp` feature so the REST
// `/v1/dialogs/rates` route computes the same figures. This surface fences the
// dimension values and renders the shared result.
use crate::sip::group_metrics::{self, GroupAccumulator, METRICS, rounded};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars::JsonSchema;
use rmcp::{tool, tool_router};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Parameters for `timeline`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct TimelineParams {
    /// Bucket width in seconds. Defaults to 60.
    #[serde(default)]
    pub bucket_seconds: Option<u64>,
    /// Most buckets. Default: `--mcp-max-rows`.
    #[serde(default)]
    pub limit: Option<u32>,
    /// The previous page's `next_cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Byte ceiling of the answer.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

/// One `timeline` answer, as an object rather than a bare array.
///
/// VAL16. `timeline` was the last tool on the agent surface answering with a
/// top-level array, which is the shape `DialogPage`'s own doc comment warns
/// about: a payload with no key has nowhere to put `source_exhausted`,
/// `truncated`, or a cursor. The completeness stamp could only reach it as a
/// SECOND content block, which is additive but is not the same as a response
/// that describes itself -- a client reading `result.content[0]` alone got the
/// rows and no idea how much of the capture they covered.
///
/// The page is bounded like every other: the timestamps come from the capture,
/// so whoever wrote it chooses how many buckets the span holds, and two calls
/// thirty years apart once answered 14 MB past a 64 KiB ceiling.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct TimelinePage {
    /// Version of this response schema.
    pub schema_version: u32,
    /// One row per interval, oldest first.
    pub buckets: Vec<crate::mcp::server::TimelineBucket>,
    /// Rows in `buckets`.
    pub returned: usize,
    /// Buckets the whole capture spans at this width.
    pub total_buckets: usize,
    /// Whether buckets remain after this page. Pass `next_cursor` back to
    /// continue.
    pub truncated: bool,
    /// What ended the page early: `rows` or `bytes`. Null on the last page.
    pub truncated_by: Option<String>,
    /// The start of the last bucket here, to pass to the next call. Null on
    /// the last page.
    pub next_cursor: Option<String>,
    /// The width actually used, echoed because the caller may have omitted it.
    pub bucket_seconds: u64,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// Parameters for `group_dialogs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct GroupDialogsParams {
    /// The ONE dimension to group by: everything `aggregate_dialogs` accepts
    /// (`state`, `response_code`, `method`, `from.user`, `to.user`, `ua`,
    /// `src.ip`, `dst.ip`, `rtp.codec`) plus `to_domain`, `hour` and
    /// `next_hop`.
    ///
    /// One dimension, for the reason `aggregate_dialogs` gives: two is a pivot
    /// table, and a pivot table wants a UI. Narrow with `filter` instead.
    pub by: String,
    /// Metrics to compute per group. Defaults to all of them.
    ///
    /// `count` is always returned as a field of its own as well, because it is
    /// the one figure no group can fail to have and the denominator a reader
    /// checks every other number against.
    #[serde(default)]
    pub metrics: Option<Vec<String>>,
    /// Optional filter (alias or DSL) applied before grouping, so a grouped
    /// answer can be scoped the same way a listing is.
    /// Values may be bare or quoted.
    #[serde(default)]
    pub filter: Option<String>,
    /// A `[filters]` name or alias, instead of `filter`.
    pub named: Option<String>,
    /// Groups to return, largest first. Bounded by `--mcp-max-rows` and
    /// defaulted the same way `aggregate_dialogs` defaults `top_n`.
    ///
    /// Spelled `top_n` rather than `top` to match the sibling tool: an agent
    /// that learned one parameter name should not have to learn a second for
    /// the same idea.
    #[serde(default)]
    pub top_n: Option<u32>,
}

/// The denominators every figure in [`DialogGroup::metrics`] was computed over.
///
/// Published rather than implied, and that is the whole grounding discipline
/// in one struct. An ASR of 100% over two seizures and an ASR of 100% over two
/// thousand are the same number and not the same evidence, and a reader given
/// only the number cannot tell them apart. Nothing here is a metric; each
/// field is the population one of them rests on.
#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct GroupPopulation {
    /// Dialogs of every kind that fell in this group.
    pub dialogs: usize,
    /// INVITE dialogs that reached a final response — the ASR and NER
    /// denominator. A call still ringing has not been decided, so counting it
    /// as a failed seizure would report an in-progress capture as an outage.
    pub seizures: usize,
    /// Seizures answered with a 2xx — the ASR numerator.
    pub answered: usize,
    /// Seizures the network delivered, per `DESTINATION_DECIDED` — the NER
    /// numerator.
    pub delivered: usize,
    /// Calls that were both answered and torn down inside the capture — the
    /// ACD population. A call still up has no duration yet.
    pub completed_calls: usize,
    /// Dialogs whose post-dial delay was measured — the PDD percentile
    /// population.
    pub pdd_measured: usize,
    /// Dialogs carrying at least one stream whose codec has a published or
    /// operator-declared impairment factor — the MOS percentile population.
    /// Streams without one score a placeholder, not an estimate, and a
    /// percentile over placeholders is a number about nothing.
    pub mos_grounded_dialogs: usize,
    /// Retransmitted messages summed across the group — the
    /// `retransmit_rate` numerator, whose denominator is `dialogs`.
    pub retransmits: u64,
}

/// One group of a `group_dialogs` answer.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct DialogGroup {
    /// The grouped value, rendered as a string. A missing value becomes the
    /// literal `"(none)"` rather than being dropped, because "which calls
    /// carry no User-Agent" is a real question and a group set that omits them
    /// would not sum to `total_matched`.
    pub value: String,
    /// Dialogs in this group.
    pub count: usize,
    /// The requested metrics. `null` where the group's population cannot
    /// support the figure; [`Self::not_grounded`] says which population was
    /// missing.
    pub metrics: BTreeMap<String, Option<f64>>,
    /// Why each `null` in [`Self::metrics`] is null, keyed the same way.
    ///
    /// The half that makes a `null` an answer rather than an omission. A
    /// missing ASR reads as a tool that failed; "no INVITE in this group
    /// reached a final response" reads as a group of registrations, which is
    /// what it is.
    pub not_grounded: BTreeMap<String, String>,
    /// What each figure above was computed over.
    pub population: GroupPopulation,
}

/// Answer shape for `group_dialogs`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct GroupDialogsResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// Echo of the dimension grouped on, so an answer is self-describing.
    pub group_by: String,
    /// The metrics computed, sorted and de-duplicated.
    pub metrics: Vec<String>,
    /// The unit each computed metric is expressed in.
    ///
    /// Carried in the answer rather than left to the key name, because the
    /// ambiguity is real and expensive: an ASR of `0.65` and an ASR of `65`
    /// describe the same trunk and differ by a factor of a hundred, and a
    /// reader that guesses wrong escalates a healthy carrier.
    pub units: BTreeMap<String, String>,
    /// Groups, largest first, ties broken by value for a stable answer.
    ///
    /// Largest by DIALOG COUNT, not by any metric. A group that ranked itself
    /// by the metric asked for would answer a different question per call and
    /// could not be paged against `other_count`.
    pub groups: Vec<DialogGroup>,
    /// Dialogs in groups beyond `top_n`. Zero when nothing was truncated.
    ///
    /// A count and nothing else, deliberately: an ASR over the remainder would
    /// be an average of averages across groups that were dropped for being
    /// small, which is the arithmetic that turns one busy trunk into a
    /// capture-wide verdict.
    pub other_count: usize,
    /// Distinct values seen, whether or not each got a group.
    pub distinct_values: usize,
    /// Dialogs the filter matched across the WHOLE store. The `count` of every
    /// group plus `other_count` equals this, always.
    pub total_matched: usize,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// The group `dialog` falls into for `key`, fenced for a model.
///
/// The dimension extraction is [`group_metrics::group_value_raw`], shared with
/// the REST route so the two surfaces group one dialog the same way. This
/// surface fences the sender-authored dimensions before a value reaches a
/// model: `to_domain` is a URI host a peer wrote, fenced exactly as `to.user`
/// is, while `hour` and `next_hop` are sipnab's own computation and go raw. The
/// shared keys defer to [`dialog_group_value`](crate::mcp::server::dialog_group_value),
/// which already fences the sender-controlled ones. `None` for a key this tool
/// does not offer, which the caller reports as an internal error.
fn group_value(
    key: &str,
    dialog: &crate::sip::dialog::SipDialog,
    streams: &[&crate::rtp::stream::RtpStream],
) -> Option<String> {
    match key {
        "to_domain" => group_metrics::group_value_raw(key, dialog, streams)
            .map(|v| crate::mcp::shape::fence(&v)),
        "hour" | "next_hop" => group_metrics::group_value_raw(key, dialog, streams),
        _ => crate::mcp::server::dialog_group_value(key, dialog, streams),
    }
}

#[tool_router(router = aggregation_router, vis = "pub(crate)")]
impl SipnabMcp {
    /// Call volume over time, in fixed-width buckets.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `bucket_seconds` is zero: a zero-width
    /// bucket has no meaning and dividing by it would panic rather than answer.
    #[tool(
        name = "timeline",
        description = "Call volume over time in fixed-width buckets. Returns one \
                       row per bucket with the count of dialogs that started in \
                       it, so a spike or a gap is visible without reading every \
                       dialog.",
        input_schema = schema_for_input::<TimelineParams>(),
        output_schema = schema_for_output::<TimelinePage>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn timeline(
        &self,
        Parameters(params): Parameters<TimelineParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // The width rule REST and `--timeline` apply, refused in this
        // surface's own error shape.
        let width =
            crate::output::query::timeline::bucket_width(params.bucket_seconds).map_err(|why| {
                errors::refuse_param(
                    Reason::InvalidValue,
                    "bucket_seconds",
                    format!("bucket_seconds {why}"),
                )
            })?;
        // Capture lock first, stores second, all three held together — see
        // `CaptureState`. The series and the identity stamped on it must
        // describe one capture.
        let (buckets, capture_identity) = {
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let buckets = crate::mcp::server::timeline_rows(&ds, width).map_err(|e| {
                errors::refuse_param(Reason::LimitExceeded, "bucket_seconds", e.to_string())
            })?;
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            (buckets, capture_identity)
        };
        let after = params
            .cursor
            .as_deref()
            .map(chrono::DateTime::parse_from_rfc3339)
            .transpose()
            .map_err(|_| {
                errors::refuse_param(
                    Reason::InvalidValue,
                    "cursor",
                    "cursor is not one timeline gave: pass next_cursor back as it came",
                )
            })?;
        let total_buckets = buckets.len();
        let mut page: Vec<_> = buckets
            .into_iter()
            .skip_while(|b| after.is_some_and(|after| b.start <= after))
            .collect();
        // Every bucket by default, up to the ceiling: a histogram cut at the
        // usual 50 rows would hide the outage it is drawn to show.
        let limit = match params.limit {
            None | Some(0) => self.row_cap,
            limit => resolve_limit_with_cap(limit, self.row_cap),
        };
        let truncated = page.len() > limit;
        page.truncate(limit);
        let row_cursors: Vec<String> = page.iter().map(|b| b.start.to_rfc3339()).collect();
        let page = TimelinePage {
            schema_version: 1,
            returned: page.len(),
            total_buckets,
            truncated,
            truncated_by: truncated.then(|| crate::mcp::budget::TRUNCATED_BY_ROWS.to_string()),
            next_cursor: truncated.then(|| row_cursors.last().cloned()).flatten(),
            bucket_seconds: width,
            buckets: page,
            capture_identity,
        };
        let mut value = serde_json::to_value(&page).map_err(|e| {
            rmcp::ErrorData::internal_error(format!("timeline serialization failed: {e}"), None)
        })?;
        self.fit_to_budget(
            &mut value,
            "buckets",
            &row_cursors,
            params.max_response_bytes,
            false,
        )?;
        Ok(CallToolResult::success(vec![ContentBlock::json(value)?]))
    }

    /// Carrier metrics per group, computed inside the store.
    ///
    /// `aggregate_dialogs` answers "how many" and stops there. Every question
    /// beginning with WHICH — which trunk is failing, which User-Agent has the
    /// worst audio, which hour it started — needs a rate rather than a count,
    /// and a rate is the thing a language model cannot recover from a page of
    /// rows: it would have to hold every dialog, classify each outcome, and
    /// divide. Agents stop early and answer from the rows they happen to hold,
    /// which is how a truncated page becomes a confident verdict about a
    /// carrier.
    ///
    /// ASR, NER and ACD are the vocabulary carrier engineers already think in,
    /// so they are reported under those names and defined exactly:
    ///
    /// - **ASR**, answer-seizure ratio: 2xx answers over seizures, where a
    ///   seizure is an INVITE dialog that reached a final response.
    /// - **NER**, network effectiveness ratio (ITU-T E.411): seizures the
    ///   network delivered over seizures, crediting the outcomes the far end
    ///   decided — see `DESTINATION_DECIDED`.
    /// - **ACD**, average call duration: mean conversation time of calls that
    ///   were answered and torn down inside the capture, from
    ///   [`DialogTiming::conversation_ms`](crate::sip::timing::DialogTiming::conversation_ms).
    ///
    /// Every figure carries the population it was computed over, and a metric
    /// whose population is empty comes back `null` with the reason beside it
    /// rather than as a number. That is the same discipline `mos_grounded`
    /// applies to a MOS on an unpublished codec, applied to the other seven:
    /// an ASR of zero over a group of registrations is not a failing trunk,
    /// and reporting it as one would be a wrong answer rather than a missing
    /// one.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown or multi-valued `by`, an
    /// unknown metric name, or an unparseable `filter`.
    /// `internal_error` (-32603) for a dimension or metric that is offered and
    /// has no extractor, which is a bug rather than a bad request.
    #[tool(
        name = "group_dialogs",
        description = "Groups dialogs by ONE dimension (state, response_code, \
                       method, from.user, to.user, ua, src.ip, dst.ip, \
                       rtp.codec, to_domain, hour, next_hop) and returns \
                       carrier metrics per group: count, asr, ner, acd, \
                       pdd_p50, pdd_p95, mos_p10, retransmit_rate. Each group \
                       carries the population every figure was computed over, \
                       and a metric its population cannot support comes back \
                       null with the reason in not_grounded rather than as a \
                       number. Groups come back largest-first by dialog count, \
                       plus other_count, so the groups and the remainder \
                       account for total_matched. aggregate_dialogs answers \
                       the same question when a bare count is enough.",
        input_schema = schema_for_input::<GroupDialogsParams>(),
        output_schema = schema_for_output::<GroupDialogsResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn group_dialogs(
        &self,
        Parameters(params): Parameters<GroupDialogsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let key = params.by.trim();
        // The dimension set REST and `--rates-by` accept.
        let dimensions = crate::output::query::rates::dimensions();
        if !dimensions.contains(&key) {
            return Err(errors::refuse_choice(
                "by",
                dimensions.iter(),
                format!(
                    "cannot group by '{key}'; one of: {}. One dimension only -- \
                     narrow with `filter` rather than adding a second.",
                    dimensions.join(", ")
                ),
            ));
        }

        // Every metric in the table's order when none are named; the named
        // ones sorted and de-duplicated otherwise, so the answer's key order
        // does not depend on the order the caller listed them in. The rule
        // REST and `--rates-by` apply, refused in this surface's own shape.
        let wanted = crate::output::query::rates::wanted_metrics(
            params
                .metrics
                .as_ref()
                .map(|asked| asked.iter().map(String::as_str)),
        )
        .map_err(|why| {
            errors::refuse_choice("metrics", METRICS.iter().map(|(name, _)| *name), why)
        })?;

        let top_n = resolve_limit_with_cap(params.top_n, self.row_cap);
        let filter = self.compile_selected(params.filter.as_deref(), params.named.as_deref())?;

        let (tally, total_matched, capture_identity) = {
            // Capture, dialogs, streams -- the order `CaptureState` documents.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            let delay = crate::rtp::quality::MosDelay::from_capture(&ss);
            let capture = crate::rtp::diagnosis::CaptureMedia::of_store(&ss);

            // Streams grouped by Call-ID once, the way `dialog_page` does it.
            // One pass over the store for every dialog this tool visits to
            // compute a rate. (`streams_for` once scanned the whole store per
            // dialog, which was quadratic here; it now reads a per-call index.)
            let mut by_call: std::collections::HashMap<&str, Vec<&crate::rtp::stream::RtpStream>> =
                std::collections::HashMap::new();
            for s in ss.iter() {
                if let Some(id) = s.associated_dialog.as_deref() {
                    by_call.entry(id).or_default().push(s);
                }
            }

            const NO_STREAMS: &[&crate::rtp::stream::RtpStream] = &[];
            let mut tally: std::collections::HashMap<String, GroupAccumulator> =
                std::collections::HashMap::new();
            let mut total = 0usize;
            for d in ds.iter() {
                let streams = by_call
                    .get(d.call_id.as_str())
                    .map_or(NO_STREAMS, Vec::as_slice);
                if let Some(expr) = filter.as_ref()
                    && !expr.matches_dialog(d, streams, capture, delay)
                {
                    continue;
                }
                total += 1;
                let Some(value) = group_value(key, d, streams) else {
                    return Err(rmcp::ErrorData::internal_error(
                        format!("dimension '{key}' has no extractor"),
                        None,
                    ));
                };
                tally.entry(value).or_default().add(d, streams, delay);
            }
            (tally, total, capture_identity)
        };

        // Largest first, ties broken by value so the same store always gives
        // the same answer -- a cursor-free grouping that reordered between
        // calls would look like the capture changed. The ordering every
        // group-by answer shares, REST's and `--count-by`'s included.
        let ranked = crate::output::query::aggregate::rank_by_count(tally, &|a| a.dialogs(), top_n);
        let (distinct_values, other_count) = (ranked.distinct, ranked.other_count);

        let mut groups = Vec::with_capacity(ranked.kept.len());
        for (value, acc) in ranked.kept {
            let mut metrics = BTreeMap::new();
            let mut not_grounded = BTreeMap::new();
            for m in &wanted {
                match acc.value_of(m) {
                    Some(Ok(v)) => {
                        // A non-finite result is not a measurement either, so
                        // it takes the same road as an empty population rather
                        // than serializing as a bare null.
                        match rounded(v) {
                            Some(v) => {
                                metrics.insert(m.clone(), Some(v));
                            }
                            None => {
                                metrics.insert(m.clone(), None);
                                not_grounded.insert(
                                    m.clone(),
                                    "the computed value is not a finite number".to_string(),
                                );
                            }
                        }
                    }
                    Some(Err(why)) => {
                        metrics.insert(m.clone(), None);
                        not_grounded.insert(m.clone(), why);
                    }
                    None => {
                        return Err(rmcp::ErrorData::internal_error(
                            format!("metric '{m}' has no extractor"),
                            None,
                        ));
                    }
                }
            }
            let pop = acc.population();
            groups.push(DialogGroup {
                value,
                count: pop.dialogs,
                metrics,
                not_grounded,
                population: GroupPopulation {
                    dialogs: pop.dialogs,
                    seizures: pop.seizures,
                    answered: pop.answered,
                    delivered: pop.delivered,
                    completed_calls: pop.completed_calls,
                    pdd_measured: pop.pdd_measured,
                    mos_grounded_dialogs: pop.mos_grounded_dialogs,
                    retransmits: pop.retransmits,
                },
            });
        }

        let units = wanted
            .iter()
            .filter_map(|m| {
                METRICS
                    .iter()
                    .find(|(name, _)| name == m)
                    .map(|(_, unit)| (m.clone(), (*unit).to_string()))
            })
            .collect();

        let response = GroupDialogsResponse {
            schema_version: 1,
            group_by: key.to_string(),
            metrics: wanted,
            units,
            groups,
            other_count,
            distinct_values,
            total_matched,
            capture_identity,
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(response)?]))
    }
}

/// Tests for `group_dialogs`: the metric definitions, the grounding refusals,
/// and the dimensions this tool adds over `aggregate_dialogs`.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::TransportProto;
    use crate::rtp::stream_store::StreamStore;
    use crate::sip::SipMessage;
    use crate::sip::dialog_store::DialogStore;
    use chrono::{DateTime, TimeDelta, Utc};
    use parking_lot::RwLock;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    type TestError = Box<dyn std::error::Error>;

    /// The address every fixture message is sent FROM, so `src.ip` puts a
    /// whole fixture in one group unless a test says otherwise.
    fn from_addr() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }

    /// The address every fixture message is sent TO, which is also what
    /// `next_hop` reports.
    fn to_addr() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    }

    /// Fixed base timestamp, so every derived duration is exact.
    fn base_ts() -> Result<DateTime<Utc>, TestError> {
        Ok(
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("2024-06-15T12:00:00Z is unambiguous")?,
        )
    }

    /// `base_ts()` plus `secs`.
    fn at(secs: i64) -> Result<DateTime<Utc>, TestError> {
        Ok(base_ts()? + TimeDelta::seconds(secs))
    }

    /// Parse fixture SIP sent to `dst:dst_port` at `ts`.
    fn sip(
        first_line: &str,
        headers: &[&str],
        ts: DateTime<Utc>,
        dst: IpAddr,
        dst_port: u16,
    ) -> Result<SipMessage, TestError> {
        let raw = crate::test_utils::build_sip_message(first_line, headers, b"");
        Ok(crate::sip::parser::parse_sip(
            &raw,
            ts,
            from_addr(),
            dst,
            5060,
            dst_port,
            TransportProto::Udp,
        )
        .map_err(|e| format!("fixture SIP must parse: {e:?}"))?)
    }

    /// An INVITE for `call_id` whose To URI is `to_uri`.
    fn invite_to(
        call_id: &str,
        to_uri: &str,
        ts: DateTime<Utc>,
        port: u16,
    ) -> Result<SipMessage, TestError> {
        sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK{call_id}"),
                "From: Alice <sip:alice@example.com>;tag=t1",
                &format!("To: <{to_uri}>"),
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "User-Agent: TestUA/1.0",
                "Content-Length: 0",
            ],
            ts,
            to_addr(),
            port,
        )
    }

    /// An INVITE for `call_id` to the default callee.
    fn invite(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        invite_to(call_id, "sip:bob@example.com", ts, 5060)
    }

    /// A response to `call_id`'s initial INVITE.
    fn invite_response(
        call_id: &str,
        status_line: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        sip(
            status_line,
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK{call_id}"),
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Contact: <sip:bob@10.0.0.2>",
                "Content-Length: 0",
            ],
            ts,
            to_addr(),
            5060,
        )
    }

    /// The BYE that ends `call_id`.
    fn bye(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        sip(
            "BYE sip:alice@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKbye{call_id}"),
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 2 BYE",
                "Content-Length: 0",
            ],
            ts,
            to_addr(),
            5060,
        )
    }

    /// A REGISTER and its 200 OK — a dialog that is not a call attempt.
    fn registration(call_id: &str, ts: DateTime<Utc>) -> Result<Vec<SipMessage>, TestError> {
        let headers = |line: &str, tagged: bool, ts: DateTime<Utc>| {
            sip(
                line,
                &[
                    &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK{call_id}"),
                    "From: Alice <sip:alice@example.com>;tag=t1",
                    if tagged {
                        "To: <sip:alice@example.com>;tag=t2"
                    } else {
                        "To: <sip:alice@example.com>"
                    },
                    &format!("Call-ID: {call_id}"),
                    "CSeq: 1 REGISTER",
                    "Content-Length: 0",
                ],
                ts,
                to_addr(),
                5060,
            )
        };
        Ok(vec![
            headers("REGISTER sip:example.com SIP/2.0", false, ts)?,
            headers("SIP/2.0 200 OK", true, ts + TimeDelta::milliseconds(20))?,
        ])
    }

    /// A server whose dialog store holds exactly `messages`, in order.
    fn server_of(messages: Vec<SipMessage>) -> Result<SipnabMcp, TestError> {
        server_of_with_media(messages, &[])
    }

    /// A server holding `messages` plus one linked RTP stream per
    /// `(call_id, payload_type)`, so MOS grounding can be exercised.
    fn server_of_with_media(
        messages: Vec<SipMessage>,
        media: &[(&str, u8)],
    ) -> Result<SipnabMcp, TestError> {
        let mut ds = DialogStore::new(100, false);
        for m in messages {
            ds.process_message(m);
        }
        let mut ss = StreamStore::new(100);
        for (i, (call_id, pt)) in media.iter().enumerate() {
            let port = 30000 + (i as u16) * 2;
            let header = crate::rtp::parser::RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                csrc_count: 0,
                marker: false,
                payload_type: *pt,
                sequence: 1,
                timestamp: 160,
                ssrc: 0xA000 + i as u32,
                payload_offset: 12,
            };
            let packet = crate::capture::parse::ParsedPacket {
                frame_bytes: None,
                frame: None,
                timestamp: base_ts()?,
                src_addr: from_addr(),
                dst_addr: to_addr(),
                src_port: 40000 + i as u16,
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
                input_origin: crate::capture::parse::InputOrigin::Wire,
                hep: None,
            };
            ss.process_rtp(&packet, &header, base_ts()?);
            ss.link_to_dialog(to_addr(), port, call_id);
        }
        Ok(SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(ss)),
        ))
    }

    /// The payload block of a tool result, skipping the provenance note.
    fn payload(result: &rmcp::model::CallToolResult) -> Result<serde_json::Value, TestError> {
        let note = crate::mcp::shape::untrusted_note();
        let text = result
            .content
            .iter()
            .filter_map(|c| c.as_text())
            .map(|t| t.text.clone())
            .find(|t| *t != note)
            .ok_or("a payload block that is not the note")?;
        Ok(serde_json::from_str(&text).map_err(|e| format!("the payload is JSON: {e:?}"))?)
    }

    /// Call `group_dialogs` and return its parsed answer.
    async fn grouped(server: &SipnabMcp, by: &str) -> Result<serde_json::Value, TestError> {
        let result = server
            .group_dialogs(Parameters(GroupDialogsParams {
                by: by.to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("group_dialogs should succeed: {e:?}"))?;
        payload(&result)
    }

    /// The single group of a one-group answer.
    fn only_group(v: &serde_json::Value) -> Result<&serde_json::Value, TestError> {
        let groups = v["groups"].as_array().ok_or("groups array")?;
        assert_eq!(groups.len(), 1, "expected exactly one group: {v}");
        Ok(&groups[0])
    }

    /// The whole point of the tool: a RATE per group, not a count.
    ///
    /// `aggregate_dialogs` answers "42 calls from this IP" and the agent still
    /// has to page every one of them to learn that a third failed. Three
    /// seizures, two answered, is an ASR of 66.67% and the population that
    /// produced it.
    #[tokio::test]
    async fn group_dialogs_returns_a_rate_and_the_population_under_it() -> Result<(), TestError> {
        let mut msgs = Vec::new();
        for (id, status) in [
            ("a@h", "SIP/2.0 200 OK"),
            ("b@h", "SIP/2.0 200 OK"),
            ("c@h", "SIP/2.0 503 Service Unavailable"),
        ] {
            msgs.push(invite(id, base_ts()?)?);
            msgs.push(invite_response(id, status, at(1)?)?);
        }
        let v = grouped(&server_of(msgs)?, "src.ip").await?;

        let g = only_group(&v)?;
        assert_eq!(g["count"], 3);
        assert_eq!(g["metrics"]["asr"], 66.67, "two answers over three: {v}");
        assert_eq!(
            g["metrics"]["ner"], 66.67,
            "a 503 is the network failing, so NER matches ASR here: {v}"
        );
        assert_eq!(g["population"]["seizures"], 3);
        assert_eq!(g["population"]["answered"], 2);
        assert_eq!(
            v["units"]["asr"], "percent",
            "the answer names its own unit, because 0.67 and 67 differ by a \
             factor of a hundred: {v}"
        );
        assert!(
            v["capture_identity"]["instance"].is_string(),
            "an answer that cannot say which capture it came from cannot be \
             checked against a later one: {v}"
        );
        Ok(())
    }

    /// NER credits the far end where ASR does not.
    ///
    /// A trunk full of 486s has an ASR of zero and is working perfectly: the
    /// network delivered every call and the callee was busy. Reading the ASR
    /// alone is how a healthy carrier gets escalated.
    #[tokio::test]
    async fn ner_credits_the_far_end_where_asr_does_not() -> Result<(), TestError> {
        let msgs = vec![
            invite("busy@h", base_ts()?)?,
            invite_response("busy@h", "SIP/2.0 486 Busy Here", at(1)?)?,
        ];
        let v = grouped(&server_of(msgs)?, "src.ip").await?;

        let g = only_group(&v)?;
        assert_eq!(g["metrics"]["asr"], 0.0, "nobody answered: {v}");
        assert_eq!(
            g["metrics"]["ner"], 100.0,
            "the network delivered the call and the callee was busy: {v}"
        );
        assert_eq!(g["population"]["delivered"], 1);
        Ok(())
    }

    /// A metric whose population is empty says which population was missing.
    ///
    /// Registrations are not call attempts. An ASR of 0 here would name a
    /// working registrar as a dead trunk, which is a wrong answer rather than
    /// a missing one.
    #[tokio::test]
    async fn a_population_that_cannot_support_a_metric_says_so() -> Result<(), TestError> {
        let v = grouped(&server_of(registration("reg@h", base_ts()?)?)?, "src.ip").await?;

        let g = only_group(&v)?;
        assert_eq!(g["count"], 1, "the dialog is still counted: {v}");
        assert!(
            g["metrics"]["asr"].is_null(),
            "a registration is not a seizure: {v}"
        );
        let why = g["not_grounded"]["asr"]
            .as_str()
            .ok_or("a null metric carries its reason")?;
        assert!(
            why.contains("INVITE") && why.contains("final response"),
            "the reason must name the population that was missing: {why}"
        );
        assert_eq!(g["population"]["seizures"], 0);
        Ok(())
    }

    /// ACD times the conversation, not the dialog.
    ///
    /// The dialog spans 66 seconds and the conversation is 60 of them: the
    /// caller spent five listening to ring-back and one more on the BYE
    /// handshake. Averaging the dialog span bills the caller for the ringing,
    /// which is not what any carrier means by average call duration.
    #[tokio::test]
    async fn acd_times_the_conversation_and_not_the_dialog_span() -> Result<(), TestError> {
        let msgs = vec![
            invite("talk@h", base_ts()?)?,
            invite_response("talk@h", "SIP/2.0 200 OK", at(5)?)?,
            bye("talk@h", at(65)?)?,
            sip(
                "SIP/2.0 200 OK",
                &[
                    "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKbyetalk@h",
                    "From: Alice <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=t2",
                    "Call-ID: talk@h",
                    "CSeq: 2 BYE",
                    "Content-Length: 0",
                ],
                at(66)?,
                to_addr(),
                5060,
            )?,
        ];
        let v = grouped(&server_of(msgs)?, "src.ip").await?;

        let g = only_group(&v)?;
        assert_eq!(
            g["metrics"]["acd"], 60.0,
            "200 OK to BYE is 60s; the dialog spans 66: {v}"
        );
        assert_eq!(g["population"]["completed_calls"], 1);
        Ok(())
    }

    /// PDD percentiles are computed over the calls that HAVE a PDD.
    ///
    /// A call that never rang has no post-dial delay. Reading it as zero drags
    /// the median toward the floor and turns a slow trunk into a fast one —
    /// the same substitution that made `rtp.mos < 3.0` select every call with
    /// no RTP at all.
    #[tokio::test]
    async fn pdd_percentiles_ignore_calls_that_never_rang() -> Result<(), TestError> {
        let mut msgs = Vec::new();
        for (id, ring_ms) in [("p1@h", 100), ("p2@h", 200), ("p3@h", 5000)] {
            msgs.push(invite(id, base_ts()?)?);
            msgs.push(invite_response(
                id,
                "SIP/2.0 180 Ringing",
                base_ts()? + TimeDelta::milliseconds(ring_ms),
            )?);
            msgs.push(invite_response(id, "SIP/2.0 200 OK", at(10)?)?);
        }
        // A fourth call that failed before any provisional response.
        msgs.push(invite("p4@h", base_ts()?)?);
        msgs.push(invite_response("p4@h", "SIP/2.0 404 Not Found", at(1)?)?);

        let v = grouped(&server_of(msgs)?, "src.ip").await?;

        let g = only_group(&v)?;
        assert_eq!(g["count"], 4);
        assert_eq!(
            g["population"]["pdd_measured"], 3,
            "the call that never rang contributes no sample: {v}"
        );
        assert_eq!(g["metrics"]["pdd_p50"], 200.0, "{v}");
        assert_eq!(g["metrics"]["pdd_p95"], 5000.0, "{v}");
        Ok(())
    }

    /// A MOS percentile over a codec with no published impairment factor is
    /// refused, and one over G.711 is not.
    ///
    /// The score sipnab returns for G.722 is byte-identical to a grounded
    /// G.711 one and means "unknown". A p10 built out of those is a number
    /// about nothing, presented in the shape of a measurement.
    #[tokio::test]
    async fn mos_p10_refuses_a_codec_with_no_published_impairment_factor() -> Result<(), TestError>
    {
        let call = |id: &str| -> Result<Vec<SipMessage>, TestError> {
            Ok(vec![
                invite(id, base_ts()?)?,
                invite_response(id, "SIP/2.0 200 OK", at(1)?)?,
            ])
        };

        let ungrounded = server_of_with_media(call("g722@h")?, &[("g722@h", 9)])?;
        let v = grouped(&ungrounded, "src.ip").await?;
        let g = only_group(&v)?;
        assert!(
            g["metrics"]["mos_p10"].is_null(),
            "G.722 is unpublished: {v}"
        );
        assert_eq!(g["population"]["mos_grounded_dialogs"], 0);
        let why = g["not_grounded"]["mos_p10"]
            .as_str()
            .ok_or("a null metric carries its reason")?;
        assert!(
            why.contains("impairment factor"),
            "the reason must name what is missing: {why}"
        );

        let grounded = server_of_with_media(call("pcmu@h")?, &[("pcmu@h", 0)])?;
        let v = grouped(&grounded, "src.ip").await?;
        let g = only_group(&v)?;
        assert!(
            g["metrics"]["mos_p10"].as_f64().is_some_and(|m| m > 1.0),
            "PCMU is published, so the percentile is a real estimate: {v}"
        );
        assert_eq!(g["population"]["mos_grounded_dialogs"], 1);
        Ok(())
    }

    /// `retransmit_rate` counts retransmitted messages per dialog.
    ///
    /// Per DIALOG rather than per message, because the message denominator is
    /// the one retention sheds: compaction and the per-dialog message cap both
    /// drop stored messages, while the CSeq set that detects a retransmission
    /// survives them.
    #[tokio::test]
    async fn retransmit_rate_counts_retransmissions_per_dialog() -> Result<(), TestError> {
        let msgs = vec![
            invite("rtx@h", base_ts()?)?,
            // The same INVITE again: one retransmission.
            invite("rtx@h", at(1)?)?,
            invite_response("rtx@h", "SIP/2.0 200 OK", at(2)?)?,
            invite("quiet@h", base_ts()?)?,
            invite_response("quiet@h", "SIP/2.0 200 OK", at(1)?)?,
        ];
        let v = grouped(&server_of(msgs)?, "src.ip").await?;

        let g = only_group(&v)?;
        assert_eq!(g["count"], 2);
        assert_eq!(g["population"]["retransmits"], 1);
        assert_eq!(
            g["metrics"]["retransmit_rate"], 0.5,
            "one retransmission across two dialogs: {v}"
        );
        Ok(())
    }

    /// `hour` groups on the calendar hour a call started in.
    ///
    /// The dimension `aggregate_dialogs` deliberately does not have, and the
    /// one that turns "the ASR is bad" into "the ASR is bad after 14:00".
    /// Buckets are aligned to the epoch, so two captures of the same window
    /// land on the same boundaries.
    #[tokio::test]
    async fn hour_groups_on_the_calendar_hour() -> Result<(), TestError> {
        // Two minutes past the hour, deliberately: a timestamp already on a
        // boundary would pass whether or not anything truncated it.
        let msgs = vec![
            invite("early@h", at(120)?)?,
            invite_response("early@h", "SIP/2.0 200 OK", at(121)?)?,
            invite("late@h", at(3720)?)?,
            invite_response("late@h", "SIP/2.0 200 OK", at(3721)?)?,
        ];
        let v = grouped(&server_of(msgs)?, "hour").await?;

        let groups = v["groups"].as_array().ok_or("groups array")?;
        assert_eq!(groups.len(), 2, "two hours, two groups: {v}");
        let mut hours: Vec<&str> = groups
            .iter()
            .filter_map(|g| g["value"].as_str())
            .collect::<Vec<_>>();
        hours.sort_unstable();
        assert_eq!(
            hours,
            vec!["2024-06-15T12:00:00Z", "2024-06-15T13:00:00Z"],
            "each group names the hour it starts, truncated to the hour: {v}"
        );
        Ok(())
    }

    /// `next_hop` names the peer the opening message was addressed to, and
    /// `to_domain` names the callee's domain.
    ///
    /// The two questions a carrier engineer asks first — which trunk, which
    /// customer — and neither was reachable before.
    #[tokio::test]
    async fn next_hop_names_the_peer_and_to_domain_names_the_callee_domain() -> Result<(), TestError>
    {
        let msgs = vec![
            invite_to("t1@h", "sip:bob@carrier-a.example:5060", base_ts()?, 5080)?,
            invite_response("t1@h", "SIP/2.0 200 OK", at(1)?)?,
        ];
        let server = server_of(msgs)?;

        let v = grouped(&server, "next_hop").await?;
        assert_eq!(
            only_group(&v)?["value"],
            "10.0.0.2:5080",
            "the transport peer the INVITE was addressed to: {v}"
        );

        let v = grouped(&server, "to_domain").await?;
        let value = only_group(&v)?["value"]
            .as_str()
            .ok_or("a group value")?
            .to_string();
        assert!(
            value.contains("carrier-a.example"),
            "the To URI's host, with the port stripped: {value}"
        );
        assert!(
            !value.contains(":5060"),
            "the port is not part of the domain: {value}"
        );
        assert!(
            value.contains(crate::mcp::shape::UNTRUSTED_OPEN),
            "a To URI is written by the sender and must be fenced: {value}"
        );
        Ok(())
    }

    /// A derived dimension is not fenced.
    ///
    /// `next_hop` is read off the IP and transport headers — sipnab's own
    /// observation — and fencing it would tell the agent to distrust the
    /// analysis rather than the traffic.
    #[tokio::test]
    async fn a_derived_dimension_is_not_fenced() -> Result<(), TestError> {
        let msgs = vec![
            invite("d@h", base_ts()?)?,
            invite_response("d@h", "SIP/2.0 200 OK", at(1)?)?,
        ];
        let v = grouped(&server_of(msgs)?, "next_hop").await?;
        let value = only_group(&v)?["value"].as_str().ok_or("a group value")?;
        assert!(
            !value.contains(crate::mcp::shape::UNTRUSTED_OPEN),
            "an address sipnab read off the wire is not sender-written: {value}"
        );
        Ok(())
    }

    /// An empty `metrics` list computes every metric, the rule REST applies
    /// to an empty `metrics=` and `--rates-by` to no list at all, rather than
    /// none: an empty request is a default, not a request for nothing.
    #[tokio::test]
    async fn an_empty_metric_list_computes_every_metric() -> Result<(), TestError> {
        let msgs = vec![
            invite("e1@h", base_ts()?)?,
            invite_response("e1@h", "SIP/2.0 200 OK", at(1)?)?,
        ];
        let result = server_of(msgs)?
            .group_dialogs(Parameters(GroupDialogsParams {
                by: "state".to_string(),
                metrics: Some(Vec::new()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("group_dialogs should succeed: {e:?}"))?;
        let v = payload(&result)?;
        let names: Vec<&str> = METRICS.iter().map(|(n, _)| *n).collect();
        assert_eq!(v["metrics"], serde_json::json!(names), "{v}");
        Ok(())
    }

    /// Groups plus the remainder account for every matched dialog.
    ///
    /// A truncated grouping that does not say what it left out is a wrong
    /// total rather than a partial one — and the remainder carries a count and
    /// no metrics, because an ASR averaged across the groups that were dropped
    /// for being small is how one busy trunk becomes a capture-wide verdict.
    #[tokio::test]
    async fn groups_and_other_count_account_for_every_matched_dialog() -> Result<(), TestError> {
        let msgs = vec![
            invite("h1@h", base_ts()?)?,
            invite_response("h1@h", "SIP/2.0 200 OK", at(1)?)?,
            invite("h2@h", at(3600)?)?,
            invite_response("h2@h", "SIP/2.0 200 OK", at(3601)?)?,
            invite("h3@h", at(7200)?)?,
            invite_response("h3@h", "SIP/2.0 200 OK", at(7201)?)?,
        ];
        let result = server_of(msgs)?
            .group_dialogs(Parameters(GroupDialogsParams {
                by: "hour".to_string(),
                top_n: Some(1),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("group_dialogs should succeed: {e:?}"))?;
        let v = payload(&result)?;

        let groups = v["groups"].as_array().ok_or("groups array")?;
        assert_eq!(groups.len(), 1, "top_n bounded the answer: {v}");
        assert_eq!(v["distinct_values"], 3, "three hours were seen: {v}");
        let returned: u64 = groups
            .iter()
            .filter_map(|g| g["count"].as_u64())
            .sum::<u64>();
        assert_eq!(
            returned + v["other_count"].as_u64().ok_or("other_count")?,
            v["total_matched"].as_u64().ok_or("total_matched")?,
            "the groups and the remainder must account for every matched \
             dialog: {v}"
        );
        Ok(())
    }

    /// Only the metrics asked for are computed, and each names its unit.
    #[tokio::test]
    async fn a_metric_subset_is_honored_and_carries_its_units() -> Result<(), TestError> {
        let msgs = vec![
            invite("m@h", base_ts()?)?,
            invite_response("m@h", "SIP/2.0 200 OK", at(1)?)?,
        ];
        let result = server_of(msgs)?
            .group_dialogs(Parameters(GroupDialogsParams {
                by: "src.ip".to_string(),
                metrics: Some(vec!["ner".to_string(), "asr".to_string()]),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("group_dialogs should succeed: {e:?}"))?;
        let v = payload(&result)?;

        assert_eq!(
            v["metrics"],
            serde_json::json!(["asr", "ner"]),
            "sorted, so the key order does not depend on the request: {v}"
        );
        let metrics = only_group(&v)?["metrics"]
            .as_object()
            .ok_or("metrics object")?;
        assert_eq!(
            metrics.len(),
            2,
            "nothing beyond the requested pair was computed: {v}"
        );
        assert_eq!(v["units"]["ner"], "percent");
        assert!(
            v["units"].as_object().ok_or("units object")?.len() == 2,
            "units describe exactly what was computed: {v}"
        );
        Ok(())
    }

    /// An unknown dimension and an unknown metric are both refused, and each
    /// refusal names the legal set so the agent does not guess again.
    #[tokio::test]
    async fn an_unknown_dimension_and_an_unknown_metric_are_refused() -> Result<(), TestError> {
        let server = server_of(vec![invite("x@h", base_ts()?)?])?;

        for bad in ["src.ip,hour", "created_at", "payload"] {
            let err = server
                .group_dialogs(Parameters(GroupDialogsParams {
                    by: bad.to_string(),
                    ..Default::default()
                }))
                .await
                .err()
                .ok_or("an unknown or multi-valued dimension must be refused")?;
            let json =
                serde_json::to_value(err).map_err(|e| format!("the error serializes: {e:?}"))?;
            assert_eq!(json["code"], -32602, "refused as invalid_params: {bad}");
            let msg = json["message"].as_str().unwrap_or_default();
            assert!(
                msg.contains("src.ip") && msg.contains("next_hop"),
                "the refusal must name what IS groupable, the added dimensions \
                 included: {msg}"
            );
        }

        let err = server
            .group_dialogs(Parameters(GroupDialogsParams {
                by: "src.ip".to_string(),
                metrics: Some(vec!["acd".to_string(), "abr".to_string()]),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("an unknown metric must be refused")?;
        let json = serde_json::to_value(err).map_err(|e| format!("the error serializes: {e:?}"))?;
        assert_eq!(json["code"], -32602);
        let msg = json["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("abr") && msg.contains("asr"),
            "the refusal must name the typo AND the legal set: {msg}"
        );
        Ok(())
    }

    /// A seizure is an INVITE dialog, not any dialog that saw an INVITE
    /// response.
    ///
    /// A UA that reuses one Call-ID for its OPTIONS keepalives and for a call
    /// puts an INVITE-CSeq response inside a dialog that is not a call
    /// attempt. Counting it as a seizure reports a keepalive channel as a
    /// trunk with a perfect ASR, which is a confident wrong answer about a
    /// dimension an operator is about to act on.
    #[tokio::test]
    async fn a_seizure_is_an_invite_dialog_and_not_a_keepalive_that_saw_one()
    -> Result<(), TestError> {
        let keepalive = sip(
            "OPTIONS sip:example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKopt",
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:example.com>",
                "Call-ID: mixed@h",
                "CSeq: 1 OPTIONS",
                "Content-Length: 0",
            ],
            base_ts()?,
            to_addr(),
            5060,
        )?;
        let stray_invite_response = sip(
            "SIP/2.0 200 OK",
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKopt2",
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:example.com>;tag=t2",
                "Call-ID: mixed@h",
                "CSeq: 2 INVITE",
                "Content-Length: 0",
            ],
            at(1)?,
            to_addr(),
            5060,
        )?;
        let v = grouped(
            &server_of(vec![keepalive, stray_invite_response])?,
            "src.ip",
        )
        .await?;

        let g = only_group(&v)?;
        assert_eq!(g["count"], 1, "the dialog is still counted: {v}");
        assert_eq!(
            g["population"]["seizures"], 0,
            "an OPTIONS dialog is not a call attempt: {v}"
        );
        assert!(
            g["metrics"]["asr"].is_null(),
            "and so it has no answer-seizure ratio at all: {v}"
        );
        Ok(())
    }

    /// A filter scopes a grouped answer the way it scopes a listing.
    #[tokio::test]
    async fn a_filter_scopes_the_grouping() -> Result<(), TestError> {
        let msgs = vec![
            invite("ok@h", base_ts()?)?,
            invite_response("ok@h", "SIP/2.0 200 OK", at(1)?)?,
            invite("bad@h", base_ts()?)?,
            invite_response("bad@h", "SIP/2.0 503 Service Unavailable", at(1)?)?,
        ];
        let result = server_of(msgs)?
            .group_dialogs(Parameters(GroupDialogsParams {
                by: "src.ip".to_string(),
                filter: Some("response_code == 503".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("group_dialogs should succeed: {e:?}"))?;
        let v = payload(&result)?;

        assert_eq!(v["total_matched"], 1, "the filter ran before grouping: {v}");
        let g = only_group(&v)?;
        assert_eq!(g["metrics"]["asr"], 0.0, "only the failure survived: {v}");
        Ok(())
    }
    // --- `timeline` -------------------------------------------------------
    //
    // These pay a debt. `timeline` shipped with its two load-bearing
    // properties stated only in a doc comment: buckets align to the epoch, and
    // empty buckets survive. A property asserted in prose is a property nobody
    // checks, and both are the kind that break silently -- a shifted boundary
    // still returns plausible counts, and a dropped gap still renders a chart.

    /// A gap between calls must appear as a bucket with zero in it.
    ///
    /// This is the whole reason an operator reads a timeline. A trunk that died
    /// for two minutes and a trunk that never had traffic there produce the
    /// same rows if empty buckets are dropped -- the series just gets shorter,
    /// which reads as continuous traffic rather than as an outage.
    #[test]
    fn timeline_keeps_the_empty_bucket_that_is_the_outage() -> Result<(), TestError> {
        // One call, a two-minute silence, then one more.
        let server = server_of(vec![
            invite_to("a", "sip:bob@example.com", at(0)?, 20000)?,
            invite_to("b", "sip:bob@example.com", at(180)?, 20002)?,
        ])?;
        let rows = crate::mcp::server::timeline_rows(&server.dialog_store.read(), 60)?;
        assert_eq!(
            rows.len(),
            4,
            "three minutes of span at 60s must be four buckets, gap included: {rows:?}"
        );
        let counts: Vec<u64> = rows.iter().map(|r| r.dialogs).collect();
        assert_eq!(
            counts,
            vec![1, 0, 0, 1],
            "the two silent minutes must be reported as zeros, not skipped: {rows:?}"
        );
        Ok(())
    }

    /// Buckets align to the epoch, not to the first dialog.
    ///
    /// Two captures of the same window must produce boundaries that line up, or
    /// they cannot be laid against each other -- which is the entire point of
    /// comparing a baseline to today. Aligning to the earliest call instead
    /// moves every boundary whenever that one call moves.
    #[test]
    fn timeline_buckets_align_to_the_epoch_not_to_the_first_call() -> Result<(), TestError> {
        // 12:00:37 is deliberately NOT on a bucket boundary.
        let offset = 37;
        let server = server_of(vec![invite_to(
            "a",
            "sip:bob@example.com",
            at(offset)?,
            20000,
        )?])?;
        let rows = crate::mcp::server::timeline_rows(&server.dialog_store.read(), 60)?;
        assert_eq!(rows.len(), 1, "one call is one bucket: {rows:?}");
        assert_eq!(
            rows[0].start.timestamp() % 60,
            0,
            "the bucket must start on a multiple of its width, not at the \
             call's own second: {rows:?}"
        );
        assert!(
            rows[0].start <= at(offset)?,
            "the bucket must CONTAIN the call it counts: {rows:?}"
        );
        Ok(())
    }

    /// An empty store yields no rows rather than one bucket of zero.
    ///
    /// A single empty bucket would name an interval that no capture covers,
    /// which is a claim about a window nobody observed.
    #[test]
    fn timeline_of_an_empty_store_is_empty() -> Result<(), TestError> {
        let server = server_of(vec![])?;
        assert!(
            crate::mcp::server::timeline_rows(&server.dialog_store.read(), 60)?.is_empty(),
            "no dialogs means no intervals to report"
        );
        Ok(())
    }

    /// The width the caller asked for is the width they get, and it is echoed.
    #[test]
    fn timeline_honors_the_requested_width_and_echoes_it() -> Result<(), TestError> {
        let server = server_of(vec![
            invite_to("a", "sip:bob@example.com", at(0)?, 20000)?,
            invite_to("b", "sip:bob@example.com", at(700)?, 20002)?,
        ])?;
        let rows = crate::mcp::server::timeline_rows(&server.dialog_store.read(), 300)?;
        assert!(
            rows.iter().all(|r| r.bucket_seconds == 300),
            "each row must carry the width it was built at, so a row is \
             readable on its own: {rows:?}"
        );
        assert_eq!(
            rows.len(),
            3,
            "0s and 700s are two 300s buckets apart, so three rows with the \
             middle one empty: {rows:?}"
        );
        assert_eq!(rows[1].dialogs, 0, "the middle bucket is the gap: {rows:?}");
        Ok(())
    }

    /// A zero width is refused rather than dividing by zero.
    #[tokio::test]
    async fn timeline_refuses_a_zero_width_bucket() -> Result<(), TestError> {
        let server = server_of(vec![invite_to("a", "sip:bob@example.com", at(0)?, 20000)?])?;
        let err = server
            .timeline(Parameters(TimelineParams {
                bucket_seconds: Some(0),
                ..TimelineParams::default()
            }))
            .await
            .err()
            .ok_or("a zero-width bucket must be refused")?;
        assert!(
            err.message.contains("greater than zero"),
            "the refusal must name the constraint it enforced: {err:?}"
        );
        Ok(())
    }

    /// Two calls decades apart are refused at a width whose intervals would
    /// exceed the bound, as a limit on `bucket_seconds` naming a width that
    /// fits, not built as tens of millions of rows.
    #[tokio::test]
    async fn timeline_refuses_a_span_wider_than_the_bound() -> Result<(), TestError> {
        let server = server_of(vec![
            invite_to("a", "sip:bob@example.com", at(0)?, 20000)?,
            invite_to("b", "sip:bob@example.com", at(1_000_000_000)?, 20002)?,
        ])?;
        let err = server
            .timeline(Parameters(TimelineParams {
                bucket_seconds: Some(60),
                ..TimelineParams::default()
            }))
            .await
            .err()
            .ok_or("a span of 16.7 million intervals must be refused")?;
        assert!(err.message.contains("at most 100000"), "{err:?}");
        assert!(err.message.contains("s or more fits"), "{err:?}");
        let data = err.data.clone().ok_or("the refusal carries data")?;
        assert_eq!(data["reason"], "limit_exceeded", "{data}");
        assert_eq!(data["param"], "bucket_seconds", "{data}");
        Ok(())
    }
}
