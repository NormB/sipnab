// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Whether an answer is the WHOLE answer, on every tool result at once.
//!
//! # The defect this exists for
//!
//! A file source is read on a background thread while tool calls are already
//! being answered. An agent issues its first call milliseconds after
//! `notifications/initialized`, inside a window a human client never sees, and
//! is handed a page computed over whatever had arrived by then. Measured on the
//! released 0.5.130 binary: `list_dialogs` answered `total_matched: 6` on a
//! capture holding 18,241 dialogs, and said `truncated: false` while doing it.
//! `find_problems` answered `total_matched: 0, truncated: false` on a capture
//! holding 240 problem dialogs.
//!
//! Neither number was wrong about the store. Both responses were wrong about
//! themselves: `truncated: false` is an affirmative claim that nothing was
//! withheld, and it was emitted when the set was a thousandth of the answer.
//!
//! The mechanism to say so already existed and was correct —
//! `capture_status.source_exhausted` flips `false` to `true` exactly when it
//! should, `tail_dialogs` carries it in its own envelope, and the tool docs
//! name the remedy. What was missing is that every OTHER result-set tool made
//! the caller take that fact from a second call to a different tool. One
//! response was self-describing and forty-odd were not.
//!
//! # Why this is applied centrally
//!
//! [`stamp`] runs once, in `SipnabMcp::call_tool`, on the way out — the same
//! place, and for the same reason, as [`crate::mcp::structured::attach`].
//! Fifty-one tools build their results in fifty-one places and eight response
//! types are pages; a per-tool field is a rule fifty-one authors have to
//! remember, and the next tool registered would be the first one without it
//! with nothing to say so. Applying it at the ONE point every call already
//! passes through makes coverage a property of the dispatch instead of a habit.
//!
//! It runs BEFORE `structured::attach`, so the text block and
//! `structuredContent` carry the same document — the guarantee that module
//! exists to hold.
//!
//! # The two facts, and the one question they answer
//!
//! - [`SOURCE_EXHAUSTED_KEY`] — the source has been read to its end. False
//!   while a file is still loading.
//! - [`SOURCE_STOPPED_EARLY_KEY`] — the read of a source ENDED BEFORE the
//!   source did: a truncated dump file, or a read error part-way through.
//!   `sipnab -N -I truncated.pcap` already prints
//!   `0 of 1 file(s) read in full, 1 stopped early` on stderr and no MCP
//!   response said anything at all (VAL2). `capture_health` is precisely the
//!   tool an agent calls to ask whether a capture is sound.
//!
//! A caller reading ONE response answers "is this the whole answer?" with
//! [`answer_is_whole`]: both fields, no second call, no second tool.
//!
//! Both are booleans and never strings. `capture_health` samples a live
//! production capture carrying other people's calls and its response type is
//! structurally string-free so that it cannot leak packet content; a stamp that
//! injected prose would dissolve that guarantee from the outside.
//!
//! `note_in_prose` is not an exception to that. The one thing on this surface
//! that IS prose — a drawn ladder, a rendered report — has no object and no
//! `outputSchema` to violate, and the block is appended only there. Nothing
//! with a key to carry a field is ever handed a sentence.
//!
//! # `truncated: false` is not emitted unless it is true
//!
//! `truncated` keeps its meaning — the row cap withheld matching rows — and
//! `true` is emitted whenever it holds, because a cap that bit is a fact
//! regardless of how much has loaded. What is suppressed is the FALSE reading:
//! while the answer is not whole, `truncated: false` is removed rather than
//! sent, so a caller that reads only that field is handed no claim instead of a
//! wrong one. This is the shape `evaluate_expectations` already uses when a
//! rule's population is empty — *"unevaluable: no seizure was in scope... a
//! gate does not pass on data it never judged"* — a refusal to answer, rather
//! than an answer that happens to look reassuring.
//!
//! JSON absence and `false` are different values in every client that parses
//! it, which is what makes the removal readable rather than merely quieter.

use std::sync::atomic::{AtomicBool, Ordering};

use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Map, Value};

/// Envelope key: the source has been read to its end.
pub const SOURCE_EXHAUSTED_KEY: &str = "source_exhausted";

/// Envelope key: a source's read ended before the source did.
pub const SOURCE_STOPPED_EARLY_KEY: &str = "source_stopped_early";

/// The row-cap flag this module suppresses when it would read as an assurance.
const TRUNCATED_KEY: &str = "truncated";

/// The `get_capture_report` field VAL4 measured reading backwards.
const COMPLETE_KEY: &str = "complete";

/// Tools whose answer cannot change as more of the capture is read.
///
/// Everything else is stamped, which is the direction that fails safe: a tool
/// added tomorrow carries the fields without anyone remembering to ask for
/// them, and only a deliberate entry here opts out.
///
/// Each entry earns its place by reading NO capture store:
///
/// - `compare_captures` reads two files from `--mcp-file-root` and says so in
///   its own description — *"Neither file becomes the loaded capture and no
///   answer about the loaded capture changes."*
/// - `decode_evidence`, `explain_response_code`, `explain_rule`,
///   `show_evidence` and `list_tls_libraries` answer from a frame the caller
///   handed over, from the IANA registry, from the rule catalog, or from the
///   host's linker.
/// - `analyze_vcon` analyzes a container the caller handed over, in stores
///   of its own, and `vcon_directory_report` the containers in a directory
///   of the file root, likewise.
/// - `list_captures` lists files on disk, and `vcon_spool_status` counts
///   the files in the vCon export spool.
/// - `list_named_filters` lists the `[filters]` table from the config file.
/// - `server_capabilities` describes the binary, and `fleet_inventory` the
///   process.
/// - `fleet_traffic` and `fleet_alerts` return the fleet center's answer.
///
/// `mcp_completeness_test.rs` derives the set of store-reading tools from the
/// source and fails if any of them appears here.
pub const SOURCE_INDEPENDENT_TOOLS: &[&str] = &[
    // Analyzes a container the caller handed over, rebuilt into stores of its
    // own. How much of the server's capture has been read says nothing about
    // it; what the container could not supply is in its own `not_recomputed`.
    "analyze_vcon",
    "compare_captures",
    "decode_evidence",
    // Answers about ONE frame on disk, reached by pointer. Its answer does not
    // move with how much of the capture has been read, so a completeness stamp
    // about the capture would describe something the caller did not ask about.
    "decode_ng",
    "explain_response_code",
    "explain_rule",
    // Describes the process: its build, binary and configuration digests,
    // privilege and cumulative counters. It reads no capture store and claims
    // no completeness, and `GET /v1/inventory` returns the same document from
    // the same builder; a stamp here would make the two surfaces differ.
    "fleet_inventory",
    // Ask the fleet center `[fleet] center_file` names, about the rollups
    // other members sent it. How much of this server's capture has been read
    // says nothing about them; the center's own `complete` says what it read.
    "fleet_alerts",
    "fleet_traffic",
    // Reads one container from the operator's vCon store. How much of the
    // capture has been read says nothing about what another system holds.
    "fetch_vcon",
    "list_captures",
    // The `[filters]` table the run resolved at startup, from the config
    // file. It reads no capture store, and `GET /v1/filters` returns the same
    // answer from the same builder; a stamp here would make the two differ.
    "list_named_filters",
    // Answers from the RELAY, not from the capture store. Stamping it with how
    // much of the capture has been read would attach a fact about sipnab's
    // reading to a statement made by another process.
    "query_relay",
    // The relay's own counters, for the same reason as `query_relay`: a
    // relay_reported figure is a statement another process made about itself,
    // and how much of the capture sipnab has read says nothing about it.
    // `relay_compare` is deliberately NOT here -- it reads the capture store for
    // its `sipnab_measured` side, so its answer does move with the load.
    "relay_stats",
    // The newest reading of those counters that this run's own
    // --relay-stats-interval poll obtained: still the relay's statement about
    // itself, held in the poll's store, not in the capture store.
    "relay_stats_polled",
    // Answer from the TFPS peer, not from the capture store, for the
    // reason `query_relay` gives: how much of the capture has been read
    // says nothing about what another process holds.
    "tfps_status",
    "tfps_banned",
    "tfps_dropped",
    "tfps_labels",
    "tfps_ban",
    "tfps_unban",
    "list_tls_libraries",
    "server_capabilities",
    "show_evidence",
    // Counts files in the `--export-vcon-dir` spool, which another process
    // drains. Its answer moves with the forwarder, not with how much of the
    // capture has been read.
    "vcon_spool_status",
    // Reads the containers in a directory of the file root into stores of
    // its own, as `analyze_vcon` does with one: the server's capture is not
    // what it answers about.
    "vcon_directory_report",
];

/// Tools whose `truncated` names something other than a withheld population.
///
/// `save_findings` reports whether the SUMMARY THE CALLER SUBMITTED was clipped
/// to fit. That has no relationship to how much of the capture has been read,
/// and suppressing it would both drop a fact the caller needs and break the
/// tool's declared `outputSchema`, which requires the field.
///
/// Every other `truncated` in this module tree — `DialogPage`, `MessagePage`,
/// `StreamPage`, `FindingsPage`, `CallTreeResponse`, `EndpointDetail`,
/// `TopTalkersResponse` — means "the cap kept matching rows out", which is
/// exactly the claim that must not be made while the population is still
/// arriving.
pub const TRUNCATED_IS_NOT_ABOUT_THE_POPULATION: &[&str] = &["save_findings"];

/// Set when a source THIS SERVER read stopped before its end.
///
/// The `-I` set the run started with is not recorded here: the capture layer
/// already tallies it, and [`source_stopped_early`] reads that tally rather
/// than keeping a second copy that could disagree with the exit code. What this
/// covers is the load `open_capture` starts, which the capture layer's file-set
/// reader never sees.
///
/// A process-global for the same reason `crate::capture::captured_packets` and
/// `crate::pipeline::portrange_skip_report` are: the fact belongs to the RUN
/// rather than to any one server object, and `capture_status` already reports
/// two of its neighbors.
///
/// Written by [`note_source_stopped_early`] and cleared by
/// [`clear_source_stopped_early`] when a new capture starts.
static SOURCE_STOPPED_EARLY: AtomicBool = AtomicBool::new(false);

/// Record that a source's read ended before the source did.
///
/// Truncated dump file, a read error part-way through, a decompression that
/// failed mid-stream: anything that leaves the analysis resting on part of a
/// file. Idempotent — a second stopped-early source cannot un-say the first.
pub fn note_source_stopped_early() {
    // Release, paired with the Acquire in `source_stopped_early`: whatever the
    // reader wrote into the stores before it gave up is visible to any reader
    // that sees this flag.
    SOURCE_STOPPED_EARLY.store(true, Ordering::Release);
}

/// Set once a capture has replaced the `-I` set the run started with.
///
/// The run-level tally still describes the run, and after `open_capture` it no
/// longer describes the loaded capture: those dialogs were cleared, and the new
/// file is not made unsound by a file that is no longer in the stores. A
/// false accusation and a missing one are the same defect pointed opposite
/// ways, and this is the one that would arrive by inheritance.
static RUN_TALLY_SUPERSEDED: AtomicBool = AtomicBool::new(false);

/// Clear the stopped-early record, for a capture that is being replaced.
///
/// `open_capture` rotates the capture identity and clears both stores; carrying
/// the previous file's partial-read fact into the new one would report a sound
/// capture as unsound for the life of the process. That applies to the `-I`
/// set's own tally too, which is why this supersedes it rather than only
/// clearing this module's flag.
pub fn clear_source_stopped_early() {
    SOURCE_STOPPED_EARLY.store(false, Ordering::Release);
    RUN_TALLY_SUPERSEDED.store(true, Ordering::Release);
}

/// Whether any source's read ended before the source did.
///
/// Two records, one answer. The capture layer tallies the `-I` set it read and
/// publishes it as [`crate::output::run_integrity`] — the same record that
/// decides the process exit status, so an MCP client and `$?` cannot be told
/// different things about one run. This module adds only what that tally cannot
/// see: a capture `open_capture` loaded afterwards, on a thread the file-set
/// reader knows nothing about.
///
/// `input_lost` rather than `files_stopped_early` alone, because a file that
/// would not open at all is the most partial read there is and the analysis
/// resting on it is no sounder for the file having produced zero packets
/// instead of some.
#[must_use]
pub fn source_stopped_early() -> bool {
    if SOURCE_STOPPED_EARLY.load(Ordering::Acquire) {
        return true;
    }
    !RUN_TALLY_SUPERSEDED.load(Ordering::Acquire)
        && crate::output::run_integrity::snapshot().input_lost
}

/// Whether an answer computed now covers the whole source.
///
/// Both halves are needed and neither implies the other. A file still loading
/// is not exhausted; a truncated file IS exhausted, because the reader reached
/// the end of what there was to read, and the analysis still rests on part of a
/// capture.
#[must_use]
pub fn answer_is_whole(source_exhausted: bool, stopped_early: bool) -> bool {
    source_exhausted && !stopped_early
}

/// Stamp one tool result with how much of the source is behind it.
///
/// A no-op for an error result and for a tool in [`SOURCE_INDEPENDENT_TOOLS`].
///
/// # Arguments
///
/// * `tool` — the registered tool name, as `call_tool` received it.
/// * `source_exhausted` — the shared flag `capture_status` reports.
/// * `stopped_early` — [`source_stopped_early`], read by the caller.
/// * `result` — the successful result, rewritten in place.
///
/// Both facts are PARAMETERS rather than reads of the process globals. A test
/// that had to set a global to describe a capture would be setting it for every
/// other test in the binary at the same time, and `cargo test` runs them
/// concurrently: the shape rules below would then pass or fail on which test
/// won a race.
///
/// # What it does to an object payload
///
/// Inserts both keys, never overwriting one the tool set itself:
/// `capture_status` and `tail_dialogs` read their own flag under `Acquire`
/// beside a `done` they must not disagree with, and this must not race them
/// into a different answer.
///
/// Removes `truncated` when it is `false` and the answer is not whole, unless
/// the tool is in [`TRUNCATED_IS_NOT_ABOUT_THE_POPULATION`].
///
/// Forces `complete` to `false` when the answer is not whole. `complete` says
/// *"whether sipnab read all of its input"*
/// ([`crate::analysis::CaptureAnalysis::complete`]), and while a file is still
/// being read that is false by construction. Measured before this gate: the
/// same tool on the same session answered `complete: true` at
/// `frames_read: 312` and `complete: false` at `frames_read: 365747` — `true`
/// over 0.09% of the file and `false` once the file had been read (VAL4).
///
/// # What it does to an array payload
///
/// A top-level array has no key to carry a field, so the envelope is APPENDED
/// as a further content block rather than wrapped around it: wrapping would
/// change the payload's published shape, and appending leaves the first block
/// exactly as it was.
///
/// **No registered tool takes this branch today.** `timeline` did until VAL16
/// gave it the `TimelinePage` envelope, and
/// `no_tool_answers_with_a_top_level_array` in
/// `tests/mcp_protocol_features_test.rs` now drives every drivable tool and
/// refuses one that answers with an array. The branch is kept because that gate
/// is what makes it unreachable, and a payload shape is a thing a tool author
/// can change in one line.
///
/// # What it does to a rendered document
///
/// A payload that is neither a JSON object nor a JSON array — a drawn ladder,
/// a Markdown report — has no envelope at all, so the fact is stated in the
/// document itself instead. See `note_in_prose`.
pub fn stamp(tool: &str, source_exhausted: bool, stopped_early: bool, result: &mut CallToolResult) {
    if result.is_error == Some(true) || SOURCE_INDEPENDENT_TOOLS.contains(&tool) {
        return;
    }
    let Some(ContentBlock::Text(block)) = result.content.first() else {
        return;
    };
    // The leading-character check is not an optimization for its own sake: it
    // keeps `render_ladder`-shaped results — kilobytes of drawn diagram — from
    // being handed to a JSON parser once per call to learn what their first
    // character already said.
    let text = block.text.trim_start();
    let object = text.starts_with('{');
    if !object && !text.starts_with('[') {
        note_in_prose(result, source_exhausted, stopped_early);
        return;
    }
    let Ok(value) = serde_json::from_str::<Value>(&block.text) else {
        return;
    };

    match value {
        Value::Object(mut map) if is_instance_document(&map) => {
            // An RFC 7951 instance document (`get_capture_report` in its
            // `yang-json` format). Section 4 of that RFC admits only
            // module-qualified members at its top, so the two facts cannot be
            // inserted there without making the document invalid for every
            // YANG validator -- they go in a block of their own, the way an
            // array payload's do. What IS inside is still corrected: a
            // `complete: true` over a partial read is the VAL4 defect again,
            // one level down.
            if !answer_is_whole(source_exhausted, stopped_early) {
                for container in map.values_mut() {
                    if let Value::Object(inner) = container {
                        refuse_complete(inner);
                    }
                }
            }
            let Ok(text) = serde_json::to_string(&Value::Object(map)) else {
                return;
            };
            result.content[0] = ContentBlock::text(text);
            // The tool may already have written an envelope beside the
            // document -- `get_capture_report` puts its `capture_identity`
            // there for the same RFC 7951 reason. The facts join it, so the
            // answer keeps one envelope rather than two.
            let tool_envelope = match result.content.get(1) {
                Some(ContentBlock::Text(b)) => match serde_json::from_str::<Value>(&b.text) {
                    Ok(Value::Object(map)) => Some(map),
                    _ => None,
                },
                _ => None,
            };
            let joined = tool_envelope.is_some();
            let mut envelope = tool_envelope.unwrap_or_default();
            insert_facts(&mut envelope, source_exhausted, stopped_early);
            let Ok(text) = serde_json::to_string(&Value::Object(envelope)) else {
                return;
            };
            if joined {
                result.content[1] = ContentBlock::text(text);
            } else {
                result.content.push(ContentBlock::text(text));
            }
        }
        Value::Object(mut map) => {
            apply(&mut map, tool, source_exhausted, stopped_early);
            let Ok(text) = serde_json::to_string(&Value::Object(map)) else {
                return;
            };
            result.content[0] = ContentBlock::text(text);
        }
        Value::Array(_) => {
            let mut envelope = Map::new();
            insert_facts(&mut envelope, source_exhausted, stopped_early);
            let Ok(text) = serde_json::to_string(&Value::Object(envelope)) else {
                return;
            };
            result.content.push(ContentBlock::text(text));
        }
        _ => {}
    }
}

/// State the fact in prose, for an answer that is a drawing (VAL17).
///
/// `render_ladder`, and `get_capture_report` / `get_dialog_report` in their
/// `markdown` and `text` arms, answer with a document rather than an object.
/// There is no key to put [`SOURCE_EXHAUSTED_KEY`] in, so `docs/mcp-tools.md`
/// sent that reader to `capture_status` for it: a second call, to a different
/// tool, for the one fact every JSON answer on this surface carries in its own
/// envelope. Measured before this: a ladder drawn over a capture whose read
/// stopped part-way was byte-identical to one drawn over the whole file, and a
/// `markdown` capture report drawn 12 frames into a 36,000-frame load said
/// *"Every frame decoded ... so this is a statement about the capture, not
/// only about what sipnab could read of it."*
///
/// Three decisions, none of them made here for the first time:
///
/// * **Nothing at all when the answer is whole.** `--report` settled it:
///   [`crate::output::run_integrity::RunIntegrity::report_notice`] returns
///   `None` on a clean run, for the reason its neighbor states — a marker
///   emitted on every run "changes the shape of every existing consumer's
///   input to report that nothing happened". A caveat on every ladder is a
///   caveat nobody reads, which leaves the one that matters unread too.
///
/// * **The same predicate the envelope uses.** [`answer_is_whole`], not a
///   looser one of its own. The `json` and `markdown` arms of one tool
///   disagreeing about one capture is the drift [`crate::mcp::structured`]
///   exists to prevent, a format over.
///
/// * **Inside the document, appended.** VAL16's lesson: `timeline`'s envelope
///   arrived as a further content block, which worked and was still wrong,
///   because a client reading `content[0]` had no reason to look anywhere
///   else. Appending is also what `--report` does, and it leaves the drawing
///   entirely alone: a ladder is aligned column by column, and nothing here
///   writes inside it or ahead of its first line.
///
/// The block is rebuilt rather than extended in place because `ContentBlock`
/// hands out no mutable access to the text it holds; the copy is paid for only
/// on the path that has something to say, which is the rare one.
fn note_in_prose(result: &mut CallToolResult, source_exhausted: bool, stopped_early: bool) {
    if answer_is_whole(source_exhausted, stopped_early) {
        return;
    }
    let mut reasons = Vec::new();
    if !source_exhausted {
        reasons.push(
            "the capture is still being read; this document describes only what had \
             loaded when it was drawn -- poll capture_status until source_exhausted \
             is true"
                .to_string(),
        );
    }
    if stopped_early {
        // The words `--report` uses for the same fact, minus the counts. The
        // file tally belongs to the `-I` set; a capture `open_capture` loaded
        // afterwards has no place in it, and inventing "1 of 1" for that case
        // would put a measured-looking number in front of a reader that
        // nothing measured.
        reasons.push(
            "a capture file was not read to the end; this document rests on a partial \
             read"
                .to_string(),
        );
    }
    debug_assert!(
        !reasons.is_empty(),
        "an answer that is not whole is not whole for a reason, and a heading \
         with nothing under it accuses without naming anything"
    );
    let notice = crate::output::run_integrity::incomplete_notice(&reasons);
    let ContentBlock::Text(block) = &result.content[0] else {
        return;
    };
    let mut text = block.text.clone();
    text.push_str(&notice);
    result.content[0] = ContentBlock::text(text);
}

/// The most bytes [`stamp`] can add to an object payload.
///
/// The byte budget in [`crate::mcp::budget`] is applied inside a tool, before
/// this module stamps the result, so it reserves the stamp's bytes in advance
/// instead of measuring them. The stamp's largest growth is both facts
/// inserted at `false` (the longer spelling) and the longest
/// `dialogs_examined` ([`stamp_examined`]), plus `complete: true` turned to
/// `false` — one byte. Removing `truncated: false` only shrinks a page.
///
/// Derived by serializing the facts rather than written as a number, so a
/// renamed key moves the reserve with it.
#[must_use]
pub fn stamp_growth_bound() -> usize {
    let mut facts = Map::new();
    insert_facts(&mut facts, false, false);
    // What `stamp_examined` adds, at its longest.
    facts.insert(DIALOGS_EXAMINED_KEY.into(), u64::MAX.into());
    // `{"a":false,"b":false}` inserted into a non-empty object costs its
    // members plus one separating comma: the braces (2) are not paid, the
    // comma (1) is.
    let members =
        serde_json::to_string(&Value::Object(facts)).map_or(0, |s| s.len().saturating_sub(1));
    // `true` -> `false` on `complete`.
    members + ("false".len() - "true".len())
}

/// Both facts, without disturbing a value the tool already published.
fn insert_facts(map: &mut Map<String, Value>, source_exhausted: bool, stopped_early: bool) {
    map.entry(SOURCE_EXHAUSTED_KEY)
        .or_insert_with(|| Value::Bool(source_exhausted));
    map.entry(SOURCE_STOPPED_EARLY_KEY)
        .or_insert_with(|| Value::Bool(stopped_early));
}

/// The whole rewrite of one object payload. See [`stamp`].
fn apply(map: &mut Map<String, Value>, tool: &str, source_exhausted: bool, stopped_early: bool) {
    insert_facts(map, source_exhausted, stopped_early);
    if answer_is_whole(source_exhausted, stopped_early) {
        return;
    }
    if !TRUNCATED_IS_NOT_ABOUT_THE_POPULATION.contains(&tool)
        && map.get(TRUNCATED_KEY) == Some(&Value::Bool(false))
    {
        map.remove(TRUNCATED_KEY);
    }
    refuse_complete(map);
}

/// Take back a `complete: true` the answer has not earned. See [`stamp`].
fn refuse_complete(map: &mut Map<String, Value>) {
    if map.get(COMPLETE_KEY) == Some(&Value::Bool(true)) {
        map.insert(COMPLETE_KEY.to_string(), Value::Bool(false));
    }
}

/// Whether a payload is an RFC 7951 instance document: an object whose every
/// top-level member is module-qualified (`module:node`). No other answer on
/// this surface has a colon in a top-level key.
fn is_instance_document(map: &Map<String, Value>) -> bool {
    !map.is_empty() && map.keys().all(|k| k.contains(':'))
}

/// The key [`stamp_examined`] writes.
const DIALOGS_EXAMINED_KEY: &str = "dialogs_examined";

/// Add `dialogs_examined`, how many dialogs the store held, to a page of
/// dialogs or messages: an empty page then says how far it looked.
pub fn stamp_examined(result: &mut CallToolResult, dialogs: usize) {
    let Some(ContentBlock::Text(block)) = result.content.first() else {
        return;
    };
    let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(&block.text) else {
        return;
    };
    map.insert(DIALOGS_EXAMINED_KEY.into(), dialogs.into());
    if let Ok(text) = serde_json::to_string(&Value::Object(map)) {
        result.content[0] = ContentBlock::text(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestError = Box<dyn std::error::Error>;

    /// One text block holding `json`, the shape every tool returns.
    fn json_result(json: &str) -> CallToolResult {
        CallToolResult::success(vec![ContentBlock::text(json)])
    }

    /// The payload of a stamped result, parsed back.
    fn payload(result: &CallToolResult) -> Result<Value, TestError> {
        let ContentBlock::Text(block) = &result.content[0] else {
            return Err("the fixture's first block is text".into());
        };
        Ok(serde_json::from_str(&block.text).map_err(|e| format!("payload parses: {e:?}"))?)
    }

    /// No stamp grows an object payload by more than the bound the byte
    /// budget reserves for it, in any load state.
    #[test]
    fn stamp_growth_never_exceeds_its_bound() -> Result<(), TestError> {
        let shapes = [
            r#"{"dialogs":[],"truncated":false,"next_cursor":null}"#,
            r#"{"messages":[],"complete":true,"truncated":false}"#,
            r#"{"messages":[],"complete":true}"#,
            r#"{"rows":[1,2,3],"truncated":true,"next_cursor":"x"}"#,
            r#"{}"#,
        ];
        let mut largest = 0usize;
        for shape in shapes {
            for (exhausted, stopped) in [(true, false), (false, false), (true, true), (false, true)]
            {
                let mut result = json_result(shape);
                stamp("get_dialog", exhausted, stopped, &mut result);
                stamp_examined(&mut result, usize::MAX);
                let ContentBlock::Text(block) = &result.content[0] else {
                    return Err("text block".into());
                };
                let grew = block.text.len().saturating_sub(shape.len());
                largest = largest.max(grew);
                assert!(
                    grew <= stamp_growth_bound(),
                    "{shape} grew {grew} bytes at exhausted={exhausted} \
                     stopped={stopped}; the bound is {}",
                    stamp_growth_bound()
                );
            }
        }
        assert_eq!(
            largest,
            stamp_growth_bound(),
            "the bound is reached by some shape, so it is not padding"
        );
        Ok(())
    }

    /// A page answered mid-load says so in its own envelope.
    #[test]
    fn an_undrained_page_carries_source_exhausted_false() -> Result<(), TestError> {
        let mut result = json_result(r#"{"total_matched":6,"truncated":false}"#);
        stamp("list_dialogs", false, false, &mut result);

        assert_eq!(payload(&result)?["source_exhausted"], Value::Bool(false));
        Ok(())
    }

    /// The affirmative claim VAL3 measured is not made while it is unearned.
    #[test]
    fn truncated_false_is_removed_while_the_source_is_undrained() -> Result<(), TestError> {
        let mut result = json_result(r#"{"total_matched":6,"truncated":false}"#);
        stamp("list_dialogs", false, false, &mut result);

        let page = payload(&result)?;
        assert!(
            page.get("truncated").is_none(),
            "`truncated: false` claims nothing was withheld; mid-load it is \
             unearned and must be absent rather than false: {page}"
        );
        Ok(())
    }

    /// A cap that bit is a fact whatever the load state, so it is still said.
    #[test]
    fn truncated_true_survives_an_undrained_source() -> Result<(), TestError> {
        let mut result = json_result(r#"{"total_matched":6000,"truncated":true}"#);
        stamp("list_dialogs", false, false, &mut result);

        assert_eq!(payload(&result)?["truncated"], Value::Bool(true));
        Ok(())
    }

    /// A drained, intact source answers exactly as it did before this module.
    #[test]
    fn a_whole_answer_keeps_truncated_false() -> Result<(), TestError> {
        let mut result = json_result(r#"{"total_matched":6,"truncated":false}"#);
        stamp("list_dialogs", true, false, &mut result);

        let page = payload(&result)?;
        assert_eq!(page["truncated"], Value::Bool(false));
        assert_eq!(page["source_exhausted"], Value::Bool(true));
        assert_eq!(page["source_stopped_early"], Value::Bool(false));
        Ok(())
    }

    /// `save_findings.truncated` is about the caller's own submitted text.
    #[test]
    fn save_findings_keeps_its_own_truncated_flag() -> Result<(), TestError> {
        let mut result = json_result(r#"{"seq":1,"truncated":false}"#);
        stamp("save_findings", false, false, &mut result);

        assert_eq!(
            payload(&result)?["truncated"],
            Value::Bool(false),
            "this flag reports whether the SUMMARY was clipped, and its \
             outputSchema requires it"
        );
        Ok(())
    }

    /// VAL4: `complete` cannot read `true` over a partial read.
    #[test]
    fn complete_is_false_while_the_source_is_undrained() -> Result<(), TestError> {
        let mut result = json_result(r#"{"frames_read":312,"complete":true}"#);
        stamp("get_capture_report", false, false, &mut result);

        assert_eq!(
            payload(&result)?["complete"],
            Value::Bool(false),
            "`complete` says sipnab read all of its input"
        );
        Ok(())
    }

    /// An RFC 7951 document keeps its top level qualified, carries the two
    /// facts in a block beside it, and still cannot say `complete: true` over
    /// a partial read.
    ///
    /// Inserting `source_exhausted` beside `sipnab-diagnosis:capture-analysis`
    /// the way every other object gets it would publish a document every YANG
    /// validator refuses: [RFC 7951 section 4](https://www.rfc-editor.org/rfc/rfc7951.html#section-4) admits nothing unqualified at the
    /// top. And the forced `false` has to reach one level down, where the
    /// document keeps its `complete`.
    #[test]
    fn an_instance_document_carries_the_facts_beside_it_and_cannot_claim_complete()
    -> Result<(), TestError> {
        let mut result = json_result(
            r#"{"sipnab-diagnosis:capture-analysis":{"frames-read":"312","complete":true}}"#,
        );
        stamp("get_capture_report", false, false, &mut result);

        let doc = payload(&result)?;
        let top = doc.as_object().ok_or("an object")?;
        assert!(
            top.keys().all(|k| k.contains(':')),
            "an unqualified member reached the top of the document: {doc}"
        );
        assert_eq!(
            doc["sipnab-diagnosis:capture-analysis"]["complete"],
            Value::Bool(false),
            "`complete` read `true` over a partial read inside the document"
        );
        let ContentBlock::Text(envelope) = &result.content[1] else {
            return Err("the facts must follow the document as a block of their own".into());
        };
        let envelope: Value =
            serde_json::from_str(&envelope.text).map_err(|e| format!("JSON: {e:?}"))?;
        assert_eq!(envelope["source_exhausted"], Value::Bool(false));
        assert_eq!(envelope["source_stopped_early"], Value::Bool(false));
        Ok(())
    }

    /// When the tool already wrote an envelope beside the document (the
    /// `capture_identity` that `get_capture_report` cannot put inside it), the
    /// two facts join that envelope rather than following in a third block.
    /// One envelope per answer is what a reader takes from `content[1]`.
    #[test]
    fn an_instance_document_envelope_written_by_the_tool_receives_the_facts()
    -> Result<(), TestError> {
        let mut result = CallToolResult::success(vec![
            ContentBlock::text(r#"{"sipnab-diagnosis:capture-analysis":{"complete":true}}"#),
            ContentBlock::text(r#"{"capture_identity":{"instance":"i"}}"#),
        ]);
        stamp("get_capture_report", true, false, &mut result);

        assert_eq!(result.content.len(), 2, "a third block was added");
        let ContentBlock::Text(envelope) = &result.content[1] else {
            return Err("the envelope must stay the second block".into());
        };
        let envelope: Value =
            serde_json::from_str(&envelope.text).map_err(|e| format!("JSON: {e:?}"))?;
        assert_eq!(envelope["capture_identity"]["instance"], "i");
        assert_eq!(envelope["source_exhausted"], Value::Bool(true));
        assert_eq!(envelope["source_stopped_early"], Value::Bool(false));
        Ok(())
    }

    /// Read in full, the document is left exactly as the tool wrote it.
    #[test]
    fn a_whole_instance_document_is_untouched() -> Result<(), TestError> {
        let text = r#"{"sipnab-diagnosis:capture-analysis":{"complete":true}}"#;
        let mut result = json_result(text);
        stamp("get_capture_report", true, false, &mut result);

        assert_eq!(
            payload(&result)?,
            serde_json::from_str::<Value>(text).map_err(|e| format!("JSON: {e:?}"))?
        );
        assert_eq!(result.content.len(), 2, "the facts still travel beside it");
        Ok(())
    }

    /// And is left alone once the file really has been read.
    #[test]
    fn complete_is_untouched_on_a_drained_source() -> Result<(), TestError> {
        let mut result = json_result(r#"{"frames_read":365747,"complete":true}"#);
        stamp("get_capture_report", true, false, &mut result);

        assert_eq!(payload(&result)?["complete"], Value::Bool(true));
        Ok(())
    }

    /// A truncated file is exhausted AND partial; both facts are reported.
    #[test]
    fn a_stopped_early_source_is_disclosed_even_though_it_drained() -> Result<(), TestError> {
        let mut result = json_result(r#"{"packets_seen":10,"complete":true}"#);
        stamp("capture_health", true, true, &mut result);

        let health = payload(&result)?;
        assert_eq!(health["source_exhausted"], Value::Bool(true));
        assert_eq!(health["source_stopped_early"], Value::Bool(true));
        assert_eq!(
            health["complete"],
            Value::Bool(false),
            "a capture read in part is not a capture read in full"
        );
        Ok(())
    }

    /// The stamp carries no string, so `capture_health` stays string-free.
    #[test]
    fn nothing_this_module_inserts_is_a_string() -> Result<(), TestError> {
        let mut result = json_result("{}");
        stamp("capture_health", false, true, &mut result);

        let health = payload(&result)?;
        let object = health.as_object().ok_or("object payload")?;
        assert_eq!(object.len(), 2, "exactly the two facts: {health}");
        for (key, value) in object {
            assert!(
                value.is_boolean(),
                "{key} is not a boolean; capture_health's response type is \
                 structurally string-free so it cannot leak packet content"
            );
        }
        Ok(())
    }

    /// An array payload gets the envelope appended, not wrapped.
    ///
    /// Driven from a synthetic array rather than from a tool: no registered
    /// tool answers with one any more, and a gate refuses any that starts.
    #[test]
    fn an_array_payload_gets_the_envelope_as_a_further_block() -> Result<(), TestError> {
        let mut result = json_result(r#"[{"start":"2026-01-01T00:00:00Z","dialogs":2}]"#);
        stamp("timeline", false, false, &mut result);

        assert!(
            payload(&result)?.is_array(),
            "the first block keeps the published shape"
        );
        assert_eq!(result.content.len(), 2, "the envelope is a second block");
        let ContentBlock::Text(block) = &result.content[1] else {
            return Err("the envelope block is text".into());
        };
        let envelope: Value =
            serde_json::from_str(&block.text).map_err(|e| format!("envelope parses: {e:?}"))?;
        assert_eq!(envelope["source_exhausted"], Value::Bool(false));
        assert_eq!(envelope["source_stopped_early"], Value::Bool(false));
        Ok(())
    }

    /// A tool that already reports the flag keeps its own, better-ordered read.
    #[test]
    fn a_flag_the_tool_set_itself_is_not_overwritten() -> Result<(), TestError> {
        let mut result = json_result(r#"{"source_exhausted":true}"#);
        stamp("capture_status", false, false, &mut result);

        assert_eq!(
            payload(&result)?["source_exhausted"],
            Value::Bool(true),
            "capture_status reads the flag under Acquire beside `done`; this \
             must not race it into a different answer"
        );
        Ok(())
    }

    /// A drawn ladder, as `render_ladder` answers with one.
    const LADDER: &str = "alice -> bob  INVITE\nbob -> alice  200 OK\n";

    /// The literal text of a result's first block.
    fn document(result: &CallToolResult) -> Result<String, TestError> {
        let ContentBlock::Text(block) = &result.content[0] else {
            return Err("the fixture's first block is text".into());
        };
        Ok(block.text.clone())
    }

    /// A whole answer's document is byte-identical to what the tool drew.
    ///
    /// The half that keeps the other half readable: a caveat appended to every
    /// ladder is a caveat nobody reads. `--report` made this call first --
    /// `report_notice` returns `None` on a clean run -- and this mirrors it.
    #[test]
    fn a_whole_rendered_document_is_left_alone() -> Result<(), TestError> {
        let mut result = json_result(LADDER);
        stamp("render_ladder", true, false, &mut result);

        assert_eq!(result.content.len(), 1);
        assert_eq!(
            document(&result)?,
            LADDER,
            "a capture read in full is not accused, and the drawing is \
             returned exactly as it was drawn"
        );
        Ok(())
    }

    /// VAL17: a document has no envelope, so it says it in its own words.
    ///
    /// Never handed to a JSON parser either — the leading-character check in
    /// [`stamp`] decides this before any parse is attempted.
    #[test]
    fn a_rendered_document_states_incompleteness_in_its_own_text() -> Result<(), TestError> {
        let mut result = json_result(LADDER);
        stamp("render_ladder", false, false, &mut result);

        assert_eq!(result.content.len(), 1, "no second block to overlook");
        let doc = document(&result)?;
        assert!(
            doc.starts_with(LADDER),
            "the drawing keeps its first line and its alignment; the block is \
             appended after it, the way `--report` appends it: {doc}"
        );
        assert!(
            doc.contains("INCOMPLETE RUN"),
            "the reader of a ladder has no `$?` and no JSON, which is the case \
             this block was written for: {doc}"
        );
        assert!(
            doc.contains("still being read"),
            "a capture still arriving is a different situation from one read \
             to a premature end, and the reader has to act on one of them: \
             {doc}"
        );
        Ok(())
    }

    /// Two facts, two sentences: neither hides the other.
    #[test]
    fn a_rendered_document_names_every_reason_that_holds() -> Result<(), TestError> {
        let mut result = json_result(LADDER);
        stamp("get_capture_report", false, true, &mut result);

        let doc = document(&result)?;
        assert!(doc.contains("still being read"), "{doc}");
        assert!(
            doc.contains("partial read"),
            "a load still running does not un-say a file that stopped early: \
             {doc}"
        );
        Ok(())
    }

    /// A tool that opted out of the envelope opts out of the prose too.
    ///
    /// `show_evidence` answers about bytes the caller pointed at, not about
    /// how much of the capture has been read, and one rule governs both forms
    /// of the same statement.
    #[test]
    fn a_source_independent_tool_gets_no_prose_either() -> Result<(), TestError> {
        let mut result = json_result(LADDER);
        stamp("show_evidence", false, true, &mut result);

        assert_eq!(document(&result)?, LADDER);
        Ok(())
    }

    /// An error result's content is a message, not a payload.
    #[test]
    fn an_error_result_is_left_alone() -> Result<(), TestError> {
        let mut result = CallToolResult::error(vec![ContentBlock::text(r#"{"error":"nope"}"#)]);
        stamp("list_dialogs", false, false, &mut result);

        assert_eq!(payload(&result)?, serde_json::json!({"error": "nope"}));
        Ok(())
    }

    /// A tool whose answer cannot move with the load is not annotated.
    #[test]
    fn a_source_independent_tool_is_not_stamped() -> Result<(), TestError> {
        let mut result = json_result(r#"{"code":488}"#);
        stamp("explain_response_code", false, false, &mut result);

        assert_eq!(payload(&result)?, serde_json::json!({"code": 488}));
        Ok(())
    }

    /// Half-written JSON must not become a half-parsed structure, or panic.
    #[test]
    fn truncated_json_is_left_alone() -> Result<(), TestError> {
        let mut result = json_result(r#"{"schema_version":1,"dialogs":"#);
        stamp("list_dialogs", false, false, &mut result);

        let ContentBlock::Text(block) = &result.content[0] else {
            return Err("text block".into());
        };
        assert_eq!(block.text, r#"{"schema_version":1,"dialogs":"#);
        Ok(())
    }

    /// A result with no content must not index past the end.
    #[test]
    fn an_empty_result_is_left_alone() -> Result<(), TestError> {
        let mut result = CallToolResult::success(vec![]);
        stamp("list_dialogs", false, false, &mut result);

        assert!(result.content.is_empty());
        Ok(())
    }

    /// The two halves of "is this whole" are independent.
    #[test]
    fn an_answer_is_whole_only_when_drained_and_intact() -> Result<(), TestError> {
        assert!(answer_is_whole(true, false));
        assert!(!answer_is_whole(false, false), "still loading");
        assert!(
            !answer_is_whole(true, true),
            "read what there was, of a part"
        );
        assert!(!answer_is_whole(false, true));
        Ok(())
    }

    /// The run-wide record round-trips.
    ///
    /// The ONLY test in this module that touches the process globals. Every
    /// shape rule above takes both facts as parameters precisely so that this
    /// one cannot decide their outcome by winning or losing a race with them.
    ///
    /// It opens by superseding the run tally rather than asserting that tally
    /// is clear: `src/capture/file.rs`'s own unit tests publish read outcomes
    /// into it, and `cargo test` runs this binary's tests concurrently, so
    /// "nothing has been lost yet" is a claim about another test's progress.
    #[test]
    fn the_stopped_early_record_round_trips() -> Result<(), TestError> {
        clear_source_stopped_early();
        assert!(
            !source_stopped_early(),
            "a capture that replaced the run's own input starts unaccused"
        );
        note_source_stopped_early();
        assert!(source_stopped_early());
        note_source_stopped_early();
        assert!(
            source_stopped_early(),
            "a second partial source cannot un-say the first"
        );
        clear_source_stopped_early();
        assert!(
            !source_stopped_early(),
            "open_capture replaces the capture, and with it the record"
        );
        Ok(())
    }

    /// The opt-out list names tools, not typos.
    #[test]
    fn every_opt_out_is_spelled_as_a_tool_name() -> Result<(), TestError> {
        for name in SOURCE_INDEPENDENT_TOOLS
            .iter()
            .chain(TRUNCATED_IS_NOT_ABOUT_THE_POPULATION)
        {
            assert!(
                !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name} is not shaped like a registered tool name"
            );
        }
        Ok(())
    }
}
