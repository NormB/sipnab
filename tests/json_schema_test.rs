// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! JSON-Schema contract tests (verification plan M1 — T1.3).
//!
//! Validates sipnab's machine-readable output against versioned schemas in
//! `tests/schemas/`. Two surfaces are reachable from the CLI today and are
//! validated against *real* output here:
//!   * `message.schema.json`  ← `--json` NDJSON lines
//!   * `call_report.schema.json` ← `--call-report --json`
//!
//! `dialog.schema.json` (REST list summary) and `stream.schema.json` (full RTP
//! stream) are only emitted by the REST API; their live-output validation lands
//! in M3 (T3.2/T3.5, which depend on T1.3). Until then `all_schemas_compile`
//! proves every schema is well-formed.
//!
//! Per spec §13.3 every schema validated here also has a NEGATIVE test: a
//! schema that accepts anything is worthless, so we prove each one rejects a
//! wrong-typed field, a missing required field, and an unexpected field.

use std::process::Command;

use serde_json::Value;

#[path = "support/mod.rs"]
mod support;

use support::schema::{assert_valid, load_validator};

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// The Call-ID of the one dialog in `tests/fixtures/sip_call.pcap`. Its host
/// part moved to RFC 5737 documentation addresses in September 2026, when the
/// fixture was regenerated so that no committed capture carries an address from
/// a private network.
const SIP_CALL_ID: &str = "test-call-1@192.0.2.1";

/// Run the built binary with the determinism contract and return stdout.
///
/// # Arguments
/// * `args` — CLI arguments to pass.
///
/// # Returns
/// The process's stdout as UTF-8; panics on a non-zero exit.
///
/// # Side effects
/// Spawns the compiled `sipnab` binary with the deterministic env applied.
fn run_sipnab(args: &[&str]) -> Result<String, TestError> {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sipnab"));
    cmd.current_dir(manifest).args(args);
    support::deterministic_env(&mut cmd);
    let out = cmd.output()?;
    assert!(
        out.status.success(),
        "sipnab {args:?} exited {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

/// Every `--json` NDJSON line from the fixture validates against
/// `message.schema.json`, and at least 5 messages are produced.
#[test]
fn message_schema_validates_ndjson_output() -> Result<(), TestError> {
    let v = load_validator("message.schema.json")?;
    let out = run_sipnab(&["-N", "-I", "tests/fixtures/sip_call.pcap", "--json"])?;
    let mut n = 0;
    for line in out.lines().filter(|l| !l.trim().is_empty()) {
        let inst: Value = serde_json::from_str(line)
            .map_err(|e| format!("NDJSON line {n} not JSON: {e}\n{line}"))?;
        assert_valid(&v, &inst, &format!("message line {n}"));
        n += 1;
    }
    assert!(
        n >= 5,
        "expected several SIP messages from sip_call.pcap, got {n}"
    );
    Ok(())
}

/// Whether each per-message summary line of sipnab's human output labels its
/// message `(SDP)`, in output order. A summary line is
/// `HH:MM:SS.mmm SRC -> DST LABEL TRANSPORT`; header and body lines never
/// start with a timestamp.
fn human_sdp_labels(out: &str) -> Vec<bool> {
    out.lines()
        .filter(|l| {
            let b = l.as_bytes();
            b.len() > 13
                && b[2] == b':'
                && b[5] == b':'
                && b[8] == b'.'
                && b[..2].iter().all(u8::is_ascii_digit)
                && l.contains(" -> ")
        })
        .map(|l| l.contains(" (SDP) "))
        .collect()
}

/// The `has_sdp` of every `--json` line, in output order.
fn ndjson_has_sdp(out: &str) -> Result<Vec<bool>, TestError> {
    out.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let v: Value = serde_json::from_str(line)?;
            Ok(v["has_sdp"]
                .as_bool()
                .ok_or_else(|| format!("has_sdp is a boolean on every line: {line}"))?)
        })
        .collect()
}

/// Each `--json` record says `has_sdp: true` exactly where the per-message
/// line of the same run labels the message `(SDP)`: one rule, two renderings
/// of it, message for message.
#[test]
fn ndjson_has_sdp_matches_the_human_sdp_label() -> Result<(), TestError> {
    for fixture in [
        "tests/pcap-samples/sip-rtp-g711.pcap",
        "tests/pcap-samples/sip-sdp-example.pcap",
    ] {
        let human = human_sdp_labels(&run_sipnab(&["-N", "-I", fixture])?);
        let json = ndjson_has_sdp(&run_sipnab(&["-N", "-I", fixture, "--json"])?)?;
        assert!(
            json.len() >= 3,
            "{fixture}: several messages, got {}",
            json.len()
        );
        assert_eq!(
            json, human,
            "{fixture}: has_sdp per message vs the (SDP) label"
        );
        assert!(
            json.contains(&true) && json.contains(&false),
            "{fixture}: the fixture exercises both answers: {json:?}"
        );
    }
    Ok(())
}

/// The offer and the answer of the sample call are flagged, and nothing else:
/// INVITE and its 200 OK carry SDP, 100 Trying, ACK, BYE and the BYE's 200 do
/// not.
#[test]
fn ndjson_has_sdp_flags_the_offer_and_the_answer() -> Result<(), TestError> {
    let out = run_sipnab(&["-N", "-I", "tests/pcap-samples/sip-rtp-g711.pcap", "--json"])?;
    let flagged: Vec<String> = out
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| -> Result<Option<String>, TestError> {
            let v: Value = serde_json::from_str(line)?;
            let name = v["method"]
                .as_str()
                .map(str::to_string)
                .or_else(|| v["status_code"].as_u64().map(|c| c.to_string()))
                .ok_or("a method or a status code")?;
            let cseq = v["cseq"]["method"].as_str().unwrap_or("?");
            Ok((v["has_sdp"] == true).then(|| format!("{name}/{cseq}")))
        })
        .filter_map(Result::transpose)
        .collect::<Result<_, _>>()?;
    assert_eq!(
        flagged,
        ["INVITE/INVITE", "200/INVITE", "INVITE/INVITE", "200/INVITE"],
        "only the two calls' offers and answers carry SDP"
    );
    Ok(())
}

/// The INVITE of `tests/fixtures/sip_call.pcap` declares `application/sdp`
/// and sends `Content-Length: 0`: a delayed offer. Its per-message line reads
/// `INVITE`, not `INVITE (SDP)`, and its JSON says `has_sdp: false`; the 200 OK
/// of the same call carries no body either, so nothing in it is flagged.
#[test]
fn an_empty_sdp_body_is_flagged_nowhere() -> Result<(), TestError> {
    let fixture = "tests/fixtures/sip_call.pcap";
    let human = run_sipnab(&["-N", "-I", fixture])?;
    let first = human
        .lines()
        .find(|l| l.contains(" -> "))
        .ok_or("a per-message line")?;
    assert!(first.ends_with(" INVITE UDP"), "{first}");
    let json = ndjson_has_sdp(&run_sipnab(&["-N", "-I", fixture, "--json"])?)?;
    assert_eq!(json.first(), Some(&false), "{json:?}");
    assert!(
        !json.contains(&true),
        "no message of the call carries SDP: {json:?}"
    );
    assert_eq!(
        json,
        human_sdp_labels(&human),
        "the JSON has_sdp flags must match the (SDP) marks in the human output"
    );
    Ok(())
}

/// `has_sdp` is required and boolean: a line without it, or with it as a
/// string, fails `message.schema.json`.
#[test]
fn message_schema_requires_a_boolean_has_sdp() -> Result<(), TestError> {
    let v = load_validator("message.schema.json")?;
    let out = run_sipnab(&["-N", "-I", "tests/fixtures/sip_call.pcap", "--json"])?;
    let good: Value = serde_json::from_str(out.lines().next().ok_or("≥1 message")?)?;
    assert!(v.is_valid(&good), "sanity: real message must validate");
    let mut bad = good.clone();
    bad.as_object_mut()
        .ok_or("a JSON object")?
        .remove("has_sdp")
        .ok_or("the real line carries has_sdp")?;
    assert!(!v.is_valid(&bad), "must reject a line without has_sdp");
    let mut bad = good;
    bad["has_sdp"] = Value::String("true".into());
    assert!(!v.is_valid(&bad), "must reject has_sdp as a string");
    Ok(())
}

/// Negative test (spec §13.3): corrupting a real message line — wrong-typed
/// src_port, missing/wrong schema_version, extra field — makes validation fail.
#[test]
fn message_schema_rejects_malformed() -> Result<(), TestError> {
    let v = load_validator("message.schema.json")?;
    // Ground the negative test in a REAL good line, then corrupt it.
    let out = run_sipnab(&["-N", "-I", "tests/fixtures/sip_call.pcap", "--json"])?;
    let good: Value = serde_json::from_str(out.lines().next().ok_or("≥1 message")?)?;
    assert!(v.is_valid(&good), "sanity: real message must validate");

    // (a) wrong type for a required field
    let mut bad = good.clone();
    bad["src_port"] = Value::String("not-a-port".into());
    assert!(!v.is_valid(&bad), "must reject src_port as string");

    // (b) missing required field
    let mut bad = good.clone();
    bad.as_object_mut()
        .ok_or("bad.as_object_mut() is None")?
        .remove("schema_version");
    assert!(!v.is_valid(&bad), "must reject missing schema_version");

    // (c) wrong schema_version value
    let mut bad = good.clone();
    bad["schema_version"] = Value::from(2);
    assert!(!v.is_valid(&bad), "must reject schema_version != 1");

    // (d) unexpected extra field (additionalProperties:false)
    let mut bad = good.clone();
    bad["surprise"] = Value::Bool(true);
    assert!(!v.is_valid(&bad), "must reject unknown field");
    Ok(())
}

/// `--call-report --json` output validates against `call_report.schema.json`
/// for both a no-RTP call (empty timeline/streams) and an RTP G.711 call.
#[test]
fn call_report_schema_validates_output() -> Result<(), TestError> {
    let v = load_validator("call_report.schema.json")?;

    // No-RTP call: exercises the base shape with empty sdp_timeline/streams.
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/fixtures/sip_call.pcap",
        "--call-report",
        SIP_CALL_ID,
        "--json",
        "--no-cli-print",
    ])?;
    let inst: Value = serde_json::from_str(out.trim())?;
    assert_valid(&v, &inst, "call_report (sip_call)");

    // RTP call: exercises sdp_timeline entries + from_display/to_display.
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/pcap-samples/sip-rtp-g711.pcap",
        "--call-report",
        "1-1966@10.0.2.20",
        "--json",
        "--no-cli-print",
    ])?;
    let inst: Value = serde_json::from_str(out.trim())?;
    assert_valid(&v, &inst, "call_report (rtp g711)");

    // A call that actually went wrong, which is the shape the other two cannot
    // reach: both are healthy, so neither emits `signaling_diagnosis` at all.
    // The schema declared every other field with `additionalProperties: false`
    // and simply never mentioned this one, so real diagnosed output failed
    // validation while the suite stayed green — for as long as every fixture
    // here was a call with nothing wrong with it.
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/pcap-samples/sip-488-codec-reject.pcapng",
        "--call-report",
        "codec-reject-synth",
        "--json",
        "--no-cli-print",
    ])?;
    let inst: Value = serde_json::from_str(out.trim())?;
    assert!(
        inst.get("signaling_diagnosis")
            .is_some_and(|d| !d.is_null()),
        "fixture must actually carry a diagnosis or this case proves nothing"
    );
    assert_valid(&v, &inst, "call_report (diagnosed failure)");

    // A report with RETAINED AUDIO, which is the only shape that carries the
    // amplitude measurement. The three cases above all run without
    // `--retain-audio`, so the object is absent from every one of them and the
    // schema could have declared nothing about it and still passed -- which is
    // the same hole `signaling_diagnosis` fell through, one paragraph up.
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/pcap-samples/sip-rtp-g711.pcap",
        "--retain-audio",
        "--call-report",
        "1-1966@10.0.2.20",
        "--json",
        "--no-cli-print",
    ])?;
    let inst: Value = serde_json::from_str(out.trim())?;
    assert!(
        inst["diagnosis"].get("amplitude").is_some(),
        "the fixture retained no audio, so this case proves nothing about the \
         one field it exists to reach: {}",
        inst["diagnosis"]
    );
    assert_valid(&v, &inst, "call_report (retained audio)");
    Ok(())
}

/// `--json-dialogs` emits the same per-dialog document the call report does,
/// one compact line per call, so it answers to the same schema.
///
/// Worth its own case because the flag is the newest way into that document
/// and the only one that emits many of them unattended: a shape that only
/// appears on the tenth call of a capture is exactly what a single
/// `--call-report` invocation cannot reach.
#[test]
fn json_dialogs_lines_validate_against_the_call_report_schema() -> Result<(), TestError> {
    let v = load_validator("call_report.schema.json")?;
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/pcap-samples/sip-auth-failure.pcapng",
        "--json-dialogs",
        "--no-cli-print",
    ])?;

    let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        !lines.is_empty(),
        "fixture produced no dialogs, so this test proves nothing"
    );
    let mut diagnosed = 0;
    for (i, line) in lines.iter().enumerate() {
        let inst: Value =
            serde_json::from_str(line).map_err(|e| format!("line {i} parses: {e}"))?;
        if inst
            .get("signaling_diagnosis")
            .is_some_and(|d| !d.is_null())
        {
            diagnosed += 1;
        }
        assert_valid(&v, &inst, &format!("json-dialogs line {i}"));
    }
    assert!(
        diagnosed > 0,
        "this fixture is chosen for carrying diagnoses; without one the \
         signaling_diagnosis shape goes unvalidated again"
    );
    Ok(())
}

/// The `--json-dialogs` streams of `tests/fixtures/rtcp-xr-call.pcap`, by SSRC.
fn rtcp_xr_streams() -> Result<Vec<Value>, TestError> {
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/fixtures/rtcp-xr-call.pcap",
        "--json-dialogs",
        "--no-cli-print",
    ])?;
    let v = load_validator("call_report.schema.json")?;
    let mut streams = Vec::new();
    for (i, line) in out.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let inst: Value = serde_json::from_str(line).map_err(|e| format!("line {i}: {e}"))?;
        assert_valid(&v, &inst, &format!("rtcp-xr json-dialogs line {i}"));
        if let Some(list) = inst.get("streams").and_then(Value::as_array) {
            streams.extend(list.iter().cloned());
        }
    }
    Ok(streams)
}

/// One stream of [`rtcp_xr_streams`] by SSRC.
fn stream_by_ssrc(streams: &[Value], ssrc: &str) -> Result<Value, TestError> {
    Ok(streams
        .iter()
        .find(|s| s["ssrc"] == ssrc)
        .cloned()
        .ok_or_else(|| format!("no stream {ssrc} in {streams:?}"))?)
}

/// FROM-#634 defect 1: a `--json-dialogs` stream carries the round trip the far
/// end reported in RTCP XR, with its source, as `GET /v1/streams` does.
#[test]
fn json_dialogs_streams_carry_the_round_trip_the_far_end_reported() -> Result<(), TestError> {
    let caller = stream_by_ssrc(&rtcp_xr_streams()?, "0x0a0a0a0a")?;
    assert_eq!(
        caller["round_trip_ms"].as_f64(),
        Some(180.0),
        "the XR VoIP Metrics block reports 180 ms: {caller}"
    );
    assert_eq!(caller["round_trip_source"], "xr_voip_metrics", "{caller}");
    Ok(())
}

/// A stream nobody reported on omits both keys: absent, not null and not 0.
#[test]
fn json_dialogs_streams_nobody_reported_on_omit_the_round_trip() -> Result<(), TestError> {
    let callee = stream_by_ssrc(&rtcp_xr_streams()?, "0x0b0b0b0b")?;
    assert!(
        callee.get("round_trip_ms").is_none() && callee.get("round_trip_source").is_none(),
        "no report about this stream, so no round trip: {callee}"
    );
    assert!(
        callee["jitter_ms"].is_number(),
        "the stream is otherwise whole: {callee}"
    );
    Ok(())
}

/// The schema refuses a round trip with no number or an unknown source, so the
/// declaration cannot admit the `null` this defect used to read as.
#[test]
fn the_call_report_schema_refuses_a_null_round_trip_or_an_unknown_source() -> Result<(), TestError>
{
    let v = load_validator("call_report.schema.json")?;
    let caller = stream_by_ssrc(&rtcp_xr_streams()?, "0x0a0a0a0a")?;
    // The stream inside a real dialog document, so it is judged by the same
    // definition the whole report is judged by.
    let shell = run_sipnab(&[
        "-N",
        "-I",
        "tests/fixtures/rtcp-xr-call.pcap",
        "--json-dialogs",
        "--no-cli-print",
    ])?;
    let first = shell.lines().next().ok_or("one dialog line")?;
    let base: Value = serde_json::from_str(first)?;
    let with = |stream: &Value| -> Value {
        let mut d = base.clone();
        d["streams"] = Value::Array(vec![stream.clone()]);
        d
    };
    assert!(
        v.is_valid(&with(&caller)),
        "the emitted stream validates: {caller}"
    );
    let mut null_rtt = caller.clone();
    null_rtt["round_trip_ms"] = Value::Null;
    assert!(!v.is_valid(&with(&null_rtt)), "null is not a round trip");
    let mut unknown = caller.clone();
    unknown["round_trip_source"] = Value::String("guessed".into());
    assert!(!v.is_valid(&with(&unknown)), "an unknown source is refused");
    Ok(())
}

/// Negative test: removing `diagnosis`, mistyping `timing.retransmits`, or
/// adding an unknown top-level field makes the call-report schema reject.
#[test]
fn call_report_schema_rejects_malformed() -> Result<(), TestError> {
    let v = load_validator("call_report.schema.json")?;
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/fixtures/sip_call.pcap",
        "--call-report",
        SIP_CALL_ID,
        "--json",
        "--no-cli-print",
    ])?;
    let good: Value = serde_json::from_str(out.trim())?;
    assert!(v.is_valid(&good), "sanity: real call report must validate");

    // (a) missing required nested object
    let mut bad = good.clone();
    bad.as_object_mut()
        .ok_or("bad.as_object_mut() is None")?
        .remove("diagnosis");
    assert!(!v.is_valid(&bad), "must reject missing diagnosis");

    // (b) wrong type on a nested required field
    let mut bad = good.clone();
    bad["timing"]["retransmits"] = Value::String("lots".into());
    assert!(!v.is_valid(&bad), "must reject non-integer retransmits");

    // (c) unexpected extra field
    let mut bad = good.clone();
    bad["unexpected"] = Value::from(1);
    assert!(!v.is_valid(&bad), "must reject unknown top-level field");
    Ok(())
}

/// `--json` (7 NDJSON lines) and `--json-pretty` (7-value concatenated JSON
/// stream) both validate per message and agree on the message count.
#[test]
fn json_and_json_pretty_streams_validate(/* M2 — T2.2 */) -> Result<(), TestError> {
    // --json emits compact NDJSON (one object per line); --json-pretty emits
    // the same objects pretty-printed (multi-line, still a parseable
    // concatenated-JSON stream). Every value of each must validate, and both
    // must yield the same message count as the fixture.
    let v = load_validator("message.schema.json")?;

    let out = run_sipnab(&["-N", "-I", "tests/fixtures/sip_call.pcap", "--json"])?;
    let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 7, "--json: expected 7 NDJSON messages");
    for (i, line) in lines.iter().enumerate() {
        let inst: Value =
            serde_json::from_str(line).map_err(|e| format!("--json line {i} not JSON: {e}"))?;
        assert_valid(&v, &inst, &format!("--json msg {i}"));
    }

    let out = run_sipnab(&["-N", "-I", "tests/fixtures/sip_call.pcap", "--json-pretty"])?;
    let values: Vec<Value> = serde_json::Deserializer::from_str(&out)
        .into_iter::<Value>()
        .collect::<Result<_, _>>()?;
    assert_eq!(values.len(), 7, "--json-pretty: expected 7 messages");
    for (i, inst) in values.iter().enumerate() {
        assert_valid(&v, inst, &format!("--json-pretty msg {i}"));
    }
    Ok(())
}

/// A notes file written by sipnab validates line by line against
/// `notes.schema.json`.
///
/// Written through the library's own save, so the schema is held to what an
/// operator's `--notes` file actually contains rather than to a hand-typed
/// sample of it.
// `sipnab::annotate` and `capture::resolve` are behind `native`.
#[cfg(feature = "native")]
#[test]
fn notes_schema_validates_a_saved_notes_file() -> Result<(), TestError> {
    use sipnab::annotate::{NoteText, Notes};
    use sipnab::capture::resolve::parse_pointer;

    let v = load_validator("notes.schema.json")?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("session.notes.jsonl");
    let mut notes = Notes::new();
    for (pointer, text) in [
        (
            "tests/fixtures/sip_call.pcap#0@00000000deadbeef",
            "the INVITE",
        ),
        ("eth0#12", "a live frame, with no digest"),
        (
            "a #hash.pcap#3",
            "a path holding a \"#\" and a quote\nand a newline",
        ),
    ] {
        notes.set(&parse_pointer(pointer)?, NoteText::new(text)?)?;
    }
    notes.save(&path)?;

    let text = std::fs::read_to_string(&path)?;
    let mut n = 0;
    for line in text.lines() {
        let inst: Value = serde_json::from_str(line)?;
        assert_valid(&v, &inst, &format!("notes line {n}"));
        n += 1;
    }
    assert_eq!(n, 3, "every note is one line");
    Ok(())
}

/// Negative test (spec section 13.3): each way a notes line can be wrong is
/// rejected by the schema, AND by the loader, so the schema never promises a
/// shape sipnab refuses or refuses a shape sipnab reads.
// `sipnab::annotate` and `capture::resolve` are behind `native`.
#[cfg(feature = "native")]
#[test]
fn notes_schema_rejects_malformed_lines_the_loader_rejects() -> Result<(), TestError> {
    use sipnab::annotate::Notes;

    let v = load_validator("notes.schema.json")?;
    let good = serde_json::json!({"frame": "a.pcap#0@00000000deadbeef", "note": "ok"});
    assert!(v.is_valid(&good), "the baseline must validate");
    assert!(
        Notes::from_jsonl(&format!("{good}\n")).is_ok(),
        "and load, or the negatives below prove nothing"
    );

    let mut missing = good.clone();
    missing.as_object_mut().ok_or("object")?.remove("note");
    let mut extra = good.clone();
    extra["author"] = Value::from("n");
    let mut wrong_type = good.clone();
    wrong_type["note"] = Value::from(7);
    let mut not_a_pointer = good.clone();
    not_a_pointer["frame"] = Value::from("no ordinal here");
    let mut empty_note = good.clone();
    empty_note["note"] = Value::from("");

    for (bad, what) in [
        (missing, "a missing note"),
        (extra, "an unknown field"),
        (wrong_type, "a note that is not a string"),
        (not_a_pointer, "a frame that is not a pointer"),
        (empty_note, "an empty note"),
    ] {
        assert!(!v.is_valid(&bad), "the schema must reject {what}: {bad}");
        assert!(
            Notes::from_jsonl(&format!("{bad}\n")).is_err(),
            "the loader must reject {what} too: {bad}"
        );
    }
    Ok(())
}

/// Every schema in `tests/schemas/` compiles into a validator (well-formed),
/// including the ones whose live-output validation lives in the API tests.
///
/// This enumerates the directory rather than listing filenames. The list form
/// could not see a schema that was added but never registered: a deliberately
/// malformed `zzz_gate_probe.schema.json` dropped into `tests/schemas/` left
/// this suite at 6 passed / 0 failed, because nothing ever opened it.
#[test]
fn all_schemas_compile() -> Result<(), TestError> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/schemas");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("read_dir {dir:?}: {e}"))? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let name = path
            .file_name()
            .ok_or("file name")?
            .to_string_lossy()
            .into_owned();
        // load_validator panics with the path on read/parse/compile failure.
        let _ = load_validator(&name)?;
        seen += 1;
    }
    // Anti-vacuity: a broken path or an empty directory must fail, not pass.
    assert!(
        seen >= 4,
        "expected at least the 4 known schemas in tests/schemas/, found {seen}"
    );
    Ok(())
}

/// Every `InputOrigin` sipnab can report is a value the message and dialog
/// schemas accept.
///
/// The origin name is a fact written in three places — `InputOrigin::as_str`,
/// `message.schema.json` and `dialog.schema.json` — and a consumer validating
/// against a schema that omits one gets a *validation failure* on honest
/// output, which reads as sipnab emitting something wrong. The match below is
/// exhaustive by construction: a fourth variant stops this file compiling
/// until somebody adds it to both schemas.
#[test]
fn every_capture_origin_is_a_value_both_schemas_accept() -> Result<(), TestError> {
    use sipnab::capture::parse::InputOrigin;

    let all = InputOrigin::ALL;
    for origin in all {
        match origin {
            InputOrigin::Wire | InputOrigin::Hep | InputOrigin::Uprobe | InputOrigin::Vcon => {}
        }
    }

    for schema in ["message.schema.json", "dialog.schema.json"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/schemas")
            .join(schema);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("read {path:?}: {e}"))?;
        let doc: Value = serde_json::from_str(&text)?;
        let listed = doc["properties"]["input_origin"]["enum"]
            .as_array()
            .ok_or_else(|| {
                format!("{schema} declares no input_origin enum, so it cannot validate an origin")
            })?;
        for origin in all {
            assert!(
                listed.iter().any(|v| v.as_str() == Some(origin.as_str())),
                "{schema} rejects `{}`, an origin sipnab really emits",
                origin.as_str()
            );
        }
        assert_eq!(
            listed.len(),
            all.len(),
            "{schema} lists {} origin(s) against {} sipnab can report, so one \
             side has a name the other does not",
            listed.len(),
            all.len()
        );
    }
    Ok(())
}

// ── The schema and the struct are one fact written twice ────────────────
//
// Eight tests owed for the four schema gates 0.5.159 turned red. Every one of
// those four failed the same way: a field was added to a Rust projection and
// the published schema's `additionalProperties: false` refused the output.
//
// That is the gate working, and it is also the gate arriving LATE. It fires
// only when a sample happens to carry the new field — so a field the fixtures
// never exercise can be missing from the schema indefinitely, and a schema
// entry for a field the code stopped emitting can sit there forever telling a
// consumer to expect something that will never arrive. The rules below compare
// the two declarations directly, in both directions.

/// The serde field names of one struct, read out of the source.
///
/// Reading the source rather than serializing an instance, because a field
/// that is `skip_serializing_if` absent on every fixture is exactly the field
/// this is looking for — serializing one would find only the fields the
/// fixture happened to populate, which is the weakness being paid for.
fn struct_fields(file: &str, name: &str) -> Result<Vec<String>, TestError> {
    let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file))
        .map_err(|e| format!("read {file}: {e}"))?;
    let decl = format!("struct {name}");
    let start = src
        .find(&decl)
        .ok_or_else(|| format!("{file} declares no `{decl}`"))?;
    let body = &src[start..];
    let end = body
        .find("\n}")
        .ok_or_else(|| format!("`{decl}` has no closing brace"))?;
    let body = &body[..end];

    let field = regex::Regex::new(r"(?m)^\s{4}(?:pub\s+)?([a-z_][a-z0-9_]*)\s*:")?;
    let renamed = regex::Regex::new(r#"rename\s*=\s*"([^"]+)""#)?;
    let mut out = Vec::new();
    for line in body.lines() {
        if let Some(c) = renamed.captures(line) {
            out.push(c[1].to_string());
            continue;
        }
        if let Some(c) = field.captures(line) {
            out.push(c[1].to_string());
        }
    }
    assert!(
        out.len() >= 5,
        "only {} field(s) parsed out of `{decl}` in {file}; the pattern has \
         stopped matching and every census below would pass vacuously",
        out.len()
    );
    Ok(out)
}

/// The `properties` keys of one schema.
fn schema_properties(schema: &str) -> Result<Vec<String>, TestError> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/schemas")
        .join(schema);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("read {schema}: {e}"))?;
    let doc: Value = serde_json::from_str(&text)?;
    Ok(doc["properties"]
        .as_object()
        .ok_or_else(|| format!("{schema} declares no properties object"))?
        .keys()
        .cloned()
        .collect())
}

/// Members a server door adds to a shared projection, by schema.
///
/// `capture_identity` names the capture a REST or MCP answer came from. The
/// builders every door calls (`DialogJson`, `StreamJson`, `CaptureAnalysis`)
/// do not carry it: the CLI writes them from one run and has no other capture
/// to tell it apart from. The server adds it to its answer under the locks the
/// answer was built with (`with_capture_identity` in `src/output/api.rs`). The
/// census finds it in the schema and not in the struct, which is the truth,
/// and `tests/api_capture_identity_test.rs` proves the server emits it.
///
/// Per schema rather than one list for all, so a `capture_identity` written
/// into a schema whose answers never carry one is still a phantom.
const DOOR_ADDED: &[(&str, &str)] = &[
    ("call_report.schema.json", "capture_identity"),
    ("stream.schema.json", "capture_identity"),
    ("capture_analysis.schema.json", "capture_identity"),
];

/// `phantom` without the members a server door adds to `schema`'s answers.
fn emitted_by_no_door(schema: &str, phantom: Vec<String>) -> Vec<String> {
    phantom
        .into_iter()
        .filter(|p| !DOOR_ADDED.contains(&(schema, p.as_str())))
        .collect()
}

/// The two sides of one census, as `(in code only, in schema only)`.
fn census(fields: &[String], properties: &[String]) -> (Vec<String>, Vec<String>) {
    let code: std::collections::BTreeSet<&String> = fields.iter().collect();
    let schema: std::collections::BTreeSet<&String> = properties.iter().collect();
    (
        code.difference(&schema).map(|s| (*s).clone()).collect(),
        schema.difference(&code).map(|s| (*s).clone()).collect(),
    )
}

/// **First of eight.** Every field of the per-message projection is declared
/// in `message.schema.json`.
///
/// `extension_headers` is why this exists: it was added to `MessageJson`, the
/// schema said `additionalProperties: false`, and the first thing to notice
/// was a fixture that happened to carry it.
#[test]
fn every_message_json_field_is_declared_in_the_message_schema() -> Result<(), TestError> {
    let (missing, _) = census(
        &struct_fields("src/output/json.rs", "MessageJson")?,
        &schema_properties("message.schema.json")?,
    );
    assert!(
        missing.is_empty(),
        "message.schema.json declares no {missing:?}. The schema says \
         `additionalProperties: false`, so every consumer validating sipnab's \
         output rejects a message carrying one of these."
    );
    Ok(())
}

/// **Second of eight.** The same, for the per-dialog report.
#[test]
fn every_dialog_json_field_is_declared_in_the_call_report_schema() -> Result<(), TestError> {
    let (missing, _) = census(
        &struct_fields("src/output/json.rs", "DialogJson")?,
        &schema_properties("call_report.schema.json")?,
    );
    assert!(
        missing.is_empty(),
        "call_report.schema.json declares no {missing:?}, and it refuses \
         additional properties."
    );
    Ok(())
}

/// **Third of eight.** No schema promises a field the code cannot emit.
///
/// The other direction, and the one no runtime validation can ever catch: a
/// consumer reads the schema, writes code expecting the key, and the key never
/// arrives. Nothing fails anywhere.
#[test]
fn no_schema_promises_a_field_the_code_does_not_emit() -> Result<(), TestError> {
    for (file, name, schema) in [
        ("src/output/json.rs", "MessageJson", "message.schema.json"),
        (
            "src/output/json.rs",
            "DialogJson",
            "call_report.schema.json",
        ),
    ] {
        let (_, phantom) = census(&struct_fields(file, name)?, &schema_properties(schema)?);
        let phantom = emitted_by_no_door(schema, phantom);
        assert!(
            phantom.is_empty(),
            "{schema} promises {phantom:?}, which `{name}` cannot emit. A \
             consumer written against the schema waits for a key that never \
             arrives, and no validation run anywhere would notice."
        );
    }
    Ok(())
}

/// **Fourth of eight.** The census can fail, in both directions.
#[test]
fn the_schema_census_fires_on_a_disagreement() -> Result<(), TestError> {
    let code: Vec<String> = ["a", "b", "c"].iter().map(|s| (*s).to_string()).collect();
    let schema: Vec<String> = ["b", "c", "d"].iter().map(|s| (*s).to_string()).collect();
    let (missing, phantom) = census(&code, &schema);
    assert_eq!(
        missing,
        vec!["a".to_string()],
        "a code-only field is missing"
    );
    assert_eq!(
        phantom,
        vec!["d".to_string()],
        "a schema-only field is a phantom"
    );

    let (none, also_none) = census(&code, &code);
    assert!(
        none.is_empty() && also_none.is_empty(),
        "agreement is silent"
    );
    Ok(())
}

/// **Fifth of eight.** Both schemas refuse an undeclared field.
///
/// That refusal is what turned these four gates red, and it is a feature: a
/// key sipnab has never documented reaching a consumer is how a debugging
/// field becomes an accidental contract. Pinned so nobody relaxes it to make a
/// census like the ones above go away.
#[test]
fn both_schemas_refuse_an_undeclared_field() -> Result<(), TestError> {
    for schema in ["message.schema.json", "call_report.schema.json"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/schemas")
            .join(schema);
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(
            doc["additionalProperties"],
            Value::Bool(false),
            "{schema} accepts undeclared properties, so a field that reaches a \
             consumer without ever being documented validates cleanly"
        );
    }
    Ok(())
}

/// **Sixth of eight.** A real termination block validates.
#[test]
fn a_termination_block_validates_against_the_call_report_schema() -> Result<(), TestError> {
    let v = load_validator("call_report.schema.json")?;
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/fixtures/sip_call.pcap",
        "--call-report",
        SIP_CALL_ID,
        "--json",
        "--no-cli-print",
    ])?;
    let mut report: Value = serde_json::from_str(out.trim())?;
    report["termination"] = serde_json::json!({
        "cause_code": 38,
        "cause_text": "Network out of order",
        "protocol": "Q.850",
        "source_header": "Reason",
        "frame_ref": 7,
    });
    assert_valid(&v, &report, "call_report with a termination block");
    Ok(())
}

/// **Seventh of eight.** A termination block missing what it must carry is
/// refused. `source_header` and `frame_ref` are always knowable — a cause was
/// read from SOME header on SOME message — so a block without them is not a
/// sparser answer, it is a broken one.
#[test]
fn a_termination_block_without_its_required_fields_is_refused() -> Result<(), TestError> {
    let v = load_validator("call_report.schema.json")?;
    let out = run_sipnab(&[
        "-N",
        "-I",
        "tests/fixtures/sip_call.pcap",
        "--call-report",
        SIP_CALL_ID,
        "--json",
        "--no-cli-print",
    ])?;
    let base: Value = serde_json::from_str(out.trim())?;

    for bad in [
        serde_json::json!({ "cause_code": 16 }),
        serde_json::json!({ "source_header": "Reason" }),
        serde_json::json!({ "frame_ref": 2 }),
        serde_json::json!({ "source_header": "Reason", "frame_ref": 2, "extra": 1 }),
    ] {
        let mut report = base.clone();
        report["termination"] = bad.clone();
        assert!(
            v.validate(&report).is_err(),
            "the schema accepted a malformed termination block: {bad}"
        );
    }
    Ok(())
}

/// **Eighth of eight.** An extension-header list validates, and a wrongly
/// typed one does not.
#[test]
fn an_extension_header_list_validates_against_the_message_schema() -> Result<(), TestError> {
    let v = load_validator("message.schema.json")?;
    let out = run_sipnab(&["-N", "-I", "tests/fixtures/sip_call.pcap", "--json"])?;
    let base: Value = serde_json::from_str(out.lines().next().ok_or("a message")?)?;

    let mut good = base.clone();
    good["extension_headers"] = serde_json::json!([
        "Via: SIP/2.0/UDP 198.51.100.1:5060;branch=z9hG4bK1",
        "Diversion: <sip:1003@example.com>;reason=user-busy",
    ]);
    assert_valid(&v, &good, "message with extension headers");

    // The name/value OBJECT shape, which the vCon exporter's credential filter
    // could not police and which this field deliberately does not use.
    let mut bad = base;
    bad["extension_headers"] = serde_json::json!([{ "name": "Via", "value": "x" }]);
    assert!(
        v.validate(&bad).is_err(),
        "the schema accepted a name/value object list; the field is wire-form \
         strings, and the object shape is the one a name-keyed filter cannot \
         reach"
    );
    Ok(())
}

// ── The other two schemas, and every object inside all of them ──────────
//
// Two more tests owed for `siprec`, which was in the Rust projection and in
// neither the published schema nor the OpenAPI document for several releases.
// The census written for it compared two of the four schemas; these cover the
// rest, and then the same question one level down.

/// **Seventh of ten tests owed for the five defects 0.5.159 uncovered.** The
/// two schemas the census did not reach.
///
/// `dialog.schema.json` and `stream.schema.json` describe the REST list
/// summary and the full RTP stream. Neither is validated against live output
/// here — that lands with T3.2/T3.5 — so until this, nothing in the tree
/// compared them to the Rust types they describe at all. A `siprec` in either
/// would have sat undetected exactly as the first one did, and for longer:
/// there is not even a sample to trip over it.
#[test]
fn every_remaining_schema_agrees_with_the_projection_it_describes() -> Result<(), TestError> {
    for (file, name, schema) in [
        ("src/output/model.rs", "DialogSummary", "dialog.schema.json"),
        ("src/output/json.rs", "StreamJson", "stream.schema.json"),
    ] {
        let (missing, phantom) = census(&struct_fields(file, name)?, &schema_properties(schema)?);
        let phantom = emitted_by_no_door(schema, phantom);
        assert!(
            missing.is_empty(),
            "{schema} declares no {missing:?}, and `{name}` emits them. Every \
             schema here refuses additional properties, so a consumer \
             validating sipnab's output rejects the answer outright."
        );
        assert!(
            phantom.is_empty(),
            "{schema} promises {phantom:?}, which `{name}` cannot emit. \
             Nothing fails at runtime for this one — a consumer simply waits \
             for a key that never arrives."
        );
    }
    Ok(())
}

/// **Eighth of ten.** Every object sipnab publishes is closed, at every depth.
///
/// `additionalProperties: false` at the root is what turned four gates red and
/// caught `siprec`. It says nothing about the objects INSIDE — and `siprec` is
/// itself a nested object with nested objects of its own, so a schema closed
/// only at the top would have accepted any shape one level down and the census
/// above would still pass.
///
/// **`vcon.schema.json` is exempt, and the exemption is paired with its
/// evidence.** It is the vCon draft's own schema, vendored: its `$id` is
/// `ietf.org`, not sipnab's. Tightening a publisher's schema means validating
/// against a document nobody publishes, so a container that passed here would
/// still be refused by every other implementation. The test asserts the file
/// really is the publisher's, so the exemption cannot be borrowed by a schema
/// sipnab owns.
#[test]
fn every_object_in_a_sipnab_schema_is_closed_at_every_depth() -> Result<(), TestError> {
    /// Paths of every `type: object` with `properties` that admits extras.
    fn open_objects(node: &Value, path: &str, out: &mut Vec<String>) {
        match node {
            Value::Object(map) => {
                if map.get("type") == Some(&Value::String("object".into()))
                    && map.contains_key("properties")
                    && map.get("additionalProperties") != Some(&Value::Bool(false))
                {
                    out.push(if path.is_empty() {
                        "<root>".to_string()
                    } else {
                        path.to_string()
                    });
                }
                for (k, v) in map {
                    let child = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}/{k}")
                    };
                    open_objects(v, &child, out);
                }
            }
            Value::Array(items) => {
                for (i, v) in items.iter().enumerate() {
                    open_objects(v, &format!("{path}[{i}]"), out);
                }
            }
            _ => {}
        }
    }

    let dir = repo_schemas();
    let mut checked = 0usize;
    for entry in std::fs::read_dir(&dir)?.flatten() {
        let path = entry.path();
        let Some(file) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !file.ends_with(".schema.json") {
            continue;
        }
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;

        if file == "vcon.schema.json" || file == "vcon-0.5.0.schema.json" {
            // The exemption, paired with what justifies it.
            assert_eq!(
                doc["$id"].as_str(),
                Some("https://ietf.org/vcon/schemas/unsigned-vcon.json"),
                "{file} is exempt because it is the vCon draft's own \
                 schema, vendored unchanged. Its `$id` no longer says so, which \
                 means either it was edited — and a vendored publisher schema \
                 must not be — or a schema sipnab owns has taken its name and \
                 inherited an exemption it has no claim to."
            );
            continue;
        }

        checked += 1;
        let mut open = Vec::new();
        open_objects(&doc, "", &mut open);
        assert!(
            open.is_empty(),
            "{file} leaves {} object(s) open: {open:?}\nThe root being closed \
             is what caught `siprec`; an open object one level down accepts a \
             shape nobody documented, and the field census cannot see inside \
             one.",
            open.len()
        );
    }
    // Six: message, dialog, call_report and stream; capture_analysis, the
    // capture-level analysis `--json-analyze`, `GET /v1/report` and the MCP
    // `get_capture_report` all serialize; and `notes.schema.json`, the
    // operator notes file.
    assert_eq!(
        checked, 6,
        "expected sipnab's six own schemas; found {checked}. A schema added \
         without being checked here is one whose nested objects nothing closes"
    );
    Ok(())
}

/// The directory holding the schemas this repository publishes.
fn repo_schemas() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/schemas")
}

// ── The capture analysis: `--json-analyze`, `GET /v1/report`, MCP ─────────
//
// The fifth schema, and the first for the capture-level analysis. Until it
// existed that object had no `schema_version`, no JSON Schema, and an OpenAPI
// component whose `findings` items were `{}` — the one machine-readable answer
// sipnab gives about a whole capture was described nowhere a program could
// check it. The three doors serialize the same `CaptureAnalysis`, so one
// schema covers all three; the REST door is held to it again by
// `tests/openapi_contract_test.rs`, which splices this file into the published
// document.

/// Every capture `tests/analyze_test.rs` drives, plus the port-gate case.
///
/// The port-gate run is the one that carries a `blind` finding and
/// `complete: false`, and the clean call is the one with no findings at all —
/// two shapes a schema written against a single "interesting" capture would
/// never meet.
#[cfg(feature = "native")]
const ANALYSIS_CASES: &[(&str, &[&str])] = &[
    ("tests/fixtures/stun_nat_probe.pcap", &[]),
    ("tests/fixtures/stun_sdp_mismatch.pcap", &[]),
    ("tests/pcap-samples/sip-problem-call.pcap", &[]),
    (
        "tests/pcap-samples/sip-problem-call.pcap",
        &["--portrange", "6000-6001"],
    ),
    ("tests/fixtures/sip_call.pcap", &[]),
];

/// The `--json-analyze` object for one capture.
#[cfg(feature = "native")]
fn json_analyze(path: &str, extra: &[&str]) -> Result<Value, TestError> {
    let mut args = vec!["-N", "-I", path, "--json-analyze", "--no-cli-print"];
    args.extend_from_slice(extra);
    let out = run_sipnab(&args)?;
    let line = out
        .lines()
        .find(|l| l.starts_with('{'))
        .ok_or_else(|| format!("--json-analyze emitted no object for {path}:\n{out}"))?;
    Ok(serde_json::from_str(line)?)
}

/// Every `--json-analyze` object validates, and the cases between them reach
/// every shape the schema declares.
#[cfg(feature = "native")]
#[test]
fn capture_analysis_schema_validates_json_analyze_output() -> Result<(), TestError> {
    let v = load_validator("capture_analysis.schema.json")?;
    let mut severities = std::collections::BTreeSet::new();
    let mut evidence_keys = std::collections::BTreeSet::new();
    let mut clean = 0usize;
    let mut incomplete = 0usize;
    for (path, extra) in ANALYSIS_CASES {
        let inst = json_analyze(path, extra)?;
        assert_valid(&v, &inst, &format!("--json-analyze {path} {extra:?}"));
        let findings = inst["findings"].as_array().ok_or("findings is an array")?;
        if findings.is_empty() {
            clean += 1;
        }
        if inst["complete"] == Value::Bool(false) {
            incomplete += 1;
        }
        for f in findings {
            severities.insert(f["severity"].as_str().unwrap_or_default().to_string());
            for e in f["evidence"].as_array().into_iter().flatten() {
                evidence_keys.extend(e.as_object().into_iter().flatten().map(|(k, _)| k.clone()));
            }
        }
    }
    // Anti-vacuity: a schema that validated five clean captures would prove
    // nothing about findings, and one that never met a blind finding would
    // prove nothing about the case `complete` exists for.
    assert!(clean >= 1, "no case produced a clean analysis");
    assert!(incomplete >= 1, "no case produced `complete: false`");
    for s in ["blind", "critical", "major", "minor"] {
        assert!(
            severities.contains(s),
            "no case produced a `{s}` finding, so the schema was never checked \
             against one: {severities:?}"
        );
    }
    for k in ["call_id", "endpoints", "at", "counts", "note"] {
        assert!(
            evidence_keys.contains(k),
            "no evidence row carried `{k}`: {evidence_keys:?}"
        );
    }
    Ok(())
}

/// The schema refuses what the analysis never emits.
#[cfg(feature = "native")]
#[test]
fn capture_analysis_schema_rejects_malformed() -> Result<(), TestError> {
    let v = load_validator("capture_analysis.schema.json")?;
    let good = json_analyze("tests/fixtures/stun_sdp_mismatch.pcap", &[])?;
    assert!(v.is_valid(&good), "sanity: a real analysis must validate");
    assert!(
        good["findings"][0]["evidence"][0].is_object(),
        "the fixture must carry evidence, or the nested cases below prove nothing"
    );

    /// What the case breaks, and how. Non-capturing closures, so each
    /// coerces to a plain `fn` pointer.
    type Corruption = (&'static str, fn(&mut Value) -> Result<(), TestError>);
    let cases: Vec<Corruption> = vec![
        ("a missing schema_version", |v: &mut Value| {
            v.as_object_mut()
                .ok_or("v.as_object_mut() is None")?
                .remove("schema_version");
            Ok(())
        }),
        ("a schema_version other than 1", |v: &mut Value| {
            v["schema_version"] = Value::from(2);
            Ok(())
        }),
        ("frames_read as a string", |v: &mut Value| {
            v["frames_read"] = Value::from("12");
            Ok(())
        }),
        ("an undeclared top-level field", |v: &mut Value| {
            v["surprise"] = Value::Bool(true);
            Ok(())
        }),
        ("a kind the analysis does not have", |v: &mut Value| {
            v["findings"][0]["kind"] = Value::from("no_such_kind");
            Ok(())
        }),
        ("a severity off the ladder", |v: &mut Value| {
            v["findings"][0]["severity"] = Value::from("warning");
            Ok(())
        }),
        ("a finding without evidence_omitted", |v: &mut Value| {
            v["findings"][0]
                .as_object_mut()
                .ok_or("v[\"findings\"][0].as_object_mut() is None")?
                .remove("evidence_omitted");
            Ok(())
        }),
        ("an undeclared evidence field", |v: &mut Value| {
            v["findings"][0]["evidence"][0]["extra"] = Value::from(1);
            Ok(())
        }),
        (
            "a count label the analysis never writes",
            |v: &mut Value| {
                v["findings"][0]["evidence"][0]["counts"] = serde_json::json!({"bogus": 1});
                Ok(())
            },
        ),
        ("a negative count", |v: &mut Value| {
            v["findings"][0]["evidence"][0]["counts"] = serde_json::json!({"streams": -1});
            Ok(())
        }),
    ];
    for (what, corrupt) in cases {
        let mut bad = good.clone();
        corrupt(&mut bad)?;
        assert!(
            !v.is_valid(&bad),
            "capture_analysis.schema.json accepted {what}"
        );
    }
    Ok(())
}

/// The `properties` keys of one `$defs` entry in a schema.
fn schema_def_properties(schema: &str, def: &str) -> Result<Vec<String>, TestError> {
    let text = std::fs::read_to_string(repo_schemas().join(schema))
        .map_err(|e| format!("read {schema}: {e}"))?;
    let doc: Value = serde_json::from_str(&text)?;
    Ok(doc["$defs"][def]["properties"]
        .as_object()
        .ok_or_else(|| format!("{schema} declares no $defs/{def} properties"))?
        .keys()
        .cloned()
        .collect())
}

/// The three structs behind the capture analysis, field for field, in both
/// directions.
///
/// The census the other four schemas were given after 0.5.159, applied from
/// the first day this one exists rather than after a field slips past it.
#[test]
fn every_capture_analysis_field_is_declared_and_nothing_else_is() -> Result<(), TestError> {
    // The root only: `Finding` and `Evidence` are never stamped.
    let root = schema_properties("capture_analysis.schema.json")?
        .into_iter()
        .filter(|p| !DOOR_ADDED.contains(&("capture_analysis.schema.json", p.as_str())))
        .collect();
    for (name, declared) in [
        ("CaptureAnalysis", root),
        (
            "Finding",
            schema_def_properties("capture_analysis.schema.json", "finding")?,
        ),
        (
            "Evidence",
            schema_def_properties("capture_analysis.schema.json", "evidence")?,
        ),
    ] {
        let (missing, phantom) = census(&struct_fields("src/analysis.rs", name)?, &declared);
        assert!(
            missing.is_empty(),
            "capture_analysis.schema.json declares no {missing:?}, which `{name}` \
             emits; the schema refuses additional properties, so every consumer \
             validating the analysis rejects it"
        );
        assert!(
            phantom.is_empty(),
            "capture_analysis.schema.json promises {phantom:?}, which `{name}` \
             cannot emit"
        );
    }
    Ok(())
}

/// The schema's closed vocabularies are the analysis's own tables.
///
/// `kind`, `severity` and `unit` are enums in the schema and tables in
/// `src/analysis.rs`; the evidence cap is a `maxItems` here and a constant
/// there. Each is one fact written twice, and a kind added to the Rust table
/// without reaching the schema is a finding every validating consumer refuses.
/// Both directions, so the schema cannot keep a kind the code dropped either.
#[cfg(feature = "native")]
#[test]
fn the_capture_analysis_schema_vocabularies_are_the_analysis_tables() -> Result<(), TestError> {
    use sipnab::analysis::{EVIDENCE_CAP, FindingKind, Severity};
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(
        repo_schemas().join("capture_analysis.schema.json"),
    )?)?;
    let finding = &doc["$defs"]["finding"]["properties"];
    let listed = |v: &Value| -> Result<Vec<String>, TestError> {
        v["enum"]
            .as_array()
            .ok_or_else(|| format!("expected an enum, got {v}"))?
            .iter()
            .map(|s| -> Result<_, TestError> {
                Ok(s.as_str().ok_or("enum values are strings")?.to_string())
            })
            .collect::<Result<_, TestError>>()
    };

    let kinds: Vec<String> = FindingKind::ALL
        .iter()
        .map(|k| k.meta().id.to_string())
        .collect();
    assert_eq!(
        listed(&finding["kind"])?,
        kinds,
        "the schema's kind enum is not FindingKind::ALL in ladder order"
    );

    let severities: Vec<String> = Severity::ALL
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    assert_eq!(listed(&finding["severity"])?, severities);

    let mut units: Vec<String> = FindingKind::ALL
        .iter()
        .map(|k| k.meta().unit.to_string())
        .collect();
    units.sort();
    units.dedup();
    let mut declared_units = listed(&finding["unit"])?;
    declared_units.sort();
    assert_eq!(
        declared_units, units,
        "the schema's unit enum is not the set of units the kind table uses"
    );

    assert_eq!(
        finding["evidence"]["maxItems"].as_u64(),
        Some(EVIDENCE_CAP as u64),
        "the schema's evidence cap is not EVIDENCE_CAP"
    );
    Ok(())
}

/// The schema's closed `counts` object names exactly the analysis's labels.
///
/// The labels used to be string literals at 25 call sites with no table, so
/// no schema could close the object without guessing. `CountLabel::ALL` is
/// the table; this holds the schema to it in both directions.
#[cfg(feature = "native")]
#[test]
fn the_capture_analysis_schema_counts_are_the_count_label_table() -> Result<(), TestError> {
    use sipnab::analysis::CountLabel;
    let declared: std::collections::BTreeSet<String> = {
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(
            repo_schemas().join("capture_analysis.schema.json"),
        )?)?;
        doc["$defs"]["evidence"]["properties"]["counts"]["properties"]
            .as_object()
            .ok_or("the counts object declares its labels")?
            .keys()
            .cloned()
            .collect()
    };
    let table: std::collections::BTreeSet<String> = CountLabel::ALL
        .iter()
        .map(|l| l.as_str().to_string())
        .collect();
    assert!(
        table.len() >= 20,
        "only {} labels in the table",
        table.len()
    );
    assert_eq!(
        declared, table,
        "capture_analysis.schema.json and CountLabel::ALL disagree about the \
         count labels"
    );
    Ok(())
}

/// The vCon working group's schema file, byte for byte as its publisher
/// committed it: `vcon_json_schema.json` in
/// <https://github.com/ietf-wg-vcon/draft-ietf-vcon-vcon-core> at
/// [`VCON_PUBLISHER_COMMIT`], the commit the `draft-ietf-vcon-vcon-core-04`
/// tag names (2026-09-07). Fetched from
/// `https://raw.githubusercontent.com/ietf-wg-vcon/draft-ietf-vcon-vcon-core/<commit>/vcon_json_schema.json`.
const VCON_PUBLISHER_FILE: &str = "tests/schemas/publisher/vcon_json_schema.json";
const VCON_PUBLISHER_COMMIT: &str = "99589dd0b474d95c2feed52165fc2c95b1191d3d";
const VCON_PUBLISHER_SHA256: &str =
    "b3c1ae28041dea304c978a0e9e04da18253fa58517ad3472a6adf1167c01a8d9";

/// `tests/schemas/vcon.schema.json` is the schema sipnab validates against,
/// and `clients/python/vcon_validate.py` validates against the publisher's
/// file. Under draft-ietf-vcon-vcon-core-04 the two are the same bytes: the
/// local deviation the `-03` copy carried (`type` out of the Dialog Object's
/// `required`) ended when `-04` replaced the Dialog Object "with no
/// parameters" by a placeholder that names its type. This holds both files to
/// the pinned publisher bytes, so a copy that drifts from the publisher fails
/// here rather than in a store that validates against the publisher's file.
///
/// The `-04` file matches the schema printed in Appendix B of the draft once
/// `description`, `$comment` and `title` are set aside; the comparison is
/// recorded in section 7 of `docs/design/vcon.md`.
#[test]
fn the_vendored_vcon_schema_is_the_publishers_core_04_file() -> Result<(), TestError> {
    use sha2::{Digest, Sha256};

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in [VCON_PUBLISHER_FILE, "tests/schemas/vcon.schema.json"] {
        let bytes = std::fs::read(root.join(file)).map_err(|e| format!("read {file}: {e}"))?;
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest, VCON_PUBLISHER_SHA256,
            "{file} is no longer the file the publisher committed at \
             {VCON_PUBLISHER_COMMIT}. It is vendored unchanged; a new revision is a \
             new commit to record here, not an edit."
        );
    }
    Ok(())
}

/// The schema a `"vcon": "0.5.0"` container is validated against: the
/// publisher's `vcon_json_schema.json` at [`VCON_0_5_0_PUBLISHER_COMMIT`],
/// the commit the `draft-ietf-vcon-vcon-core-05` tag names, fetched as the
/// `-04` file was. It matches the schema printed in Appendix C of that draft
/// once `description`, `$comment` and `title` are set aside.
const VCON_0_5_0_FILE: &str = "tests/schemas/vcon-0.5.0.schema.json";
const VCON_0_5_0_PUBLISHER_COMMIT: &str = "61edfa1de595b62ca73d8f55f595f18f7fe1de80";
const VCON_0_5_0_PUBLISHER_SHA256: &str =
    "87285e19c3df2520f9c5bf370f7a31aaad1a2f8e882559ef63d6fb1249948f44";

/// The `0.5.0` schema is vendored unchanged, as the `0.4.0` one is.
#[test]
fn the_vendored_vcon_0_5_0_schema_is_the_publishers_core_05_file() -> Result<(), TestError> {
    use sha2::{Digest, Sha256};

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(root.join(VCON_0_5_0_FILE))
        .map_err(|e| format!("read {VCON_0_5_0_FILE}: {e}"))?;
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest, VCON_0_5_0_PUBLISHER_SHA256,
        "{VCON_0_5_0_FILE} is no longer the file the publisher committed at \
         {VCON_0_5_0_PUBLISHER_COMMIT}. It is vendored unchanged; a new revision is a \
         new commit to record here, not an edit."
    );
    Ok(())
}
