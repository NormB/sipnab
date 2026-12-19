// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Every result envelope says how much of the capture is behind it (VAL3,
//! VAL4, and VAL2's MCP half), proved by driving the real server.
//!
//! The defect these cover is not a missing warning — the hazard is documented
//! and `capture_status.source_exhausted` has always been correct. It is that a
//! result-set tool answered from a store that was still filling and said
//! `truncated: false`, which is an affirmative claim that nothing was withheld.
//! Measured on 0.5.130: `list_dialogs` reported 6 of 18,241 dialogs with
//! `truncated: false`, and `get_capture_report` reported `complete: true` over
//! 0.09% of a file and `complete: false` once the file had been read.
//!
//! # Why these tests build their own captures
//!
//! Every checked-in fixture loads faster than the first tool call arrives, so a
//! fixture cannot show the window at all: a test written against one would pass
//! while asserting nothing. `write_big_capture` writes thousands of distinct calls
//! so that a call issued the instant `open_capture` returns lands mid-load, and
//! `partial_capture_lifecycle` asserts the early call really saw a SMALLER
//! population rather than merely carrying a field. Without that assertion the
//! test stops testing anything the moment it runs on a faster machine, and
//! nothing says so.
//!
//! the private capture corpus is deliberately not used and no capture is committed:
//! the corpus is real customer traffic.

// Gated on `full`: this file drives the whole tool surface, and the surface
// is FEATURE-DEPENDENT. Under `native,hep,api,mcp,mcp-http` the probe of
// `export_vcon` is answered with "this sipnab was built without the 'vcon'
// Cargo feature" -- a correct refusal, not a missing envelope, but the probe
// reads it as a tool that failed to carry its completeness fields. The
// documentation and the tool inventory both describe the full binary, so
// that is the only build this comparison means anything against.
#![cfg(feature = "full")]
#![cfg(all(unix, feature = "mcp"))]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

use serde_json::{Value, json};

type TestError = Box<dyn std::error::Error>;

include!("support/timeout.rs");
include!("support/teardown.rs");

#[path = "support/pcap_build.rs"]
mod pcap_build;
#[path = "support/source_scan.rs"]
mod source_scan;

/// A small, complete capture with one call and RTP.
const INTACT: &str = "tests/pcap-samples/sip-rtp-g711.pcap";

/// The key that says the source has been read to its end.
const EXHAUSTED: &str = "source_exhausted";

/// The key that says a source's read ended before the source did.
const STOPPED_EARLY: &str = "source_stopped_early";

/// Calls in the generated capture, sized so a load cannot finish instantly.
///
/// Six frames each. On this repository's debug build that is several seconds of
/// reading, which is the window every VAL3 measurement was taken inside.
const BIG_CALLS: usize = 6000;

/// Longest a reply may take before a test gives up, in read attempts.
const MAX_LINES: usize = 20_000;

// ── the wire ────────────────────────────────────────────────────────────

/// A `sipnab --mcp` process driven over stdio.
///
/// Stdin is held open for the life of the struct: closing it shuts the server
/// down, which masks exactly the mid-load results these tests are about.
struct Wire {
    child: Child,
    reader: BufReader<ChildStdout>,
    next_id: i64,
}

impl Wire {
    /// Spawn a server on `input` with `extra` arguments and handshake.
    ///
    /// Does NOT wait for the source to drain — [`Self::drain`] does that, and
    /// the tests that measure the window must run before it.
    fn start(input: &Path, extra: &[&str]) -> Result<Self, TestError> {
        let mut args: Vec<String> = vec![
            "--mcp".into(),
            "-N".into(),
            "-I".into(),
            input.to_string_lossy().into_owned(),
            "--quiet".into(),
        ];
        args.extend(extra.iter().map(|a| (*a).to_string()));

        let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .tied_to_test()
            .spawn()?;

        {
            let stdin = child.stdin.as_mut().ok_or("stdin")?;
            writeln!(
                stdin,
                "{}",
                json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "completeness-test", "version": "1"}
                    }
                })
            )?;
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )?;
            stdin.flush()?;
        }

        let stdout = child.stdout.take().ok_or("stdout")?;
        let mut wire = Self {
            child,
            reader: BufReader::new(stdout),
            next_id: 2,
        };
        wire.await_id(1)?;
        Ok(wire)
    }

    /// Read until the reply with `id` arrives, discarding notifications.
    fn await_id(&mut self, id: i64) -> Result<Value, TestError> {
        let mut line = String::new();
        for _ in 0..MAX_LINES {
            line.clear();
            match self.reader.read_line(&mut line) {
                Ok(0) => {
                    return Err(format!("the server closed stdout before replying to {id}").into());
                }
                Ok(_) => {}
                Err(e) => return Err(format!("reading the wire failed: {e}").into()),
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("stdout line is not JSON-RPC: {e}\n{trimmed}"))?;
            if value.get("id").and_then(Value::as_i64) == Some(id) {
                return Ok(value);
            }
        }
        Err(format!("no reply to id {id} within {MAX_LINES} lines").into())
    }

    /// Call `tool` with `args` and return the whole JSON-RPC reply.
    fn call(&mut self, tool: &str, args: Value) -> Result<Value, TestError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": tool, "arguments": args}
        });
        {
            let stdin = self.child.stdin.as_mut().ok_or("stdin")?;
            writeln!(stdin, "{request}")?;
            stdin.flush()?;
        }
        self.await_id(id)
    }

    /// Every tool the server registers, from `tools/list`.
    fn tool_names(&mut self) -> Result<Vec<String>, TestError> {
        let id = self.next_id;
        self.next_id += 1;
        {
            let stdin = self.child.stdin.as_mut().ok_or("stdin")?;
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"})
            )?;
            stdin.flush()?;
        }
        let reply = self.await_id(id)?;
        Ok(reply["result"]["tools"]
            .as_array()
            .ok_or("tools array")?
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect())
    }

    /// Poll `capture_status` until the source drains.
    fn drain(&mut self) -> Result<(), TestError> {
        for _ in 0..1200 {
            let reply = self.call("capture_status", json!({}))?;
            if payload(&reply)?[EXHAUSTED] == json!(true) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Err("the capture never finished loading".into())
    }

    /// A Call-ID from the loaded store, for the per-dialog probes.
    fn a_call_id(&mut self) -> Result<String, TestError> {
        let reply = self.call("list_dialogs", json!({"limit": 1}))?;
        Ok(payload(&reply)?["dialogs"][0]["call_id"]
            .as_str()
            .ok_or("the fixture holds at least one dialog")?
            .to_string())
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        // Close stdin first: the server exits on EOF, so the child is reaped
        // rather than left holding a pipe for the rest of the run.
        drop(self.child.stdin.take());
        let _ = terminate(&mut self.child);
    }
}

/// The first content block of a reply, parsed.
fn payload(reply: &Value) -> Result<Value, TestError> {
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("no text content block in {reply}"))?;
    Ok(serde_json::from_str(text).map_err(|e| format!("payload is not JSON: {e}\n{text}"))?)
}

// ── generated captures ──────────────────────────────────────────────────

/// Write a capture of `calls` distinct SIP calls to `path`.
fn write_big_capture(path: &Path, calls: usize) -> Result<(), TestError> {
    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(calls * 6);
    for n in 0..calls {
        frames.extend(pcap_build::sip_call_frames(
            &format!("load-{n}@192.0.2.10"),
            &format!("z9hG4bK-{n}"),
            &format!("caller{n}"),
            &format!("callee{n}"),
        ));
    }
    pcap_build::write_pcap(path, &frames)?;
    Ok(())
}

/// Copy `INTACT` into `dir` with its last packet record cut in half.
///
/// libpcap answers `truncated dump file; tried to read N captured bytes, only
/// got M` on the trailing partial record — the same condition a ring buffer's
/// newest member is in while it is still being written.
fn write_truncated_capture(dir: &Path, name: &str) -> Result<PathBuf, TestError> {
    let whole = std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(INTACT))?;
    assert!(
        whole.len() > 200,
        "the fixture must be long enough to cut meaningfully"
    );
    // Two thirds keeps a real prefix of packets and lands inside a record.
    let cut = whole.len() * 2 / 3;
    let path = dir.join(name);
    std::fs::write(&path, &whole[..cut])?;
    Ok(path)
}

/// Absolute path to a checked-in sample.
fn sample(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel)
}

// ── VAL3: the window ────────────────────────────────────────────────────

/// A page answered mid-load says so, and a page answered after draining says
/// the opposite — with a bigger population behind it.
///
/// One test rather than two, because the two halves are one observation: a
/// separate "after" test could pass against a capture the "before" test never
/// caught loading, and neither would notice.
#[test]
fn partial_capture_lifecycle() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let big = dir.path().join("big.pcap");
    write_big_capture(&big, BIG_CALLS)?;

    let root = dir.path().to_string_lossy().into_owned();
    let mut wire = Wire::start(
        &sample(INTACT),
        &["--mcp-file-root", &root, "--mcp-allow-open-capture"],
    )?;
    wire.drain()?;

    // `open_capture` clears both stores and returns while the worker reads, so
    // the very next call is inside the window every VAL3 measurement was taken
    // in. The startup path has the same window; this one is reachable without
    // racing the handshake.
    let opened = wire.call("open_capture", json!({"filename": "big.pcap"}))?;
    assert_ne!(
        opened["result"]["isError"],
        json!(true),
        "open_capture must be permitted here: {opened}"
    );

    let early_dialogs = payload(&wire.call("list_dialogs", json!({"limit": 5}))?)?;
    let early_problems = payload(&wire.call("find_problems", json!({"limit": 5}))?)?;
    let early_report = payload(&wire.call("get_capture_report", json!({}))?)?;

    assert_eq!(
        early_dialogs[EXHAUSTED],
        json!(false),
        "a page computed while the file is still being read must say so: \
         {early_dialogs}"
    );
    // Absent OR `true` -- never `false`. The rule is that an UNEARNED
    // completeness claim must not be made; a row cap that really bit is a
    // fact and ships whatever the load state. Asserting absence instead was a
    // timing bug: with `limit: 5`, whether `truncated` appears at all depends
    // on how many dialogs happen to have loaded when the call lands. It held
    // on a loaded developer machine, where fewer than five were in by then,
    // and failed on a CI runner that got there first.
    assert_ne!(
        early_dialogs.get("truncated"),
        Some(&json!(false)),
        "`truncated: false` claims nothing was withheld, and mid-load that \
         claim is unearned: {early_dialogs}"
    );
    assert_eq!(early_problems[EXHAUSTED], json!(false), "{early_problems}");
    assert_ne!(
        early_report["complete"],
        json!(true),
        "`complete` says sipnab read all of its input; it cannot be true over a \
         partial read (VAL4): {early_report}"
    );

    let early_total = early_dialogs["total_matched"]
        .as_u64()
        .ok_or_else(|| format!("total_matched missing: {early_dialogs}"))?;

    wire.drain()?;

    let late = payload(&wire.call("list_dialogs", json!({"limit": 5}))?)?;
    let late_total = late["total_matched"]
        .as_u64()
        .ok_or_else(|| format!("total_matched missing: {late}"))?;

    assert_eq!(late[EXHAUSTED], json!(true), "{late}");
    assert_eq!(
        late["truncated"],
        json!(true),
        "5 of {late_total} rows: the cap really did withhold matches, and now \
         that the population is settled the flag may say so: {late}"
    );
    assert_eq!(
        late_total, BIG_CALLS as u64,
        "the drained store holds every generated call"
    );
    assert!(
        early_total < late_total,
        "the early call must actually have seen a PARTIAL population, or this \
         test stops testing anything on a faster machine: it saw {early_total} \
         of the eventual {late_total}. Raise BIG_CALLS."
    );
    Ok(())
}

/// The report's own `complete` flag, before and after, on one session.
///
/// VAL4 measured this reading backwards: `true` at `frames_read: 312`, `false`
/// at `frames_read: 365747`.
#[test]
fn capture_report_complete_never_reads_backwards() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let big = dir.path().join("big.pcap");
    write_big_capture(&big, BIG_CALLS)?;

    let root = dir.path().to_string_lossy().into_owned();
    let mut wire = Wire::start(
        &sample(INTACT),
        &["--mcp-file-root", &root, "--mcp-allow-open-capture"],
    )?;
    wire.drain()?;
    wire.call("open_capture", json!({"filename": "big.pcap"}))?;

    let early = payload(&wire.call("get_capture_report", json!({}))?)?;
    let early_dialogs = early["dialogs_examined"].as_u64().unwrap_or_default();
    assert_eq!(
        early[EXHAUSTED],
        json!(false),
        "the mid-load probe must really be mid-load: {early}"
    );

    wire.drain()?;
    let late = payload(&wire.call("get_capture_report", json!({}))?)?;
    let late_dialogs = late["dialogs_examined"].as_u64().unwrap_or_default();

    // `dialogs_examined` rather than `frames_read`: the latter is read from the
    // process-wide captured-packet counter, which a background `open_capture`
    // load does not advance, so it would compare a number to itself and pass
    // whatever the report said.
    assert!(
        early_dialogs < late_dialogs,
        "the early report must describe fewer dialogs ({early_dialogs}) than \
         the drained one ({late_dialogs}), or the window was missed"
    );
    assert_ne!(early["complete"], json!(true), "{early}");
    assert_eq!(
        late["complete"],
        json!(true),
        "a whole read of an intact capture is complete: {late}"
    );
    Ok(())
}

// ── VAL2: a capture that stopped early ──────────────────────────────────

/// `capture_health` is the tool an agent calls to ask whether a capture is
/// sound. On a truncated file it said nothing at all.
#[test]
fn capture_health_discloses_a_capture_that_stopped_early() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    write_truncated_capture(dir.path(), "cut.pcap")?;

    let root = dir.path().to_string_lossy().into_owned();
    let mut wire = Wire::start(
        &sample(INTACT),
        &["--mcp-file-root", &root, "--mcp-allow-open-capture"],
    )?;
    wire.drain()?;
    wire.call("open_capture", json!({"filename": "cut.pcap"}))?;
    wire.drain()?;

    let health = payload(&wire.call("capture_health", json!({"sample_seconds": 1}))?)?;
    assert_eq!(
        health[STOPPED_EARLY],
        json!(true),
        "the read ended before the file did, and the tool that answers \
         'is this capture sound' has to say so: {health}"
    );
    assert_eq!(
        health[EXHAUSTED],
        json!(true),
        "the reader did reach the end of what there was to read: {health}"
    );
    Ok(())
}

/// The startup `-I` path, which is the one VAL2 measured.
///
/// This half of the fact is the capture layer's: it tallies the file set it
/// read and publishes it as `output::run_integrity`, the same record the exit
/// status is decided from. The MCP surface reads that tally rather than keeping
/// a second copy, so an agent and `$?` cannot be told different things about
/// one run.
#[test]
fn capture_health_discloses_a_truncated_startup_capture() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cut = write_truncated_capture(dir.path(), "cut.pcap")?;

    let mut wire = Wire::start(&cut, &[])?;
    wire.drain()?;

    let health = payload(&wire.call("capture_health", json!({"sample_seconds": 1}))?)?;
    assert_eq!(
        health[STOPPED_EARLY],
        json!(true),
        "`0 of 1 file(s) read in full, 1 stopped early` reached stderr and \
         reached no MCP response at all: {health}"
    );

    let page = payload(&wire.call("list_dialogs", json!({"limit": 1000}))?)?;
    assert_eq!(page[STOPPED_EARLY], json!(true), "{page}");
    assert!(
        page.get("truncated").is_none(),
        "an answer resting on part of a capture must not say nothing was \
         withheld: {page}"
    );
    Ok(())
}

/// A fix that always warns is useless. An intact capture must not be accused.
#[test]
fn capture_health_does_not_accuse_an_intact_capture() -> Result<(), TestError> {
    let mut wire = Wire::start(&sample(INTACT), &[])?;
    wire.drain()?;

    let health = payload(&wire.call("capture_health", json!({"sample_seconds": 1}))?)?;
    assert_eq!(
        health[STOPPED_EARLY],
        json!(false),
        "this capture was read in full: {health}"
    );
    assert_eq!(health[EXHAUSTED], json!(true), "{health}");
    Ok(())
}

/// `capture_status` carries the same disclosure, so a poller learns it too.
#[test]
fn capture_status_discloses_a_capture_that_stopped_early() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    write_truncated_capture(dir.path(), "cut.pcap")?;

    let root = dir.path().to_string_lossy().into_owned();
    let mut wire = Wire::start(
        &sample(INTACT),
        &["--mcp-file-root", &root, "--mcp-allow-open-capture"],
    )?;
    wire.drain()?;

    let before = payload(&wire.call("capture_status", json!({}))?)?;
    assert_eq!(
        before[STOPPED_EARLY],
        json!(false),
        "the intact startup capture is not accused: {before}"
    );

    wire.call("open_capture", json!({"filename": "cut.pcap"}))?;
    wire.drain()?;

    let after = payload(&wire.call("capture_status", json!({}))?)?;
    assert_eq!(after[STOPPED_EARLY], json!(true), "{after}");
    Ok(())
}

/// A page over a capture that stopped early makes no completeness claim.
#[test]
fn a_page_over_a_partial_capture_does_not_claim_it_is_whole() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    write_truncated_capture(dir.path(), "cut.pcap")?;

    let root = dir.path().to_string_lossy().into_owned();
    let mut wire = Wire::start(
        &sample(INTACT),
        &["--mcp-file-root", &root, "--mcp-allow-open-capture"],
    )?;
    wire.drain()?;
    wire.call("open_capture", json!({"filename": "cut.pcap"}))?;
    wire.drain()?;

    let page = payload(&wire.call("list_dialogs", json!({"limit": 1000}))?)?;
    assert_eq!(page[STOPPED_EARLY], json!(true), "{page}");
    assert!(
        page.get("truncated").is_none(),
        "the cap did not bite, but the FILE did: `truncated: false` would say \
         nothing was withheld from an answer resting on part of a capture: \
         {page}"
    );

    let report = payload(&wire.call("get_capture_report", json!({}))?)?;
    assert_ne!(
        report["complete"],
        json!(true),
        "a capture read in part is not a capture read in full: {report}"
    );
    Ok(())
}

/// The record belongs to the capture, not to the process.
///
/// Without this, one truncated file would leave every later answer in the run
/// accused — a sticky false positive is the same defect as a missing one,
/// pointed the other way.
#[test]
fn opening_an_intact_capture_clears_the_partial_read_record() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    write_truncated_capture(dir.path(), "cut.pcap")?;
    let whole = dir.path().join("whole.pcap");
    std::fs::copy(sample(INTACT), &whole)?;

    let root = dir.path().to_string_lossy().into_owned();
    let mut wire = Wire::start(
        &sample(INTACT),
        &["--mcp-file-root", &root, "--mcp-allow-open-capture"],
    )?;
    wire.drain()?;

    wire.call("open_capture", json!({"filename": "cut.pcap"}))?;
    wire.drain()?;
    let accused = payload(&wire.call("capture_status", json!({}))?)?;
    assert_eq!(accused[STOPPED_EARLY], json!(true), "{accused}");

    wire.call("open_capture", json!({"filename": "whole.pcap"}))?;
    wire.drain()?;
    let cleared = payload(&wire.call("capture_status", json!({}))?)?;
    assert_eq!(
        cleared[STOPPED_EARLY],
        json!(false),
        "the previous file's partial read is not this file's: {cleared}"
    );
    Ok(())
}
// ── VAL17: the rendered documents ───────────────────────────────────────

/// The word `--report` leads its partial-read block with (VAL2).
///
/// Spelled out here rather than read from the constant the renderer uses: a
/// gate that imports the value it is checking agrees with that value whatever
/// it becomes, which is how a renamed heading would pass every test and reach
/// a reader who had learned to scan for the old one.
const INCOMPLETE: &str = "INCOMPLETE RUN";

/// Every tool-and-format pair that answers with a drawn document.
///
/// These are exactly the answers with no key to put `source_exhausted` in,
/// which is why `render_ladder` is excused from [`PROBES`] and why the two
/// report tools are probed there only in their `json` arm. The fact still has
/// to reach their reader, so on this surface it arrives as prose.
///
/// `{CALL}` is replaced with a Call-ID from the loaded store.
const RENDERED: &[(&str, &str)] = &[
    (
        "render_ladder",
        r#"{"call_id":"{CALL}","format":"markdown"}"#,
    ),
    ("render_ladder", r#"{"call_id":"{CALL}","format":"text"}"#),
    ("get_capture_report", r#"{"format":"markdown"}"#),
    ("get_capture_report", r#"{"format":"text"}"#),
    (
        "get_dialog_report",
        r#"{"call_id":"{CALL}","format":"markdown"}"#,
    ),
    (
        "get_dialog_report",
        r#"{"call_id":"{CALL}","format":"text"}"#,
    ),
];

/// The first content block of a reply, as the text it literally holds.
///
/// [`payload`] parses; these answers are documents and must not parse, which
/// is the premise [`rendered_documents`] proves before asserting anything
/// about them.
fn document(reply: &Value) -> Result<String, TestError> {
    Ok(reply["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("no text content block in {reply}"))?
        .to_string())
}

/// Every [`RENDERED`] answer, as `(what was called, what came back)`.
///
/// Each one is checked to be a document rather than an envelope before it is
/// returned. Without that the whole section could pass while measuring the
/// `json` arm — a tool that started answering these formats with an object
/// would be asserted about under a name that no longer described it.
fn rendered_documents(wire: &mut Wire, call_id: &str) -> Result<Vec<(String, String)>, TestError> {
    assert!(
        RENDERED.len() >= 6,
        "only {} rendered formats; three tools answer with a document in two \
         formats each, so this gate is checking less than the surface has",
        RENDERED.len()
    );
    let mut out = Vec::new();
    for (tool, template) in RENDERED {
        let raw = template.replace("{CALL}", call_id);
        let args: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("{tool}: probe arguments are not JSON: {e}"))?;
        let label = format!("{tool} {template}");
        let reply = wire.call(tool, args)?;
        assert_ne!(
            reply["result"]["isError"],
            json!(true),
            "{label} refused its probe: {reply}"
        );
        let text = document(&reply)?;
        assert!(
            !text.trim().is_empty(),
            "{label} answered with nothing at all"
        );
        assert!(
            serde_json::from_str::<Value>(&text).is_err(),
            "{label} answered with JSON, so it has an envelope and belongs in \
             PROBES; this list is for the answers that have none: {text}"
        );
        out.push((label, text));
    }
    Ok(out)
}

/// A document drawn over a capture that stopped early says so, in prose.
///
/// VAL17. `render_ladder` and the `markdown`/`text` arms of the two report
/// tools answer with a drawn document, which has no key to carry
/// `source_exhausted` — so the reader of a ladder was told, by the tool docs,
/// to make a second call to a different tool for the fact every JSON answer
/// on this surface now carries in its own envelope. A reader of a rendered
/// ladder has no `$?` and no JSON in front of them, which is precisely the
/// case `--report`'s `INCOMPLETE RUN` block was added for (VAL2).
#[test]
fn a_rendered_document_over_a_partial_capture_says_so_in_prose() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cut = write_truncated_capture(dir.path(), "cut.pcap")?;

    let mut wire = Wire::start(&cut, &[])?;
    wire.drain()?;

    // The premise, off the wire rather than assumed: this capture really did
    // stop early, and really was read to the end of what there was.
    let status = payload(&wire.call("capture_status", json!({}))?)?;
    assert_eq!(
        status[STOPPED_EARLY],
        json!(true),
        "the truncated fixture must be recorded as stopped early, or nothing \
         below is measuring a partial read: {status}"
    );
    assert_eq!(status[EXHAUSTED], json!(true), "{status}");

    let call_id = wire.a_call_id()?;
    for (label, doc) in rendered_documents(&mut wire, &call_id)? {
        assert!(
            doc.contains(INCOMPLETE),
            "{label} rests on a partial read and its reader is looking at \
             prose, not an envelope. `--report` states this fact in the \
             report itself; a rendered document has to as well: {doc}"
        );
        // `at > 0` alone would NOT hold this line: the block opens with a
        // blank line, so a prepended one still starts at index 1 and the
        // check passes over the very mutation it exists to catch. Both ends
        // are asserted directly instead.
        assert!(
            !doc.trim_start().starts_with(INCOMPLETE),
            "{label} LEADS with the notice, so the drawing no longer begins \
             the document a reader is looking at: {doc}"
        );
        assert!(
            doc.trim_end_matches('\n')
                .lines()
                .next_back()
                .is_some_and(|last| last.starts_with("  - ")),
            "{label} does not END with the block. It is appended the way \
             `--report` appends it, so nothing is written into the drawing \
             and no column of it moves: {doc}"
        );
        assert!(
            doc.contains("partial read"),
            "{label} says the answer is incomplete without saying which of \
             the two facts made it so: {doc}"
        );
    }
    Ok(())
}

/// A document drawn while the capture is still loading says that instead.
///
/// The other half of "is this whole": a file still arriving is not exhausted,
/// and it is a different sentence from a file that was read to a premature
/// end. Only `get_capture_report` is driven here, because it is the one
/// rendering tool that needs no Call-ID — `open_capture` clears the store, so
/// mid-load there is no id to hand the per-dialog renderers that is not
/// itself a race.
#[test]
fn a_document_drawn_mid_load_says_the_capture_is_still_being_read() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let big = dir.path().join("big.pcap");
    write_big_capture(&big, BIG_CALLS)?;

    let root = dir.path().to_string_lossy().into_owned();
    let mut wire = Wire::start(
        &sample(INTACT),
        &["--mcp-file-root", &root, "--mcp-allow-open-capture"],
    )?;
    wire.drain()?;
    wire.call("open_capture", json!({"filename": "big.pcap"}))?;

    let drawn = document(&wire.call("get_capture_report", json!({"format": "markdown"}))?)?;

    // The premise is proved AFTER the measurement, deliberately.
    // `source_exhausted` only ever goes false -> true within one capture, so a
    // reading of `false` taken now proves it was false at the earlier call as
    // well. Asking first would prove nothing about what happened after.
    let status = payload(&wire.call("capture_status", json!({}))?)?;
    assert_eq!(
        status[EXHAUSTED],
        json!(false),
        "the load finished before the document was drawn, so the window was \
         missed and this test measured a whole capture. Raise BIG_CALLS: \
         {status}"
    );

    assert!(
        drawn.contains(INCOMPLETE),
        "a report rendered over a capture that is still arriving describes \
         what had loaded, and the reader has no envelope to learn that from: \
         {drawn}"
    );
    assert!(
        drawn.contains("still being read"),
        "a still-loading capture and a truncated one are different \
         situations, and a reader who has to act on one of them cannot be \
         handed a sentence that fits both: {drawn}"
    );
    Ok(())
}

/// A whole capture is not accused, and its documents are untouched.
///
/// A caveat that fires on every answer is one nobody reads. `--report` settled
/// this: `report_notice` returns `None` on a clean run and the report ends
/// exactly where it used to. This mirrors that decision rather than making a
/// second one.
#[test]
fn a_rendered_document_over_a_whole_capture_says_nothing() -> Result<(), TestError> {
    let mut wire = Wire::start(&sample(INTACT), &[])?;
    wire.drain()?;

    let call_id = wire.a_call_id()?;
    for (label, doc) in rendered_documents(&mut wire, &call_id)? {
        assert!(
            !doc.contains(INCOMPLETE),
            "{label} was drawn over a capture read in full and accuses it \
             anyway. A warning on every answer is a warning nobody reads, and \
             it is the same defect as a missing one pointed the other way: \
             {doc}"
        );
    }

    let ladder = document(&wire.call(
        "render_ladder",
        json!({"call_id": call_id, "format": "markdown"}),
    )?)?;
    assert!(
        ladder.starts_with("# Call Report"),
        "the drawing opens exactly as it always did: {ladder}"
    );
    Ok(())
}

// ── no regression on an intact, drained capture ─────────────────────────

/// Everything a drained intact capture used to answer, it still answers.
#[test]
fn a_drained_intact_capture_is_unchanged() -> Result<(), TestError> {
    let mut wire = Wire::start(&sample(INTACT), &[])?;
    wire.drain()?;

    let page = payload(&wire.call("list_dialogs", json!({"limit": 1000}))?)?;
    assert_eq!(page[EXHAUSTED], json!(true), "{page}");
    assert_eq!(page[STOPPED_EARLY], json!(false), "{page}");
    assert_eq!(
        page["truncated"],
        json!(false),
        "a whole answer still says plainly that nothing was withheld: {page}"
    );
    assert_eq!(page["schema_version"], json!(1), "{page}");
    assert!(
        page["total_matched"].as_u64().unwrap_or_default() >= 1,
        "the fixture holds a call: {page}"
    );
    assert!(page["dialogs"].is_array(), "{page}");
    assert!(
        page["capture_identity"].is_object(),
        "provenance survives: {page}"
    );

    // The structured view and the text view remain ONE document, which is the
    // guarantee `mcp::structured` exists to hold and which a rewrite of the
    // text block could quietly break.
    let reply = wire.call("list_dialogs", json!({"limit": 1000}))?;
    assert_eq!(
        reply["result"]["structuredContent"],
        payload(&reply)?,
        "structuredContent is parsed FROM the text block: {reply}"
    );
    Ok(())
}

/// A tool whose answer cannot move with the load is not annotated.
#[test]
fn source_independent_tools_are_not_stamped() -> Result<(), TestError> {
    let mut wire = Wire::start(&sample(INTACT), &[])?;
    wire.drain()?;

    for (tool, args) in [
        ("explain_response_code", json!({"code": 488})),
        ("server_capabilities", json!({})),
    ] {
        let body = payload(&wire.call(tool, args)?)?;
        assert!(
            body.get(EXHAUSTED).is_none() && body.get(STOPPED_EARLY).is_none(),
            "{tool} answers the same whatever the load state, so annotating it \
             would invent a dependency it does not have: {body}"
        );
    }
    Ok(())
}

/// `timeline` carries the envelope IN its payload, not beside it.
///
/// This pinned the opposite until VAL16: `timeline` answered with a top-level
/// array, which has no key to put a field in, so the completeness envelope
/// arrived as a further content block. That worked and was still wrong in the
/// way that matters -- a client reading `result.content[0]` got rows and no
/// idea how much of the capture they covered, because the envelope was
/// somewhere it had no reason to look.
///
/// `timeline` was the last array-answering tool on the surface, so this is
/// inverted rather than deleted: the shape it described is one nothing may
/// return to, and `mcp_protocol_features_test::no_tool_answers_with_a_top_level_array`
/// holds that line for every drivable tool.
#[test]
fn the_timeline_envelope_arrives_inside_the_payload() -> Result<(), TestError> {
    let mut wire = Wire::start(&sample(INTACT), &[])?;
    wire.drain()?;

    let reply = wire.call("timeline", json!({}))?;
    let body = payload(&reply)?;
    assert!(
        body.is_object(),
        "timeline answers with an envelope now; an array would have nowhere to \
         put the completeness fields: {reply}"
    );
    assert_eq!(body[EXHAUSTED], json!(true), "{body}");
    assert_eq!(body[STOPPED_EARLY], json!(false), "{body}");
    assert!(
        body.get("buckets").is_some(),
        "the rows are still there, under a key: {body}"
    );
    Ok(())
}

// ── the enumeration, derived from the source ────────────────────────────

/// Tools driven over the wire and required to carry both keys.
///
/// The arguments are the smallest legal call for each. `{CALL}` is replaced
/// with a Call-ID from the loaded fixture.
const PROBES: &[(&str, &str)] = &[
    ("list_dialogs", r#"{"limit":5}"#),
    ("find_problems", r#"{"limit":5}"#),
    ("search_messages", r#"{"query":"INVITE","limit":5}"#),
    (
        "search_by_time",
        r#"{"start":"1970-01-01T00:00:00Z","limit":5}"#,
    ),
    ("rtp_stats", r#"{"limit":5}"#),
    ("aggregate_dialogs", r#"{"group_by":"state"}"#),
    ("group_dialogs", r#"{"by":"ua"}"#),
    ("top_talkers", r#"{"by":"ip"}"#),
    ("timeline", r#"{}"#),
    // The fixture's caller, so the answer describes a real endpoint rather
    // than an empty selection.
    ("describe_endpoint", r#"{"ip":"10.0.2.15"}"#),
    ("get_capture_report", r#"{}"#),
    ("capture_status", r#"{}"#),
    ("capture_health", r#"{"sample_seconds":1}"#),
    ("tail_dialogs", r#"{}"#),
    // One second, and a filter that need not match: this is about the
    // envelope, and a drained capture ends the wait on its first look
    // anyway. A default deadline here would add 30 seconds to the suite.
    (
        "await_condition",
        r#"{"filter":"state == 'InCall'","timeout_seconds":1}"#,
    ),
    ("security_findings", r#"{}"#),
    ("get_dialog", r#"{"call_id":"{CALL}"}"#),
    ("get_dialog_report", r#"{"call_id":"{CALL}"}"#),
    ("get_message", r#"{"call_id":"{CALL}","index":0}"#),
    ("get_call_tree", r#"{"call_id":"{CALL}"}"#),
    ("get_sdp_timeline", r#"{"call_id":"{CALL}"}"#),
    ("triage_call", r#"{"call_id":"{CALL}"}"#),
    ("lint_dialog", r#"{"call_id":"{CALL}"}"#),
    ("validate_message", r#"{"call_id":"{CALL}","index":0}"#),
    ("find_correlated", r#"{"call_id":"{CALL}"}"#),
    ("th_mappings", r#"{}"#),
    ("check_codec_negotiation", r#"{"call_id":"{CALL}"}"#),
    ("diagnose_registration", r#"{"call_id":"{CALL}"}"#),
    ("media_diagnostics", r#"{"call_id":"{CALL}"}"#),
    ("siprec_metadata", r#"{"call_id":"{CALL}"}"#),
    (
        "compare_dialogs",
        r#"{"call_id_a":"{CALL}","call_id_b":"{CALL}"}"#,
    ),
    ("validate_filter", r#"{"expr":"state == InCall"}"#),
    ("export_vcon", r#"{"call_id":"{CALL}"}"#),
    // The call_id form, which exports from the store and is therefore as
    // source-dependent as the export itself. The `container` form is not
    // probed here for the reason `decode_evidence` is excused: it judges a
    // document the caller supplied, and how much of the capture has been read
    // says nothing about it.
    ("validate_vcon", r#"{"call_id":"{CALL}"}"#),
    ("generate_wireshark_filter", r#"{"call_id":"{CALL}"}"#),
    ("explain_attribution", r#"{"call_id":"{CALL}"}"#),
    ("reconcile_orphans", r#"{"limit":5}"#),
    (
        "evaluate_expectations",
        r#"{"rules":[{"metric":"count","op":">=","value":0}]}"#,
    ),
];

/// Capture-derived tools NOT driven here, each with the reason.
///
/// A list like this is where coverage goes to die, so every entry names a
/// property of the tool rather than a convenience, and the gate below fails if
/// it grows past the probes.
const NOT_PROBED: &[(&str, &str)] = &[
    (
        "runtime_stats",
        "reports OCCUPANCY against the caps rather than an answer drawn from \
         the capture, so \"how much of the capture did you read\" does not \
         apply: `dialogs.used` beside `dialogs.capacity` is a live gauge of \
         what the store holds now, and it is already bounded by construction. \
         A completeness stamp here would describe a question the tool does not \
         ask",
    ),
    (
        "render_ladder",
        "answers with a drawn document, not an envelope; the prose it carries \
         instead is driven by RENDERED above",
    ),
    (
        "open_capture",
        "replaces the capture; covered by the VAL2 tests",
    ),
    ("shutdown_server", "ends the process"),
    ("export_capture", "writes a file into --mcp-file-root"),
    ("export_audio", "writes a file and needs --retain-audio"),
    (
        "build_evidence_package",
        "writes a directory into --mcp-file-root",
    ),
    (
        "save_findings",
        "a write, gated behind --mcp-allow-save-findings",
    ),
    ("generate_repro", "writes a SIPp scenario"),
    (
        "generate_fail2ban_rule",
        "needs a recorded finding id the fixture never produces",
    ),
    (
        "start_tls_capture",
        "installs kernel uprobes and needs --mcp-allow-tls-capture",
    ),
    ("stop_tls_capture", "the other half of the uprobe pair"),
    (
        "relay_compare",
        "transmits to the relay, so like query_relay it refuses on a stock \
         server and cannot be driven over the wire here. The capture side it \
         reads is ONE call's bounded RTP count, not a population it could have \
         read more of, and the comparison it returns already points to \
         capture_health for whether this run dropped packets",
    ),
];

/// Every `#[tool]` block under `src/mcp/` whose text holds one of `markers`.
///
/// Shared by the two derivations below rather than written twice. They look
/// for different markers over the SAME set of blocks, and a second copy of
/// the file walk and the block boundary is a second place for either to go
/// wrong: one derivation would then agree with any implementation while the
/// other held the line, and nothing would say which of them was blind.
fn tools_matching(markers: &[&str]) -> Result<Vec<String>, TestError> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/mcp");
    let mut files: Vec<PathBuf> = Vec::new();
    for dir in [root.clone(), root.join("tools")] {
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    assert!(
        files.len() >= 10,
        "only {} source files found under src/mcp; the scan is looking in the \
         wrong place",
        files.len()
    );

    let mut found = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path)?;
        let src = source_scan::production_source(&text);
        // Each handler runs from its `#[tool(` attribute to the next one (or to
        // the end of the production text), which is a superset of its body and
        // therefore cannot MISS a store read.
        let starts: Vec<usize> = src.match_indices("#[tool(").map(|(i, _)| i).collect();
        for (n, start) in starts.iter().enumerate() {
            let end = starts.get(n + 1).copied().unwrap_or(src.len());
            let block = &src[*start..end];
            let Some(name) = block
                .split_once("name = \"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .map(|(name, _)| name)
            else {
                continue;
            };
            if markers.iter().any(|m| block.contains(m)) {
                found.push(name.to_string());
            }
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// Tools whose answer is derived from the capture, read out of the source.
///
/// The set is DERIVED rather than typed, so a tool added tomorrow is measured
/// against this gate without anyone remembering to add it. The markers are the
/// ways a handler reaches the capture: the two stores directly, or one of the
/// helpers that reads them for it.
fn capture_derived_tools() -> Result<Vec<String>, TestError> {
    tools_matching(&[
        "self.dialog_store",
        "self.stream_store",
        "self.capture.read",
        "self.dialog_page",
        "self.timeline_buckets",
        "self.alert_engine",
        "self.build_vcon",
    ])
}

/// Tools that answer with a rendered document, read out of the source.
///
/// The marker is the arm that turns a caller's `format` into a rendering:
/// past it the tool hands back prose, and prose is what has no envelope. This
/// is derived for the reason [`capture_derived_tools`] is — the fourth tool to
/// grow a `markdown` arm has to be measured by [`RENDERED`] without anyone
/// remembering to put it there.
fn tools_that_render_a_document() -> Result<Vec<String>, TestError> {
    tools_matching(&["ReportFormat::Markdown"])
}

/// Every tool that renders a document is driven here, in BOTH its formats.
///
/// [`RENDERED`] is typed by hand, so on its own it is a list that a fourth
/// rendering tool would quietly not be on. The set it must cover is derived
/// from the source instead, which is the direction that fails safe.
#[test]
fn every_tool_that_renders_a_document_is_driven_in_both_formats() -> Result<(), TestError> {
    let derived = tools_that_render_a_document()?;
    assert!(
        derived.len() >= 3,
        "only {} tools with a rendered arm were derived from src/mcp. A \
         scanner that matches almost nothing agrees with any implementation, \
         which is how this file's predecessor died: {derived:?}",
        derived.len()
    );
    for name in &derived {
        for format in ["markdown", "text"] {
            assert!(
                RENDERED
                    .iter()
                    .any(|(tool, args)| tool == name && args.contains(format)),
                "{name} answers with a rendered document in {format}, and \
                 nothing here checks that the document says how much of the \
                 capture is behind it. Add it to RENDERED."
            );
        }
    }
    Ok(())
}

/// The derivation finds a real population, and nothing it finds has opted out.
#[test]
fn no_capture_derived_tool_is_marked_source_independent() -> Result<(), TestError> {
    let derived = capture_derived_tools()?;
    assert!(
        derived.len() >= 30,
        "only {} capture-derived tools were derived from src/mcp. A scanner \
         that matches almost nothing agrees with any implementation, which is \
         how its predecessor died: {derived:?}",
        derived.len()
    );

    let opted_out: Vec<&String> = derived
        .iter()
        .filter(|name| sipnab::mcp::completeness::SOURCE_INDEPENDENT_TOOLS.contains(&name.as_str()))
        .collect();
    assert!(
        opted_out.is_empty(),
        "these read a capture store and are still marked source-independent, so \
         their answers move with the load and say nothing about it: {opted_out:?}"
    );
    Ok(())
}

/// Every capture-derived tool is either probed on the wire or excused by name.
#[test]
fn every_capture_derived_tool_is_probed_or_excused() -> Result<(), TestError> {
    let derived = capture_derived_tools()?;
    let missing: Vec<&String> = derived
        .iter()
        .filter(|name| {
            !PROBES.iter().any(|(t, _)| t == name) && !NOT_PROBED.iter().any(|(t, _)| t == name)
        })
        .collect();
    assert!(
        missing.is_empty(),
        "these read a capture store and nothing here checks that they say how \
         much of it they read. Add a probe, or an entry to NOT_PROBED naming \
         the property that prevents one: {missing:?}"
    );
    assert!(
        PROBES.len() > NOT_PROBED.len(),
        "{} probed against {} excused — the excuse list has become the \
         coverage",
        PROBES.len(),
        NOT_PROBED.len()
    );
    Ok(())
}

/// Every probed tool really carries both facts, read off the wire.
#[test]
fn every_probed_tool_carries_both_facts() -> Result<(), TestError> {
    let mut wire = Wire::start(&sample(INTACT), &[])?;
    wire.drain()?;
    let call_id = wire.a_call_id()?;
    let registered = wire.tool_names()?;

    assert!(
        PROBES.len() >= 25,
        "only {} probes; this gate is checking almost nothing",
        PROBES.len()
    );

    for (tool, template) in PROBES {
        assert!(
            registered.iter().any(|r| r == tool),
            "{tool} is probed here and the server does not register it"
        );
        let args: Value = serde_json::from_str(&template.replace("{CALL}", &call_id))
            .map_err(|e| format!("{tool}: probe arguments are not JSON: {e}"))?;
        let reply = wire.call(tool, args)?;
        assert_ne!(
            reply["result"]["isError"],
            json!(true),
            "{tool} refused its probe: {reply}"
        );
        let body = payload(&reply)?;
        assert_eq!(
            body[EXHAUSTED],
            json!(true),
            "{tool} does not say how much of the capture is behind its answer: \
             {body}"
        );
        assert_eq!(
            body[STOPPED_EARLY],
            json!(false),
            "{tool} does not say whether the capture was read in full: {body}"
        );
    }
    Ok(())
}

/// Every excuse names a tool the server actually registers.
#[test]
fn every_excused_tool_is_registered_and_reasoned() -> Result<(), TestError> {
    let mut wire = Wire::start(&sample(INTACT), &[])?;
    let registered = wire.tool_names()?;
    assert!(
        registered.len() >= 40,
        "only {} tools registered; tools/list stopped answering",
        registered.len()
    );

    for (tool, reason) in NOT_PROBED {
        assert!(
            registered.iter().any(|r| r == tool),
            "{tool} is excused from the probe list and is not a registered tool"
        );
        assert!(
            reason.len() > 15,
            "{tool}'s excuse says nothing: {reason:?}"
        );
    }
    for tool in sipnab::mcp::completeness::SOURCE_INDEPENDENT_TOOLS {
        assert!(
            registered.iter().any(|r| r == tool),
            "{tool} is marked source-independent and is not a registered tool"
        );
    }
    Ok(())
}

/// The docs/mcp-tools.md paragraph that lists the tools exempt from the
/// completeness stamp names exactly [`SOURCE_INDEPENDENT_TOOLS`], and its
/// spelled-out count is that list's length.
///
/// The page said "Seventeen" and named eighteen tools, one of them
/// `actions_revert`, which the code stamps like any capture tool.
#[test]
fn the_mcp_tools_page_names_exactly_the_source_independent_tools() -> Result<(), TestError> {
    const NUMBER_WORDS: &[&str] = &[
        "Zero",
        "One",
        "Two",
        "Three",
        "Four",
        "Five",
        "Six",
        "Seven",
        "Eight",
        "Nine",
        "Ten",
        "Eleven",
        "Twelve",
        "Thirteen",
        "Fourteen",
        "Fifteen",
        "Sixteen",
        "Seventeen",
        "Eighteen",
        "Nineteen",
        "Twenty",
        "Twenty-one",
        "Twenty-two",
        "Twenty-three",
        "Twenty-four",
        "Twenty-five",
        "Twenty-six",
        "Twenty-seven",
        "Twenty-eight",
        "Twenty-nine",
        "Thirty",
    ];
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/mcp-tools.md");
    let page = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let marker = " tools are the exception, because their answer cannot move with";
    let start = page
        .find(marker)
        .ok_or("docs/mcp-tools.md no longer carries the exempt-tools paragraph")?;
    let line_start = page[..start].rfind('\n').map_or(0, |i| i + 1);
    let count_word = &page[line_start..start];
    let rest = &page[line_start..];
    let paragraph = &rest[..rest.find("\n\n").unwrap_or(rest.len())];

    let named: std::collections::BTreeSet<&str> = paragraph
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|t| t.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        .collect();
    let code: std::collections::BTreeSet<&str> =
        sipnab::mcp::completeness::SOURCE_INDEPENDENT_TOOLS
            .iter()
            .copied()
            .collect();
    assert_eq!(
        named, code,
        "the docs/mcp-tools.md exempt-tools paragraph must name exactly \
         SOURCE_INDEPENDENT_TOOLS"
    );
    assert_eq!(
        NUMBER_WORDS.get(code.len()).copied(),
        Some(count_word),
        "the paragraph says {count_word:?} tools; the code lists {}",
        code.len()
    );
    Ok(())
}

/// Tools that read the capture and still carry no `capture_identity`, each with
/// the reason. `capture_health`'s response is structurally free of strings, so
/// that it cannot carry packet content, and the identity names an instance and
/// a node.
const WITHOUT_IDENTITY: &[(&str, &str)] = &[(
    "capture_health",
    "string-free by construction; see a_populated_capture_health_response_carries_no_string_value_anywhere",
)];

/// Tools excused from [`PROBES`] whose answers are still about the loaded
/// capture, so they name it, with the arguments that make each answer.
///
/// `runtime_stats` is excused from the completeness stamp because its store
/// figures are occupancy gauges rather than a population it could have read
/// more of; but `dialogs.used` and `streams.used` count THIS capture's stores,
/// and a reader comparing two of them must know they describe one capture.
const IDENTITY_ONLY_PROBES: &[(&str, &str)] = &[("runtime_stats", r#"{}"#)];

/// Every probed tool says WHICH capture its answer describes, so an agent can
/// tell two answers about two different captures apart without a second call.
#[test]
fn every_probed_tool_names_the_capture_it_describes() -> Result<(), TestError> {
    let mut wire = Wire::start(&sample(INTACT), &[])?;
    wire.drain()?;
    let call_id = wire.a_call_id()?;
    let mut missing = Vec::new();
    for (tool, template) in PROBES.iter().chain(IDENTITY_ONLY_PROBES) {
        if WITHOUT_IDENTITY.iter().any(|(t, _)| t == tool) {
            continue;
        }
        let args: Value = serde_json::from_str(&template.replace("{CALL}", &call_id))?;
        let body = payload(&wire.call(tool, args)?)?;
        if !body["capture_identity"]["instance"].is_string() {
            missing.push(*tool);
        }
    }
    assert!(missing.is_empty(), "no capture_identity on: {missing:?}");
    Ok(())
}

include!("support/child_lifetime.rs");

/// A tool called right after the handshake answers from the whole startup
/// capture, not from the part read so far.
///
/// The documented copy-paste pipelines send `initialize` and a tool call in
/// one breath. On 0.5.299, `find_correlated` answered `not found` for a call
/// the capture holds once in 20 runs, and `export_vcon` said
/// `source_exhausted: true` over 822 of 852 frames in 3 of 10. Tools that read
/// the capture now wait for the startup file read; `capture_status`, whose job
/// is to watch that read, still answers at once.
#[test]
fn a_call_right_after_the_handshake_sees_the_whole_startup_capture() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let big = dir.path().join("big.pcap");
    write_big_capture(&big, BIG_CALLS)?;
    let mut wire = Wire::start(&big, &[])?;

    let status = payload(&wire.call("capture_status", json!({}))?)?;
    assert_eq!(
        status[EXHAUSTED],
        json!(false),
        "capture_status must answer during the startup read, and the read must \
         still be running for this test to measure anything. Raise BIG_CALLS: \
         {status}"
    );

    let last = format!("load-{}@192.0.2.10", BIG_CALLS - 1);
    let dialog = wire.call("get_dialog", json!({"call_id": last}))?;
    assert!(
        dialog.get("error").is_none() && dialog["result"]["isError"] != json!(true),
        "the last call of the startup capture must be found by the first \
         call after the handshake: {dialog}"
    );

    let page = payload(&wire.call("list_dialogs", json!({"limit": 5}))?)?;
    assert_eq!(
        page[EXHAUSTED],
        json!(true),
        "the answer was computed after the startup read: {page}"
    );
    assert_eq!(
        page["total_matched"],
        json!(BIG_CALLS),
        "every generated call is behind the answer: {page}"
    );
    Ok(())
}
