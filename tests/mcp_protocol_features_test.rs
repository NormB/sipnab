// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The 2025-06-18 protocol features sipnab uses, proved on the wire (PB1, PB5).
//!
//! Both are properties of the SERVER rather than of any one tool, and both live
//! in `SipnabMcp::call_tool` — the single hand-written point every tool call
//! passes through. A unit test over the helper functions proves the rules; only
//! a real client proves they are wired to anything, which is what this file is.
//!
//! - **PB1** — `structuredContent` beside the text block, and per-tool
//!   `outputSchema` for the tools that declare one. The schema is a promise to
//!   the client, so every declared one is compiled and the payload it describes
//!   is validated against it here. A tool that grows a schema without a case in
//!   [`schema_probes`] fails this suite rather than shipping an unchecked
//!   promise.
//! - **PB5** — `notifications/progress` from `capture_health`, which is the one
//!   tool that makes the caller wait. Both directions are asserted: reports
//!   arrive when a `progressToken` was sent, and NOTHING arrives when it was
//!   not, because the spec forbids the second.
//!
//! The wire plumbing is local rather than taken from `support/mcp.rs`. That
//! harness matches replies by id and discards everything else, which is exactly
//! what a progress test cannot do.

#![cfg(feature = "mcp")]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

#[path = "support/executable.rs"]
mod executable;

include!("support/timeout.rs");
include!("support/teardown.rs");

/// Any error, boxed, so `?` works on every error type alike.
type TestError = Box<dyn std::error::Error>;

/// A capture with real dialogs and RTP, so payloads are not all empty.
const PCAP: &str = "tests/pcap-samples/sip-rtp-g711.pcap";

/// Longest a single reply may take before the test gives up.
const MAX_LINES: usize = 4000;

/// A `sipnab --mcp` process driven over stdio, keeping the notifications.
struct Wire {
    /// Kept so stdin stays open and `Drop` can stop the server.
    child: Child,
    /// Line reader over the server's stdout, which is the JSON-RPC wire.
    reader: BufReader<ChildStdout>,
    /// Next JSON-RPC request id, so replies are matched rather than assumed.
    next_id: i64,
    /// Every notification seen while waiting for the most recent reply.
    notifications: Vec<Value>,
}

impl Wire {
    /// Spawn the server on [`PCAP`], handshake, and wait for the replay to drain.
    ///
    /// `--mcp-allow-save-findings` because `save_findings` declares an
    /// `outputSchema` and a server that refuses it cannot prove the payload
    /// conforms.
    fn start() -> Result<Self, TestError> {
        Self::start_with(&[])
    }

    /// [`Self::start`] with `extra` arguments after the fixed set.
    fn start_with(extra: &[&str]) -> Result<Self, TestError> {
        let mut args = vec![
            "--mcp",
            "-N",
            "-I",
            PCAP,
            "--quiet",
            "--mcp-allow-save-findings",
        ];
        args.extend_from_slice(extra);
        let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .tied_to_test()
            .spawn()
            .map_err(|e| format!("spawn sipnab --mcp: {e:?}"))?;

        {
            let stdin = child.stdin.as_mut().ok_or("stdin")?;
            writeln!(
                stdin,
                "{}",
                json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        // The revision that defines `structuredContent`.
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "protocol-features-test", "version": "1"}
                    }
                })
            )
            .map_err(|e| format!("write initialize: {e:?}"))?;
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )
            .map_err(|e| format!("write initialized: {e:?}"))?;
            stdin.flush().map_err(|e| format!("flush: {e:?}"))?;
        }

        let stdout = child.stdout.take().ok_or("stdout")?;
        let mut wire = Self {
            child,
            reader: BufReader::new(stdout),
            next_id: 2,
            notifications: Vec::new(),
        };

        // Bounded, so a genuine hang fails rather than running forever. Polling
        // `capture_status` until the file source drains is what that tool is
        // for, and without it these tests race the pcap reader.
        const MAX_POLLS: usize = 400;
        let mut loaded = false;
        for _ in 0..MAX_POLLS {
            let reply = wire.call("capture_status", json!({}), None)?;
            // Read from the TEXT block, never from `structuredContent`. The
            // harness must not depend on the feature these tests exist to
            // check: with the dependency in, removing structuredContent fails
            // every test here with "capture never finished loading", which
            // names the wrong cause.
            if text_payload(&reply)?["source_exhausted"] == json!(true) {
                loaded = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(loaded, "capture never finished loading for {PCAP}");
        Ok(wire)
    }

    /// Issue one `tools/call` and return the raw JSON-RPC reply.
    ///
    /// `progress_token`, when given, is sent as the request's
    /// `_meta.progressToken` — the only thing that entitles the server to send
    /// progress notifications back. Notifications seen while waiting land in
    /// [`Wire::notifications`], which is cleared per call so a test reads only
    /// what its own call produced.
    fn call(
        &mut self,
        tool: &str,
        args: Value,
        progress_token: Option<&str>,
    ) -> Result<Value, TestError> {
        let id = self.next_id;
        self.next_id += 1;
        self.notifications.clear();

        let mut params = json!({"name": tool, "arguments": args});
        if let Some(token) = progress_token {
            params["_meta"] = json!({"progressToken": token});
        }
        {
            let stdin = self.child.stdin.as_mut().ok_or("stdin")?;
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
            )
            .map_err(|e| format!("write tool call: {e:?}"))?;
            stdin.flush().map_err(|e| format!("flush: {e:?}"))?;
        }

        let mut line = String::new();
        for _ in 0..MAX_LINES {
            line.clear();
            if self.reader.read_line(&mut line).unwrap_or(0) == 0 {
                return Err(format!("sipnab closed stdout while waiting for {tool}").into());
            }
            let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
                continue;
            };
            if msg["id"] == json!(id) {
                return Ok(msg);
            }
            if msg["method"].is_string() && msg["id"].is_null() {
                self.notifications.push(msg);
            }
        }
        Err(format!("no reply to {tool} within {MAX_LINES} lines").into())
    }

    /// Every tool the server advertises, with its full metadata.
    fn tools(&mut self) -> Result<Vec<Value>, TestError> {
        let id = self.next_id;
        self.next_id += 1;
        {
            let stdin = self.child.stdin.as_mut().ok_or("stdin")?;
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"})
            )
            .map_err(|e| format!("write tools/list: {e:?}"))?;
            stdin.flush().map_err(|e| format!("flush: {e:?}"))?;
        }
        let mut line = String::new();
        for _ in 0..MAX_LINES {
            line.clear();
            if self.reader.read_line(&mut line).unwrap_or(0) == 0 {
                return Err("sipnab closed stdout while waiting for tools/list".into());
            }
            let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
                continue;
            };
            if msg["id"] == json!(id) {
                return Ok(msg["result"]["tools"]
                    .as_array()
                    .ok_or("tools/list returns an array")?
                    .clone());
            }
        }
        Err(format!("no reply to tools/list within {MAX_LINES} lines").into())
    }

    /// The `notifications/progress` params carried by the last call.
    fn progress_reports(&self) -> Vec<&Value> {
        self.notifications
            .iter()
            .filter(|n| n["method"] == json!("notifications/progress"))
            .map(|n| &n["params"])
            .collect()
    }

    /// The first Call-ID this capture holds, so no test hardcodes one.
    fn a_call_id(&mut self) -> Result<String, TestError> {
        let reply = self.call("list_dialogs", json!({"limit": 1}), None)?;
        let payload = text_payload(&reply)?;
        Ok(payload["dialogs"][0]["call_id"]
            .as_str()
            .ok_or_else(|| format!("no dialogs in {PCAP}: {reply}"))?
            .to_string())
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        let _ = terminate(&mut self.child);
    }
}

/// The payload block of a successful tool result, parsed.
fn text_payload(reply: &Value) -> Result<Value, TestError> {
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("expected a text payload, got {reply}"))?;
    Ok(serde_json::from_str(text).map_err(|_| format!("payload is not JSON: {text}"))?)
}

/// Arguments that make each schema-declaring tool answer.
///
/// Keyed by tool name and resolved against the live `tools/list`, so a tool
/// that starts declaring an `outputSchema` without an entry here is named by
/// the failure rather than skipped.
/// Schema-declaring tools that cannot be driven to a payload here, each with
/// the reason.
///
/// A list like this is where coverage goes to die, so every entry names a
/// PROPERTY of the tool rather than a convenience, and the gates below fail if
/// an entry stops being registered, loses its reason, or becomes drivable.
const SCHEMA_NOT_DRIVEN: &[(&str, &str)] = &[
    (
        "query_relay",
        "transmits to a relay that must be reachable, and needs a live capture \
         source for a transmit permit to exist at all. A stock test server has \
         neither, so every call here refuses before a payload is built. Driving it \
         would mean standing up a relay and a live interface inside a unit test, \
         and a fake reachable at a real address is a transmitting test.",
    ),
    (
        "relay_stats",
        "transmits to the relay for its own counters, so like query_relay it needs \
         a reachable relay and a live source before a payload exists. A stock test \
         server has neither and the call refuses first; the conversion it performs \
         is driven directly in relay_stats_view_tests instead.",
    ),
    (
        "relay_compare",
        "transmits to the relay for one call's counters to set beside the capture's, \
         so it needs a reachable relay and a live source like query_relay. A stock \
         test server has neither and the call refuses first; the conversion is \
         driven directly in relay_stats_view_tests instead.",
    ),
];

fn schema_probes(call_id: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("aggregate_dialogs", json!({"group_by": "state"})),
        ("capture_status", json!({})),
        ("list_dialogs", json!({})),
        ("find_problems", json!({"kinds": ["problems"]})),
        ("search_messages", json!({"query": "INVITE"})),
        ("triage_call", json!({"call_id": call_id})),
        ("get_call_tree", json!({"call_id": call_id})),
        ("group_dialogs", json!({"by": "state"})),
        ("tail_dialogs", json!({})),
        ("timeline", json!({"bucket_seconds": 60})),
        ("validate_filter", json!({"expr": "response_code >= 400"})),
        // A stock server defines no `[filters]`, so this checks the empty
        // list's shape; the rows' shape is checked in-process by
        // `named_filters_api_test`, which installs a table.
        ("list_named_filters", json!({})),
        ("server_capabilities", json!({})),
        ("list_tls_libraries", json!({})),
        // One second: the smallest window the tool accepts, because this is
        // about the response shape and not about the sampling.
        ("capture_health", json!({"sample_seconds": 1})),
        // The test server has no HEP listener, so this is the
        // `listening: false` shape -- the one whose nullable `trust` and
        // `note` the schema must describe, since a live roster never sends
        // them absent.
        ("hep_senders", json!({})),
        // The test server's own process record.
        ("fleet_inventory", json!({})),
        // The test server holds no mapping, so the rows are empty; the counts,
        // the status summary and the identity are what the schema must cover.
        ("th_mappings", json!({})),
        // The test server runs no poll, so this is the `not_polling` shape,
        // whose `detail` the schema must describe.
        ("relay_stats_polled", json!({})),
        ("find_correlated", json!({"call_id": call_id})),
        // One second, and the filter is allowed to match nothing: the
        // deadline path is a SUCCESSFUL answer, so it exercises the same
        // outputSchema the matched path does.
        (
            "await_condition",
            json!({"filter": "state == 'InCall'", "timeout_seconds": 1}),
        ),
        (
            "save_findings",
            json!({"summary": "outputSchema conformance probe"}),
        ),
        ("explain_attribution", json!({"call_id": call_id})),
        // A filter that matches nothing, deliberately. An EMPTY sweep is the
        // shape the schema most needs to describe correctly: it is what a
        // caller reads `complete` against, and a response that omitted the
        // flag would leave "did not find it" and "did not look" identical.
        // A filter that matches nothing, and one file, deliberately. An EMPTY
        // sweep is the shape the schema most needs to describe correctly: it
        // is what a caller reads `complete` against, and a response omitting
        // that flag would leave "did not find it" and "did not look"
        // indistinguishable. `max_files: 1` keeps the probe from reading a
        // whole sample directory to prove a shape.
        (
            "find_in_captures",
            json!({
                "filter": "call_id == \"outputschema-probe@example.invalid\"",
                "max_files": 1
            }),
        ),
        // A running job's shape and a finished one's: the job id is a
        // placeholder `probe_args` replaces with a sweep it starts, because a
        // job id only exists once a sweep does. The poll waits for the end,
        // so it returns the finished shape with `sweep`; the cancel answers at
        // once, so it returns the running shape without it.
        (
            "find_in_captures_status",
            json!({"job_id": SWEEP_JOB_PLACEHOLDER, "wait_seconds": 30}),
        ),
        (
            "cancel_find_in_captures",
            json!({"job_id": SWEEP_JOB_PLACEHOLDER}),
        ),
        // No `limit`, so the response is the untruncated shape: `truncated`
        // false and `relay_was_consulted` computed over every orphan rather
        // than over a page.
        ("reconcile_orphans", json!({})),
        // A well-formed pointer at a file that is not there. The answer is the
        // `unresolvable` shape, which is the half of `NgDecode` most likely to
        // drift out of its schema: it is the branch that fills almost nothing,
        // so a required field wrongly added to the type would show up HERE
        // first and nowhere else.
        (
            "decode_ng",
            json!({"frame_ref": "absent.pcap#1@0000000000000000"}),
        ),
        // The filter form rather than the call_id form: it is the arm that
        // fills `total_matched` and `truncated`, and an empty match is still a
        // successful answer, so the envelope is exercised whatever the fixture
        // holds.
        ("export_vcon", json!({"filter": "response_code >= 400"})),
        ("validate_vcon", json!({"call_id": call_id})),
        // A container handed over inline, so the probe drives the arm that
        // fills every field: dialogs, ladder, analysis and stored rows.
        (
            "analyze_vcon",
            json!({"container": {
                "vcon": "0.4.0",
                "uuid": "01928e10-193e-8231-b9a2-279e0d16bc46",
                "created_at": "2026-10-09T12:00:00Z",
                "parties": [{"name": "observer"}],
                "attachments": [{"purpose": "sip-invite", "start": "2026-10-09T12:00:00Z",
                                 "party": 0, "dialog": 0, "mediatype": "message/sip",
                                 "encoding": "none",
                                 "body": "INVITE sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\nFrom: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>\r\nCall-ID: probe\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"}],
                "analysis": [{"type": "report", "dialog": 0, "vendor": "sipnab",
                              "mediatype": "application/json", "encoding": "json",
                              "body": "{\"media_quality\":[{\"ssrc\":\"0x1\",\"mos\":4.1}]}"}]
            }}),
        ),
        // Over the spool `vcon_spool_with_one_failure` writes, so the failed
        // list carries one record and its schema is exercised.
        ("vcon_spool_status", json!({})),
        // From the fake store `vcon_spool_args` opts the server in to.
        ("fetch_vcon", json!({"uuid": FETCH_UUID})),
        // The file root itself, which holds captures and no container: the
        // envelope and the totals. The row shape is checked against this
        // schema over a directory of every kind of row in
        // tests/vcon_directory_report_test.rs.
        ("vcon_directory_report", json!({"directory": "."})),
        // The TFPS peer's tools, answered by the fake `fake_tfps_ctl` writes:
        // the `installed: true` arm of each schema, which is the one that
        // carries the contract types. The absent arm is two fields and is
        // pinned in `src/mcp/tools/tfps.rs`.
        ("tfps_status", json!({})),
        ("tfps_banned", json!({})),
        ("tfps_dropped", json!({})),
        ("tfps_labels", json!({"limit": 3})),
        ("tfps_ban", json!({"ip": "198.51.100.20", "ttl_secs": 60})),
        ("tfps_unban", json!({"ip": "198.51.100.20"})),
        // After the unban nothing is held, so this reports and lifts nothing:
        // the shape of an answer without another ban to wait out.
        ("actions_revert", json!({"all": true})),
    ]
}

/// The flags that give the server a vCon export spool under `fake`, holding
/// one refused container beside the record the forwarder writes for it. Empty
/// on a build without the `vcon` feature, which has neither the flags' effect
/// nor the tool that reads them.
///
/// The filter matches no dialog, so the run adds nothing to the spool.
///
/// It also opts `fetch_vcon` in against a fake vCon store on `127.0.0.1`
/// ([`fake_vcon_store`]), named in the `[vcon_fetch]` section of the config
/// file [`tfps_action_args`] wrote, which must run first.
fn vcon_spool_args(fake: &tempfile::TempDir) -> Result<Vec<String>, TestError> {
    if !cfg!(feature = "vcon") {
        return Ok(Vec::new());
    }
    let spool = vcon_spool_with_one_failure(fake)?;
    let store = fake_vcon_store()?;
    let key = fake.path().join("store.key");
    std::fs::write(&key, format!("vcf_test_{}\n", "3e8b6d1f0c27"))
        .map_err(|e| format!("store key: {e:?}"))?;
    // sipnab refuses a credential file other users can read.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("store key mode: {e:?}"))?;
    }
    let config = fake.path().join("sipnab.toml");
    let mut text = std::fs::read_to_string(&config).map_err(|e| format!("config: {e:?}"))?;
    text.push_str(&format!(
        "\n[vcon_fetch]\nallow_http = true\nkind = \"conserver\"\nurl = \"{store}\"\nauth_file = {:?}\n",
        key.display().to_string()
    ));
    std::fs::write(&config, text).map_err(|e| format!("config: {e:?}"))?;
    Ok(vec![
        "--export-vcon-when".to_string(),
        "response_code >= 700".to_string(),
        "--export-vcon-dir".to_string(),
        spool,
        "--mcp-allow-vcon-fetch".to_string(),
    ])
}

/// The uuid the fake vCon store holds. Synthetic.
const FETCH_UUID: &str = "018bcfe5-6800-8a6b-a667-78f1c5213800";

/// A vCon store on `127.0.0.1` that answers every request with one unsigned
/// container holding [`FETCH_UUID`]; its URL. It runs until the test process
/// ends. No test contacts the internet.
fn fake_vcon_store() -> Result<String, TestError> {
    use std::io::{Read, Write};
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("store bind: {e:?}"))?;
    let url = format!(
        "http://{}",
        listener
            .local_addr()
            .map_err(|e| format!("store addr: {e:?}"))?
    );
    std::thread::spawn(move || {
        let body = format!(
            r#"{{"vcon":"0.4.0","uuid":"{FETCH_UUID}","created_at":"2026-10-07T12:00:00+00:00","parties":[{{"tel":"+15550100001"}}],"dialog":[],"attachments":[],"analysis":[]}}"#
        );
        for mut sock in listener.incoming().map_while(Result::ok) {
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match sock.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => break,
                }
            }
            let _ = sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: \
                     application/json\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    Ok(url)
}

/// A vCon export spool under `fake` holding one refused container beside the
/// record the forwarder writes for it.
fn vcon_spool_with_one_failure(fake: &tempfile::TempDir) -> Result<String, TestError> {
    let spool = fake.path().join("vcons");
    let failed = spool.join("failed");
    std::fs::create_dir_all(&failed).map_err(|e| format!("spool: {e:?}"))?;
    std::fs::write(failed.join("refused.vcon.json"), b"{}")
        .map_err(|e| format!("container: {e:?}"))?;
    let record = json!({
        "at": "2026-10-07T12:00:00Z",
        "body": "{\"detail\":\"refused\"}",
        "body_truncated": false,
        "file": "refused.vcon.json",
        "method": "POST",
        "reason": null,
        "status": 422,
        "url": "https://vcon.example.com/v1/vcons",
    });
    std::fs::write(
        failed.join("refused.vcon.json.error.json"),
        record.to_string(),
    )
    .map_err(|e| format!("record: {e:?}"))?;
    Ok(spool.display().to_string())
}

/// The flags that let `tfps_ban` and `tfps_unban` act against the fake in
/// `fake`: enabled for MCP, journaled beside it, and an address cooldown of
/// one second rather than a minute, so the unban probe can follow the ban.
fn tfps_action_args(fake: &tempfile::TempDir) -> Result<Vec<String>, TestError> {
    let config = fake.path().join("sipnab.toml");
    std::fs::write(&config, "[action_limits]\naddress_cooldown_secs = 1\n")
        .map_err(|e| format!("config: {e:?}"))?;
    Ok(vec![
        "--tfps-ctl".to_string(),
        fake.path().join("tfps_ctl").display().to_string(),
        "--allow-action".to_string(),
        "tfps:mcp".to_string(),
        "--journal-dir".to_string(),
        fake.path().join("journal").display().to_string(),
        "--config".to_string(),
        config.display().to_string(),
    ])
}

/// Wait out the one-second address cooldown before the unban probe, which
/// acts on the address the ban probe just banned.
/// The `job_id` a probe names when it needs a running `find_in_captures` job.
const SWEEP_JOB_PLACEHOLDER: &str = "<a running sweep>";

/// `args`, with [`SWEEP_JOB_PLACEHOLDER`] replaced by the id of a sweep this
/// starts and that is still running.
///
/// The sweep reads every capture in `tests/pcap-samples` with `wait_seconds:
/// 0`, so the starting call answers before the read can end. A start that
/// nevertheless came back finished has handed its result over and left no job
/// to poll, so it is tried again, up to five times, and the probe fails with
/// what it saw rather than polling a job that does not exist.
fn probe_args(wire: &mut Wire, args: Value) -> Result<Value, TestError> {
    if args["job_id"] != json!(SWEEP_JOB_PLACEHOLDER) {
        return Ok(args);
    }
    let mut last = Value::Null;
    for _ in 0..5 {
        let started = wire.call(
            "find_in_captures",
            json!({"filter": "call_id == \"outputschema-probe@example.invalid\"",
                   "wait_seconds": 0}),
            None,
        )?;
        let answer = text_payload(&started)?;
        if answer["status"] == "running" {
            let mut args = args;
            args["job_id"] = answer["job_id"].clone();
            return Ok(args);
        }
        last = answer;
    }
    Err(format!("no sweep was still running when its start answered: {last}").into())
}

fn before_probe(tool: &str) {
    if tool == "tfps_unban" {
        std::thread::sleep(std::time::Duration::from_millis(1100));
    }
}

/// A `tfps_ctl` that answers each subcommand with the TFPS emitter's own
/// fixture, in its own directory.
///
/// The probes above MUST be hermetic: on a machine that has TFPS installed a
/// probe of `tfps_ban` against `PATH` would be a real ban request. Naming
/// the fake with `--tfps-ctl` is what keeps this test from ever reaching it.
fn fake_tfps_ctl() -> Result<tempfile::TempDir, TestError> {
    let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
    let path = dir.path().join("tfps_ctl");
    let one = |text: &str| text.lines().next().map(str::to_string).ok_or("a line");
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in\n\
         status) cat <<'SIPNAB_FIXTURE'\n{}\nSIPNAB_FIXTURE\n;;\n\
         banned) cat <<'SIPNAB_FIXTURE'\n{}\nSIPNAB_FIXTURE\n;;\n\
         dropped) cat <<'SIPNAB_FIXTURE'\n{}\nSIPNAB_FIXTURE\n;;\n\
         log) cat <<'SIPNAB_FIXTURE'\n{}\nSIPNAB_FIXTURE\n;;\n\
         ban) cat <<'SIPNAB_FIXTURE'\n{}\nSIPNAB_FIXTURE\n;;\n\
         unban) cat <<'SIPNAB_FIXTURE'\n{}\nSIPNAB_FIXTURE\n;;\n\
         *) echo \"unknown subcommand $1\" >&2; exit 2;;\n\
         esac\n",
        include_str!("fixtures/tfps-status-golden.json").trim_end(),
        include_str!("fixtures/tfps-banned-golden.jsonl").trim_end(),
        include_str!("fixtures/tfps-dropped-golden.jsonl").trim_end(),
        include_str!("fixtures/tfps-labels-golden.jsonl").trim_end(),
        one(include_str!("fixtures/tfps-ban-golden.jsonl"))?,
        one(include_str!("fixtures/tfps-unban-golden.jsonl"))?,
    );
    executable::write_executable(&path, &script).map_err(|e| format!("write the fake: {e:?}"))?;
    Ok(dir)
}

/// PB1's whole point: the payload arrives parsed, not as a string to re-parse.
///
/// Asserted against the text block rather than against a literal, because the
/// guarantee is that the two are ONE document. A test comparing
/// `structuredContent` to a hand-written expectation would still pass if the
/// text block drifted away from it.
#[test]
fn a_json_payload_arrives_as_structured_content_matching_its_text_block() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    let call_id = wire.a_call_id()?;

    for (tool, args) in [
        ("capture_status", json!({})),
        ("aggregate_dialogs", json!({"group_by": "state"})),
        ("get_dialog", json!({"call_id": call_id.clone()})),
        ("rtp_stats", json!({"call_id": call_id})),
    ] {
        let reply = wire.call(tool, args, None)?;
        let structured = &reply["result"]["structuredContent"];
        assert!(
            structured.is_object(),
            "{tool} returned no structuredContent: {reply}"
        );
        assert_eq!(
            *structured,
            text_payload(&reply)?,
            "{tool}'s structuredContent and its text block must be one document"
        );
    }
    Ok(())
}

/// A drawn ladder is a document, not an object. Wrapping it in a synthetic key
/// would put a shape in `structuredContent` that the text block does not have.
#[test]
fn a_rendered_document_carries_no_structured_content() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    let call_id = wire.a_call_id()?;
    let reply = wire.call("render_ladder", json!({"call_id": call_id}), None)?;

    assert!(
        reply["result"]["content"][0]["text"].is_string(),
        "render_ladder still returns its ladder as text: {reply}"
    );
    assert!(
        reply["result"]["structuredContent"].is_null(),
        "a rendered ladder has no object to publish: {reply}"
    );
    Ok(())
}

/// No tool answers with a top-level array.
///
/// This test used to pin the opposite: `timeline` DID return a bare array, and
/// this asserted that it therefore carried no `structuredContent`, because the
/// MCP schema types that field as an object. That was a true statement about a
/// defect (VAL16). `timeline` was the last such tool on the surface, so the
/// assertion is inverted rather than deleted -- the shape it described is now
/// one nothing may go back to.
///
/// An array payload has nowhere to put `source_exhausted`, `truncated`, or a
/// cursor. The completeness stamp could only reach `timeline` as a SECOND
/// content block, so a client reading `result.content[0]` alone got rows with
/// no idea how much of the capture they covered.
#[test]
fn no_tool_answers_with_a_top_level_array() -> Result<(), TestError> {
    // The same file root the schema probe needs, for the same reason: this
    // drives the same probe list, and a file tool that refuses returns an
    // error rather than the payload whose shape is under test.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pcap-samples");
    let root = root.display().to_string();
    // The fake, for the reason `fake_tfps_ctl` gives: a probe of `tfps_ban`
    // against `PATH` would be a real ban on a machine with TFPS.
    let fake = fake_tfps_ctl()?;
    let actions = tfps_action_args(&fake)?;
    let mut args: Vec<&str> = actions.iter().map(String::as_str).collect();
    args.extend(["--mcp-file-root", &root, "--mcp-allow-export"]);
    // The spool the schema probe reads, for the same reason as the file root.
    let spool = vcon_spool_args(&fake)?;
    args.extend(spool.iter().map(String::as_str));
    let mut wire = Wire::start_with(&args)?;
    let call_id = wire.a_call_id()?;

    // Driven, not asserted from source: a shape is a property of the wire.
    // The SET comes from the wire too. A probe may name a tool this build does
    // not carry -- `export_vcon` is absent without the `vcon` feature -- and
    // calling it would test the registration, not the shape. Whether a tool
    // SHOULD be registered here is gated in `mcp_capability_agreement_test`.
    let offered: Vec<String> = wire
        .tools()?
        .into_iter()
        .map(|t| t["name"].as_str().unwrap_or_default().to_string())
        .collect();
    let drivable: Vec<(&str, Value)> = schema_probes(&call_id)
        .into_iter()
        .filter(|(t, _)| offered.iter().any(|o| o == t))
        .collect();
    assert!(
        drivable.len() >= 5,
        "only {} tool(s) driven; this gate is checking almost nothing",
        drivable.len()
    );

    for (tool, args) in drivable.into_iter().chain([
        ("timeline", json!({})),
        ("timeline", json!({"bucket_seconds": 3600})),
    ]) {
        if SCHEMA_NOT_DRIVEN.iter().any(|(t, _)| *t == tool) {
            continue;
        }
        before_probe(tool);
        let args = probe_args(&mut wire, args)?;
        let reply = wire.call(tool, args, None)?;
        let payload = text_payload(&reply)?;
        assert!(
            !payload.is_array(),
            "{tool} answers with a top-level array, which can carry no envelope \
             -- no `source_exhausted`, no `truncated`, no cursor. Wrap it in an \
             object, as VAL16 did for timeline: {payload}"
        );
    }
    Ok(())
}

/// `timeline` carries an envelope, and the stamp lands inside it.
///
/// The other half of VAL16: it is not enough that the payload stopped being an
/// array, it has to actually describe itself now.
#[test]
fn timeline_answers_with_a_self_describing_envelope() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    let reply = wire.call("timeline", json!({"bucket_seconds": 60}), None)?;
    let payload = text_payload(&reply)?;

    assert!(
        payload.is_object(),
        "timeline must answer with an object: {payload}"
    );
    for key in ["schema_version", "buckets", "returned", "bucket_seconds"] {
        assert!(
            payload.get(key).is_some(),
            "the envelope is missing {key}: {payload}"
        );
    }
    assert_eq!(
        payload["bucket_seconds"],
        json!(60),
        "the width actually used is echoed, so a row is readable without the \
         request beside it: {payload}"
    );
    assert_eq!(
        payload["returned"].as_u64(),
        payload["buckets"].as_array().map(|a| a.len() as u64),
        "`returned` must agree with the array it counts: {payload}"
    );
    assert!(
        reply["result"]["structuredContent"].is_object(),
        "an object payload publishes structuredContent, which the array form \
         could never carry: {reply}"
    );
    Ok(())
}

/// Every place in a schema a strict client could object to.
///
/// A file-level function rather than one nested in the test, so the fixture
/// below can drive the SAME code the gate runs. A scan asserting an absence
/// and a scan that matches nothing are indistinguishable, and this repository
/// has had to fix that shape more than once.
///
/// # Arguments
///
/// * `node` — the schema being visited.
/// * `at` — where it sits, for a message somebody has to act on.
/// * `optional` — whether this node is a property its parent leaves out of
///   `required`. Only an optional property's nullable union is collapsible.
/// * `out` — findings, appended.
fn nullable_unions(node: &Value, at: &str, optional: bool, out: &mut Vec<String>) {
    let Some(obj) = node.as_object() else {
        return;
    };
    if let Some(types) = obj.get("type").and_then(Value::as_array)
        && optional
        && types.len() == 2
        && types.iter().any(|t| t.as_str() == Some("null"))
    {
        out.push(format!(
            "{at}: type is {types:?}, collapsible to one string"
        ));
    }
    let required: Vec<&str> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (name, child) in props {
            nullable_unions(
                child,
                &format!("{at}.properties.{name}"),
                !required.contains(&name.as_str()),
                out,
            );
        }
    }
    for key in ["$defs", "definitions"] {
        if let Some(map) = obj.get(key).and_then(Value::as_object) {
            for (name, child) in map {
                nullable_unions(child, &format!("{at}.{key}.{name}"), false, out);
            }
        }
    }
    for key in ["oneOf", "anyOf", "allOf", "prefixItems"] {
        if let Some(list) = obj.get(key).and_then(Value::as_array) {
            for (i, child) in list.iter().enumerate() {
                nullable_unions(child, &format!("{at}.{key}[{i}]"), false, out);
            }
        }
    }
    for key in ["items", "additionalProperties"] {
        if let Some(child) = obj.get(key) {
            nullable_unions(child, &format!("{at}.{key}"), false, out);
        }
    }
}

/// No advertised INPUT schema uses a spelling a strict client may refuse.
///
/// The MCP Inspector's `--strict` lint reported 172 findings across 47 tools on
/// 0.5.160, and 169 were one shape: `schemars` renders `Option<T>` as
/// `"type": ["T","null"]`. That is legal JSON Schema and it is also a spelling
/// several MCP clients cannot read — they take `type` as a single string and
/// either drop the constraint or refuse the whole tool, and a refused tool is
/// one the agent simply does not have.
///
/// The rewrite lives in `crate::mcp::schema` and runs once where the router is
/// assembled. This asserts the PROPERTY on the live wire, offline, so the gate
/// does not depend on npx, a network, or a lint whose rule set can change
/// under it.
///
/// **Input schemas only, and that is the whole design.** An output schema
/// describes what sipnab sends, and sipnab writes an explicit `null` for an
/// absent optional field — collapsing there would advertise a schema its own
/// responses violate, which
/// `every_declared_output_schema_matches_the_payload_it_describes` catches
/// immediately. The 83 findings that remain are all on output schemas and are
/// waived for that reason.
#[test]
fn no_input_schema_advertises_a_spelling_a_strict_client_may_refuse() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    let tools = wire.tools()?;
    assert!(
        tools.len() > 40,
        "only {} tool(s) listed; this gate would pass by examining nothing",
        tools.len()
    );

    let mut all: Vec<String> = Vec::new();
    for tool in &tools {
        let name = tool["name"].as_str().unwrap_or("?");
        nullable_unions(
            &tool["inputSchema"],
            &format!("{name}.inputSchema"),
            false,
            &mut all,
        );
    }
    assert!(
        all.is_empty(),
        "{} input schema(s) carry a nullable type union. `schemars` writes one \
         for every `Option<T>`, and `crate::mcp::schema::portable_router` is \
         what collapses them — so this list means the pass stopped running, or \
         a router was assembled without it:\n  {}",
        all.len(),
        all.join("\n  ")
    );
    Ok(())
}

/// The `format` values JSON Schema 2020-12 defines (section 7.3). Anything
/// else is an annotation a validator may reject in strict mode.
const JSON_SCHEMA_FORMATS: &[&str] = &[
    "date-time",
    "date",
    "time",
    "duration",
    "email",
    "idn-email",
    "hostname",
    "idn-hostname",
    "ipv4",
    "ipv6",
    "uri",
    "uri-reference",
    "iri",
    "iri-reference",
    "uuid",
    "uri-template",
    "json-pointer",
    "relative-json-pointer",
    "regex",
];

/// Every `format` in `schema` that JSON Schema does not define, as `path=format`.
fn foreign_formats(schema: &Value, path: &str, out: &mut Vec<String>) {
    match schema {
        Value::Object(map) => {
            if let Some(Value::String(f)) = map.get("format")
                && !JSON_SCHEMA_FORMATS.contains(&f.as_str())
            {
                out.push(format!("{path}={f}"));
            }
            for (k, v) in map {
                foreign_formats(v, &format!("{path}.{k}"), out);
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                foreign_formats(v, &format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}

/// EX4c: no advertised schema, input or output, names a `format` JSON Schema
/// does not define. `schemars` writes `uint32`, `uint64`, `int64`, `double`
/// and the like for Rust number types; the MCP TypeScript SDK's validator
/// warns `unknown format "uint"` on every one, and a strict one refuses the
/// schema. The bounds that carry the meaning (`minimum: 0` for an unsigned
/// type) stay.
#[test]
fn no_schema_advertises_a_format_json_schema_does_not_define() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    let tools = wire.tools()?;
    assert!(
        tools.len() > 40,
        "only {} tool(s) listed; this gate would pass by examining nothing",
        tools.len()
    );
    let mut all: Vec<String> = Vec::new();
    for tool in &tools {
        let name = tool["name"].as_str().unwrap_or("?");
        foreign_formats(
            &tool["inputSchema"],
            &format!("{name}.inputSchema"),
            &mut all,
        );
        foreign_formats(
            &tool["outputSchema"],
            &format!("{name}.outputSchema"),
            &mut all,
        );
    }
    assert!(
        all.is_empty(),
        "{} schema format(s) JSON Schema does not define:\n  {}",
        all.len(),
        all.iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n  ")
    );
    Ok(())
}

/// The format scan finds a foreign format at depth and leaves a defined one.
#[test]
fn the_format_scan_reports_a_foreign_format_and_passes_a_defined_one() -> Result<(), TestError> {
    let planted = json!({
        "type": "object",
        "properties": {
            "n": { "type": "integer", "format": "uint64", "minimum": 0 },
            "at": { "type": "string", "format": "date-time" }
        },
        "$defs": { "Inner": { "type": "number", "format": "double" } }
    });
    let mut found = Vec::new();
    foreign_formats(&planted, "t", &mut found);
    found.sort();
    assert_eq!(found, vec!["t.$defs.Inner=double", "t.properties.n=uint64"]);
    Ok(())
}

/// The scan can actually find something, in every place it recurses.
///
/// Anti-vacuity, and not a formality: the walk crosses five container keys and
/// a wrong key name reports a clean tree forever. One fixture plants a union
/// at each of them, and a sixth that must NOT be reported — a required
/// property, where the union is the only way to send the key empty.
#[test]
fn the_input_schema_scan_finds_a_union_wherever_one_hides() -> Result<(), TestError> {
    let planted = json!({
        "type": "object",
        "required": ["kept"],
        "properties": {
            "top": { "type": ["string", "null"] },
            "kept": { "type": ["string", "null"] }
        },
        "$defs": {
            "Inner": {
                "type": "object",
                "properties": { "buried": { "type": ["integer", "null"] } }
            }
        },
        "oneOf": [
            { "type": "object", "properties": { "branch": { "type": ["number", "null"] } } }
        ],
        "items": {
            "type": "object",
            "properties": { "each": { "type": ["boolean", "null"] } }
        },
        "additionalProperties": {
            "type": "object",
            "properties": { "extra": { "type": ["string", "null"] } }
        }
    });

    let mut found: Vec<String> = Vec::new();
    nullable_unions(&planted, "planted", false, &mut found);
    let where_: Vec<&str> = found
        .iter()
        .map(|f| f.split(':').next().unwrap_or(""))
        .collect();
    for expected in [
        "planted.properties.top",
        "planted.$defs.Inner.properties.buried",
        "planted.oneOf[0].properties.branch",
        "planted.items.properties.each",
        "planted.additionalProperties.properties.extra",
    ] {
        assert!(
            where_.contains(&expected),
            "the walk did not reach {expected}; it found {where_:?}"
        );
    }
    assert!(
        !where_.contains(&"planted.properties.kept"),
        "a REQUIRED nullable property was reported. The union is the only way \
         to send that key empty, and collapsing it would advertise a schema \
         forbidding a value the tool accepts: {where_:?}"
    );
    assert_eq!(found.len(), 5, "one finding per planted union: {found:?}");
    Ok(())
}

/// Every declared `outputSchema` must describe the payload the tool actually
/// returns, and every one must have a case above.
///
/// This is the check that makes a schema a promise instead of decoration: a
/// client is entitled to validate against it, so the server has to.
#[test]
fn every_declared_output_schema_matches_the_payload_it_describes() -> Result<(), TestError> {
    let fake = fake_tfps_ctl()?;
    // A file root, so the file-tool group answers instead of refusing. Without
    // one `find_in_captures` returns invalid_params and the probe would have
    // to be exempted -- which would leave the schema of the tool most in need
    // of a precise one checked by nothing.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pcap-samples");
    let root = root.display().to_string();
    let actions = tfps_action_args(&fake)?;
    let mut args: Vec<&str> = actions.iter().map(String::as_str).collect();
    // Output schemas are off by default; this gate needs them declared.
    args.extend(["--mcp-file-root", &root, "--mcp-output-schemas"]);
    // A vCon export spool holding one refused container and its record, so
    // `vcon_spool_status` answers with the record shape rather than an empty
    // list.
    let spool = vcon_spool_args(&fake)?;
    args.extend(spool.iter().map(String::as_str));
    let mut wire = Wire::start_with(&args)?;
    let call_id = wire.a_call_id()?;
    let probes = schema_probes(&call_id);

    let declared: Vec<(String, Value)> = wire
        .tools()?
        .into_iter()
        .filter(|t| t["outputSchema"].is_object())
        .map(|t| {
            (
                t["name"].as_str().unwrap_or_default().to_string(),
                t["outputSchema"].clone(),
            )
        })
        .collect();
    assert!(
        !declared.is_empty(),
        "no tool declares an outputSchema, so this gate proves nothing"
    );

    for (name, schema) in &declared {
        assert_eq!(
            schema["type"],
            json!("object"),
            "{name}'s outputSchema must have root type object; structuredContent \
             cannot carry anything else"
        );
        if SCHEMA_NOT_DRIVEN.iter().any(|(t, _)| t == name) {
            continue;
        }
        let Some((_, args)) = probes.iter().find(|(t, _)| t == name) else {
            return Err(format!(
                "{name} declares an outputSchema but has no case in schema_probes, \
                 so nothing checks that its payload conforms"
            )
            .into());
        };

        let validator = jsonschema::validator_for(schema)
            .map_err(|e| format!("{name}'s outputSchema does not compile: {e}"))?;
        before_probe(name);
        let args = probe_args(&mut wire, args.clone())?;
        let reply = wire.call(name, args, None)?;
        let structured = &reply["result"]["structuredContent"];
        assert!(
            structured.is_object(),
            "{name} declares an outputSchema but returned no structuredContent: {reply}"
        );
        if let Err(e) = validator.validate(structured) {
            return Err(format!(
                "{name}'s payload does not match its own outputSchema: {e}\n{structured:#}"
            )
            .into());
        }
    }
    Ok(())
}

/// Core-bundle tools that do not declare an output schema yet, each with the
/// reason. Every other `core` tool must declare one.
///
/// The list may only shrink: a tool added to `core` without a schema fails
/// [`every_core_tool_declares_an_output_schema_or_is_deferred`] until it has
/// one or an entry here says why it cannot.
const CORE_SCHEMA_DEFERRED: &[(&str, &str)] = &[
    (
        "get_dialog",
        "its page shape (cursor type and shared page fields) is being changed \
         in a separate change; a schema declared now would describe the shape \
         that change replaces",
    ),
    (
        "get_capture_report",
        "its `markdown` and `text` formats answer with a document, not an \
         object, so there is no structuredContent for a schema to describe, \
         and MCP requires structuredContent from a tool that declares one",
    ),
    (
        "rtp_stats",
        "it answers two shapes (one call, or a capture-wide page), and each \
         stream is built as untyped JSON by `stream_json`; a schema needs a \
         typed stream model first",
    ),
];

/// Every `core` tool declares an output schema, or is deferred with a reason.
#[test]
fn every_core_tool_declares_an_output_schema_or_is_deferred() -> Result<(), TestError> {
    let mut wire = Wire::start_with(&["--mcp-tools", "core", "--mcp-output-schemas"])?;
    let tools = wire.tools()?;
    assert!(tools.len() >= 9, "only {} core tools listed", tools.len());
    let mut missing = Vec::new();
    for tool in &tools {
        let name = tool["name"].as_str().unwrap_or_default();
        let deferred = CORE_SCHEMA_DEFERRED.iter().any(|(t, _)| *t == name);
        let declared = tool["outputSchema"].is_object();
        if !declared && !deferred {
            missing.push(name.to_string());
        }
        assert!(
            !(declared && deferred),
            "{name} declares an output schema and is still listed in \
             CORE_SCHEMA_DEFERRED; remove the entry"
        );
    }
    assert!(
        missing.is_empty(),
        "core tools with no output schema and no deferral reason: {missing:?}"
    );
    Ok(())
}

/// `signaling` tools that declare an output schema. Each was a typed response
/// already, so its schema is derived from the type that builds the payload.
const SIGNALING_DECLARED: &[&str] = &[
    "await_condition",
    "find_correlated",
    "get_call_tree",
    "group_dialogs",
    "tail_dialogs",
    "timeline",
    "validate_filter",
];

/// Every tool in [`SIGNALING_DECLARED`] declares an output schema.
#[test]
fn the_typed_signaling_tools_declare_output_schemas() -> Result<(), TestError> {
    let mut wire = Wire::start_with(&[
        "--mcp-tools",
        "signaling,capture_status",
        "--mcp-output-schemas",
    ])?;
    let declared: Vec<String> = wire
        .tools()?
        .into_iter()
        .filter(|t| t["outputSchema"].is_object())
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    let missing: Vec<&&str> = SIGNALING_DECLARED
        .iter()
        .filter(|t| !declared.iter().any(|d| d == **t))
        .collect();
    assert!(missing.is_empty(), "no output schema on {missing:?}");
    Ok(())
}

/// A `list_dialogs` page projected with `fields` still matches the declared
/// schema. `fields` drops every row key except `call_id` and the ones named,
/// so the schema must not require the others.
#[test]
fn a_projected_dialog_page_matches_its_output_schema() -> Result<(), TestError> {
    let mut wire = Wire::start_with(&["--mcp-output-schemas"])?;
    for tool in ["list_dialogs", "find_problems", "tail_dialogs"] {
        let schema = wire
            .tools()?
            .into_iter()
            .find(|t| t["name"] == json!(tool))
            .map(|t| t["outputSchema"].clone())
            .ok_or_else(|| format!("{tool} is listed"))?;
        let validator = jsonschema::validator_for(&schema)
            .map_err(|e| format!("{tool}'s outputSchema does not compile: {e}"))?;
        let args = if tool == "find_problems" {
            json!({"kinds": ["problems", "slow-setup", "short-calls"], "fields": ["state"]})
        } else {
            json!({"fields": ["state"]})
        };
        let reply = wire.call(tool, args, None)?;
        let structured = &reply["result"]["structuredContent"];
        let rows = structured["dialogs"]
            .as_array()
            .ok_or_else(|| format!("{tool}: no dialogs in {reply}"))?;
        if tool == "list_dialogs" {
            assert!(
                !rows.is_empty(),
                "the projection must be exercised: {reply}"
            );
        }
        for row in rows {
            let keys: Vec<&String> = row
                .as_object()
                .map(|o| o.keys().collect())
                .unwrap_or_default();
            assert!(keys.len() <= 2, "{tool}: the row was not projected: {row}");
        }
        if let Err(e) = validator.validate(structured) {
            return Err(format!("{tool}'s projected page breaks its own schema: {e}").into());
        }
    }
    Ok(())
}

/// PB5: a caller that sent a `progressToken` is told how far through the wait
/// it is, rather than watching a request that could equally be a hung server.
#[test]
fn capture_health_reports_progress_when_the_caller_asks() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    // Three seconds so more than one tick fits inside the window; a
    // one-second window could legitimately report once.
    let reply = wire.call(
        "capture_health",
        json!({"sample_seconds": 3}),
        Some("probe-token"),
    )?;
    // Asserted on `isError` rather than on `structuredContent`: this test is
    // about PB5, and borrowing PB1's field would make it fail for PB1's reasons.
    assert_eq!(
        reply["result"]["isError"],
        json!(false),
        "the tool must still answer: {reply}"
    );

    let reports = wire.progress_reports();
    assert!(
        reports.len() >= 2,
        "a three-second window must report more than once; got {}: {:?}",
        reports.len(),
        reports
    );
    for report in &reports {
        assert_eq!(
            report["progressToken"],
            json!("probe-token"),
            "every report is keyed to the caller's own token: {report}"
        );
        assert_eq!(
            report["total"],
            json!(3.0),
            "the window is the total a report is measured against: {report}"
        );
    }
    let values: Vec<f64> = reports
        .iter()
        .map(|r| r["progress"].as_f64().unwrap_or(f64::NAN))
        .collect();
    assert!(
        values.windows(2).all(|w| w[1] >= w[0]),
        "MCP requires progress to rise across a request's reports; got {values:?}"
    );
    assert!(
        values.iter().all(|v| *v <= 3.0),
        "no report may claim more elapsed than the window holds; got {values:?}"
    );
    Ok(())
}

/// The other direction, which is the one the spec states as a MUST NOT: a
/// request with no `progressToken` earns no notifications.
#[test]
fn capture_health_sends_no_progress_when_the_caller_did_not_ask() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    let reply = wire.call("capture_health", json!({"sample_seconds": 3}), None)?;
    // Asserted on `isError` rather than on `structuredContent`: this test is
    // about PB5, and borrowing PB1's field would make it fail for PB1's reasons.
    assert_eq!(
        reply["result"]["isError"],
        json!(false),
        "the tool must still answer: {reply}"
    );

    assert!(
        wire.progress_reports().is_empty(),
        "a request that carried no progressToken must earn no progress \
         notifications; got {:?}",
        wire.progress_reports()
    );
    Ok(())
}

/// Every excuse names a registered tool and gives a reason.
///
/// Without this an entry could outlive the tool it excuses, and a list naming
/// something deleted asserts nothing while looking like it asserts something.
#[test]
fn every_schema_excuse_is_registered_and_reasoned() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    let registered: Vec<String> = wire
        .tools()?
        .into_iter()
        .filter_map(|t| t["name"].as_str().map(str::to_owned))
        .collect();
    assert!(
        !SCHEMA_NOT_DRIVEN.is_empty(),
        "the excuse list is empty, so the gate below proves nothing"
    );
    for (tool, reason) in SCHEMA_NOT_DRIVEN {
        assert!(
            registered.iter().any(|r| r == tool),
            "{tool} is excused from schema probing and is not a registered tool"
        );
        assert!(
            reason.len() > 60,
            "{tool}'s excuse must say WHY, not merely that it is excused"
        );
    }
    Ok(())
}

/// Every excused tool really is undrivable here, and refuses for the stated
/// reason rather than answering.
///
/// This is the half that keeps each excuse honest. If one of these transmit
/// tools ever starts answering on a stock server, that is a hole in the opt-in
/// -- a tool that transmits would be reachable without `--mcp-allow-relay-query`,
/// without a configured relay, and on a run reading a FILE. The excuse and the
/// security property rest on the same fact, so one test covers both, and it
/// loops over the whole excuse list so a new excuse cannot ship unproven.
#[test]
fn every_excused_tool_refuses_on_a_stock_server() -> Result<(), TestError> {
    // Enough arguments to clear parameter deserialization, so the refusal is the
    // access gate's own and not a missing-field error: relay_compare requires a
    // call_id, the others take none.
    let probe_args = |tool: &str| match tool {
        "relay_compare" => json!({ "call_id": "probe@stock" }),
        _ => json!({}),
    };
    let mut wire = Wire::start()?;
    for (tool, _reason) in SCHEMA_NOT_DRIVEN {
        let reply = wire.call(tool, probe_args(tool), None)?;
        assert!(
            reply["result"].is_null(),
            "{tool} answered on a server with no relay configured, no opt-in, \
             and a file source. A tool that transmits must not be reachable \
             there: {reply}"
        );
        let message = reply["error"]["message"].as_str().unwrap_or_default();
        for required in [
            "--mcp-allow-relay-query",
            "--rtpengine-control",
            "live",
            "transmit permit",
        ] {
            assert!(
                message.contains(required),
                "{tool}'s refusal must name {required} so an operator knows which \
                 of the three requirements is missing: {message}"
            );
        }
    }
    Ok(())
}

include!("support/child_lifetime.rs");

/// Arguments for the tools [`schema_probes`] does not drive, or drives with
/// arguments that give a short answer, chosen so each answer is as long as the
/// loaded captures can make it.
fn long_answer_probes(call_id: &str) -> Vec<(&'static str, Value)> {
    let one_call = || json!({"call_id": call_id});
    vec![
        ("aggregate_dialogs", json!({"group_by": "from.user"})),
        ("group_dialogs", json!({"by": "from.user"})),
        ("timeline", json!({"bucket_seconds": 10})),
        ("export_vcon", json!({"filter": "response_code >= 100"})),
        ("search_messages", json!({"query": "SIP"})),
        ("search_by_time", json!({"start": "1990-01-01T00:00:00Z"})),
        ("list_captures", json!({})),
        ("rtp_stats", json!({})),
        ("top_talkers", json!({"by": "ip"})),
        ("describe_endpoint", json!({"ip": "127.0.0.1"})),
        ("security_findings", json!({})),
        ("runtime_stats", json!({})),
        ("get_capture_report", json!({})),
        (
            "compare_captures",
            json!({"a": "sipp-branch-scenario.pcapng", "b": "sip-rtp-g711.pcap"}),
        ),
        ("find_in_captures", json!({"filter": "method == 'INVITE'"})),
        ("get_dialog", one_call()),
        ("get_dialog_report", one_call()),
        ("get_sdp_timeline", one_call()),
        ("lint_dialog", one_call()),
        ("media_diagnostics", one_call()),
        ("render_ladder", one_call()),
        ("check_codec_negotiation", one_call()),
        ("diagnose_registration", one_call()),
        ("generate_wireshark_filter", one_call()),
        ("siprec_metadata", one_call()),
        ("explain_response_code", json!({"code": 486})),
    ]
}

/// Rows that a ceiling of their own bounds, by tool and JSON pointer.
const ROWS_BOUNDED_ELSEWHERE: &[(&str, &str, &str)] = &[(
    "find_in_captures",
    "/sweep/matches",
    "one row per file read, and --mcp-sweep-max-files bounds the files",
)];

/// Tools with no probe here, each with why its answer cannot outgrow the
/// ceilings.
const ANSWER_NOT_MADE_OF_ROWS: &[(&str, &str)] = &[
    (
        "compare_dialogs",
        "two named dialogs, one set of differences",
    ),
    ("get_message", "one message, cut at --mcp-max-body-bytes"),
    ("decode_evidence", "one frame"),
    (
        "show_evidence",
        "the frames the caller names, cut at max_bytes",
    ),
    ("explain_rule", "one rule of the catalog"),
    ("validate_message", "the message the caller gives"),
    (
        "evaluate_expectations",
        "one verdict per rule the caller gives",
    ),
    ("generate_repro", "one dialog as a scenario"),
    ("generate_fail2ban_rule", "one finding as a rule"),
    (
        "build_evidence_package",
        "writes files and answers with their names",
    ),
    ("export_capture", "writes a file and answers with its name"),
    ("export_audio", "one dialog, under the inline media ceiling"),
    (
        "open_capture",
        "replaces the capture; answers with its status",
    ),
    ("stop_capture", "ends the capture; answers with its status"),
    (
        "shutdown_server",
        "ends the server; answers with its status",
    ),
    (
        "start_tls_capture",
        "starts a probe; answers with its status",
    ),
    ("stop_tls_capture", "stops a probe; answers with its status"),
    ("query_relay", "the relay's answer about one call"),
    ("relay_stats", "the relay's own counters"),
    ("relay_compare", "one call's counters, twice"),
    (
        "fleet_traffic",
        "the center's page, under the center's limits",
    ),
    (
        "fleet_alerts",
        "the center's page, under the center's limits",
    ),
];

/// Every array of objects under `value` longer than `cap`, as its JSON
/// pointer and its length.
fn rows_over(value: &Value, at: &str, cap: usize, over: &mut Vec<(String, usize)>) {
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                rows_over(inner, &format!("{at}/{key}"), cap, over);
            }
        }
        Value::Array(rows) => {
            if rows.len() > cap && rows.iter().any(Value::is_object) {
                over.push((at.to_string(), rows.len()));
            }
            for (index, inner) in rows.iter().enumerate() {
                rows_over(inner, &format!("{at}/{index}"), cap, over);
            }
        }
        _ => {}
    }
}

/// The operator's two ceilings bound every tool, not the ones whose authors
/// thought of them. `timeline` took neither: a 610-byte capture with two calls
/// thirty years apart answered 14.2 MB under a ceiling of 64 KiB.
///
/// A tool added tomorrow fails here until it has a probe or a stated reason.
#[test]
fn the_operators_ceilings_bound_every_tool() -> Result<(), TestError> {
    const ROWS: usize = 10;
    const BYTES: usize = 65_536;
    let fake = fake_tfps_ctl()?;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pcap-samples");
    let root = root.display().to_string();
    let many = format!("{root}/sipp-branch-scenario.pcapng");
    let (rows, bytes) = (ROWS.to_string(), BYTES.to_string());
    let mut args: Vec<String> = tfps_action_args(&fake)?;
    args.extend(vcon_spool_args(&fake)?);
    args.extend(
        [
            "-I",
            &many,
            "--mcp-file-root",
            &root,
            "--mcp-max-rows",
            &rows,
            "--mcp-max-response-bytes",
            &bytes,
            "--mcp-rate-limit-per-peer",
            "0",
        ]
        .map(str::to_string),
    );
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut wire = Wire::start_with(&args)?;
    let call_id = wire.a_call_id()?;
    let mut probes = long_answer_probes(&call_id);
    probes.extend(schema_probes(&call_id));

    let mut unbounded = Vec::new();
    for tool in wire.tools()? {
        let name = tool["name"].as_str().unwrap_or_default().to_string();
        let Some((_, args)) = probes.iter().find(|(t, _)| *t == name) else {
            assert!(
                ANSWER_NOT_MADE_OF_ROWS.iter().any(|(t, _)| *t == name),
                "{name} has neither a probe nor a reason why its answer cannot \
                 outgrow --mcp-max-rows and --mcp-max-response-bytes"
            );
            continue;
        };
        before_probe(&name);
        let args = probe_args(&mut wire, args.clone())?;
        let reply = wire.call(&name, args, None)?;
        let content = reply["result"]["content"].as_array().ok_or_else(|| {
            format!("{name} was refused, so nothing here bounds its answer: {reply}")
        })?;
        let size: usize = content
            .iter()
            .filter_map(|block| block["text"].as_str())
            .map(str::len)
            .sum();
        if size > BYTES {
            unbounded.push(format!("{name}: {size} bytes"));
        }
        // A drawing or a report in prose holds no rows.
        let Ok(payload) = text_payload(&reply) else {
            continue;
        };
        let mut over = Vec::new();
        rows_over(&payload, "", ROWS, &mut over);
        unbounded.extend(
            over.into_iter()
                .filter(|(at, _)| {
                    !ROWS_BOUNDED_ELSEWHERE
                        .iter()
                        .any(|(t, pointer, _)| *t == name && pointer == at)
                })
                .map(|(at, len)| format!("{name}: {len} rows in {at}")),
        );
    }
    assert!(
        unbounded.is_empty(),
        "past --mcp-max-rows {ROWS} or --mcp-max-response-bytes {BYTES}:\n{}",
        unbounded.join("\n")
    );
    Ok(())
}

/// A page cut short says so and resumes: following `next_cursor` gives every
/// row once, for the two listings that had no page before.
#[test]
fn a_bounded_listing_resumes_where_it_stopped() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pcap-samples");
    let root = root.display().to_string();
    let many = format!("{root}/sipp-branch-scenario.pcapng");
    let mut wire =
        Wire::start_with(&["-I", &many, "--mcp-file-root", &root, "--mcp-allow-export"])?;
    for (tool, rows_key, id, total, args) in [
        (
            "timeline",
            "buckets",
            "start",
            "total_buckets",
            json!({"bucket_seconds": 60, "limit": 1000}),
        ),
        (
            "list_captures",
            "captures",
            "filename",
            "total",
            json!({"max_response_bytes": 1500}),
        ),
    ] {
        let mut args = args;
        let mut seen: Vec<String> = Vec::new();
        let mut pages = 0;
        loop {
            let page = text_payload(&wire.call(tool, args.clone(), None)?)?;
            pages += 1;
            let rows = page[rows_key].as_array().ok_or("rows")?;
            assert_eq!(page["returned"], rows.len(), "{tool}: {page}");
            seen.extend(
                rows.iter()
                    .filter_map(|r| r[id].as_str().map(str::to_string)),
            );
            if page["truncated"] != true {
                assert!(page["next_cursor"].is_null(), "{tool}: {page}");
                assert_eq!(page[total], seen.len(), "{tool}: every row, once");
                break;
            }
            args["cursor"] = page["next_cursor"].clone();
            assert!(pages < 100, "{tool} never ends");
        }
        assert!(pages > 1, "{tool}: the premise, more than one page");
        let mut once = seen.clone();
        once.sort();
        once.dedup();
        assert_eq!(once.len(), seen.len(), "{tool}: no row twice");
    }
    Ok(())
}

/// An empty `kinds` reads as an omitted one, as the reference says: a client
/// with a list to fill sends `[]` when nothing was picked, and was told there
/// were no problems.
#[test]
fn find_problems_reads_an_empty_kinds_as_omitted() -> Result<(), TestError> {
    let mut wire = Wire::start_with(&["-I", "tests/pcap-samples/sip-problem-call.pcap"])?;
    let mut matched = |args: Value| -> Result<Value, TestError> {
        Ok(text_payload(&wire.call("find_problems", args, None)?)?["total_matched"].clone())
    };
    let omitted = matched(json!({}))?;
    assert!(
        omitted.as_u64() > Some(0),
        "the capture has problems: {omitted}"
    );
    assert_eq!(
        matched(json!({"kinds": []}))?,
        omitted,
        "an empty list is an omitted one"
    );
    Ok(())
}

/// An argument a tool does not take is refused by name, with the ones it does
/// take. Dropped, a mistyped `filter` answered about the whole capture. A tool
/// without parameters has nothing to mistype, and takes a client's placeholder.
#[test]
fn an_unknown_argument_is_refused_by_name() -> Result<(), TestError> {
    let mut wire = Wire::start()?;
    let refused = wire.call("list_dialogs", json!({"fltr": "state == 'Failed'"}), None)?;
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    assert_eq!(refused["error"]["data"]["param"], "fltr", "{refused}");
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("unknown argument 'fltr'") && message.contains("filter"),
        "{message}"
    );
    let answered = wire.call("capture_status", json!({"random_string": "x"}), None)?;
    assert!(answered["error"].is_null(), "{answered}");
    Ok(())
}
