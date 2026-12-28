// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Companion-server wiring that `app_servers_test` does not reach: a metrics
//! credential that cannot be resolved, the REST relay routes on a run that
//! names a relay, and the MCP builder toggles reaching a real server.
//!
//! # Why the binary-driven cases stop their child with SIGTERM
//!
//! A process killed by SIGKILL never writes its coverage profile. SIGTERM is
//! the signal sipnab handles (`signals::install_handlers`): the keep-alive loop
//! sees the shutdown flag, the run exits through its ordinary path, and the
//! exit status itself becomes something to assert. The stopping is the shared
//! `terminate` rule in `support/teardown.rs`, which every spawn harness uses.

#![cfg(feature = "full")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use sipnab::app::servers::{self, Selection};
use sipnab::cli::Cli;
use sipnab::rtp::stream_store::StreamStore;
use sipnab::security::AlertEngine;
use sipnab::sip::dialog_store::DialogStore;

include!("support/timeout.rs");
include!("support/teardown.rs");
include!("support/drain.rs");
#[path = "support/pcap_build.rs"]
mod pcap_build;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// A selection that asks for the metrics server alone, with every ceiling at
/// its shipped default.
fn metrics_only() -> Selection {
    Selection {
        evidence_ring: None,
        second_read: Default::default(),
        mcp_tools: sipnab::mcp_profile::ToolSelection::Full,
        mcp_output_schemas: false,
        api_allowed_hosts: Vec::new(),
        metrics_allowed_hosts: Vec::new(),
        api_console: false,
        plain_http: sipnab::plain_http::PlainHttpListeners {
            metrics: sipnab::plain_http::PlainHttp {
                on_loopback: true,
                on_network: false,
            },
            ..Default::default()
        },
        hep_listening: false,
        live_source: "eth0".to_string(),
        api_tls: (None, None),
        mcp_tls: (None, None),
        metrics_tls: (None, None),
        api_client_auth: Default::default(),
        mcp_client_auth: Default::default(),
        mcp_row_cap: Cli::DEFAULT_MCP_MAX_ROWS as usize,
        mcp_body_cap: Cli::DEFAULT_MCP_MAX_BODY_BYTES as usize,
        mcp_response_cap: Cli::DEFAULT_MCP_MAX_RESPONSE_BYTES as usize,
        mcp_wait_seconds: Cli::DEFAULT_MCP_MAX_WAIT_SECONDS,
        mcp_sweep: sipnab::cli::McpSweepLimits::default(),
        mcp_sweep_jobs: sipnab::cli::McpSweepJobLimits::default(),
        api_row_cap: Cli::DEFAULT_API_MAX_ROWS as usize,
        api_rate_limit_per_peer: Cli::DEFAULT_API_RATE_LIMIT_PER_PEER,
        max_tracked_peers: Cli::DEFAULT_MAX_TRACKED_PEERS,
        metrics_max_conn: Cli::DEFAULT_METRICS_MAX_CONN,
        tfps: Default::default(),
        actions: Default::default(),
        mcp_max_findings: Cli::DEFAULT_MCP_MAX_FINDINGS,
        api: false,
        mcp: false,
        metrics: true,
        armed_detections: Vec::new(),
        scanner_response: Default::default(),
        pipeline_options: Default::default(),
        vcon_spools: Vec::new(),
        #[cfg(feature = "api")]
        fleet_member: None,
        #[cfg(feature = "api")]
        fleet_center: None,
        vcon_fetch: Default::default(),
        live_audio: Vec::new(),
        alias_thresholds: Default::default(),
        relay_engines: None,
        persists_content: false,
    }
}

/// Start the servers `cli` configures, metrics only, and return the error
/// text when startup is refused.
fn start_metrics(cli: &Cli) -> Result<bool, String> {
    let ds = Arc::new(RwLock::new(DialogStore::new(16, false)));
    let ss = Arc::new(RwLock::new(StreamStore::new(16)));
    let alerts = Arc::new(RwLock::new(AlertEngine::new(Vec::new(), None)));
    servers::start_servers(cli, &ds, &ss, Some(&alerts), metrics_only(), None, None)
        .map(|handles| handles.is_some())
        .map_err(|e| format!("{e:#}"))
}

// ── A metrics credential that cannot be resolved ──────────────────────────

/// An unreadable `--metrics-auth-file` is a startup error, not a scrape
/// endpoint served without the authentication the operator asked for.
///
/// `resolve_file_or_inline_secret` refuses an unreadable file precisely "so a
/// mis-set secret fails loudly instead of silently disabling authentication",
/// and `--api` / `--mcp` both exit 2 on an unreadable key file. The metrics arm
/// logged the refusal and started anyway with no credential at all, so on a
/// loopback bind the endpoint came up open and the run exited 0.
#[test]
fn an_unreadable_metrics_auth_file_is_a_startup_error_not_an_open_endpoint() -> Result<(), TestError>
{
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("metrics.cred");
    let mut cli = Cli::parse_from_args(["sipnab"]);
    cli.listener_args.metrics = Some("127.0.0.1:0".into());
    cli.listener_args.metrics_auth_file = Some(missing.clone());

    let err = start_metrics(&cli)
        .err()
        .ok_or("an unreadable credential file must refuse startup")?;
    assert!(
        err.contains("--metrics-auth-file") && err.contains(&missing.display().to_string()),
        "the refusal must name the flag and the file: {err}"
    );
    Ok(())
}

/// An empty credential file is refused the same way: an empty secret is not a
/// secret, and serving with none is the failure being refused.
#[test]
fn an_empty_metrics_auth_file_is_a_startup_error() -> Result<(), TestError> {
    let file = tempfile::NamedTempFile::new()?;
    let mut cli = Cli::parse_from_args(["sipnab"]);
    cli.listener_args.metrics = Some("127.0.0.1:0".into());
    cli.listener_args.metrics_auth_file = Some(file.path().to_path_buf());

    let err = start_metrics(&cli)
        .err()
        .ok_or("an empty credential file must refuse startup")?;
    assert!(err.contains("file is empty"), "{err}");
    Ok(())
}

/// The anti-vacuity partner: a readable credential still starts the server,
/// so the refusals above are about the credential and not about `--metrics`.
#[test]
fn a_readable_metrics_auth_file_still_starts_the_server() -> Result<(), TestError> {
    let mut file = tempfile::NamedTempFile::new()?;
    writeln!(file, "scraper:s3cret")?;
    let mut cli = Cli::parse_from_args(["sipnab"]);
    cli.listener_args.metrics = Some("127.0.0.1:0".into());
    cli.listener_args.metrics_auth_file = Some(file.path().to_path_buf());

    assert_eq!(
        start_metrics(&cli),
        Ok(false),
        "metrics runs on its own thread; no async server was selected"
    );
    Ok(())
}

// ── Binary-driven: REST relay routes and MCP toggles ──────────────────────

/// The capture every binary-driven case reads.
const CAPTURE: &str = "tests/fixtures/sip_call.pcap";

/// A `sipnab` child whose stderr is drained into a channel of lines.
struct Spawned {
    child: Child,
    stderr: mpsc::Receiver<String>,
    /// Every stderr line read so far, for failure messages.
    seen: Vec<String>,
}

impl Spawned {
    /// Spawn the binary with `args`, a private config directory, and stdio as
    /// given. `HOME` and `XDG_CONFIG_HOME` point into `home`, so no user
    /// configuration is read.
    fn start(
        args: &[&str],
        home: &std::path::Path,
        stdin: Stdio,
        stdout: Stdio,
    ) -> Result<Self, TestError> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(args)
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home)
            .env_remove("SIPNAB_CONFIG")
            .env("SIPNAB_LOG", "info")
            .env("NO_COLOR", "1")
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::piped())
            .tied_to_test()
            .spawn()?;
        let err = child.stderr.take().ok_or("piped stderr")?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            stderr: rx,
            seen: Vec::new(),
        })
    }

    /// Wait for a stderr line containing `needle` and return the text after it.
    ///
    /// Lines already read count too: the server's threads log in no fixed
    /// order, so the line asked for second may have arrived while waiting for
    /// the first.
    fn after(&mut self, needle: &str, wait: Duration) -> Option<String> {
        if let Some(hit) = self
            .seen
            .iter()
            .find_map(|line| line.split(needle).nth(1).map(|s| s.trim().to_string()))
        {
            return Some(hit);
        }
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Ok(line) = self.stderr.recv_timeout(Duration::from_millis(100)) {
                let hit = line.split(needle).nth(1).map(|s| s.trim().to_string());
                self.seen.push(line);
                if hit.is_some() {
                    return hit;
                }
            }
        }
        None
    }

    /// Send SIGTERM and wait for the exit code, SIGKILLing only on a hang.
    fn terminate(mut self) -> (Option<i32>, String) {
        let code = terminate(&mut self.child)
            .ok()
            .and_then(|status| status.code());
        self.seen
            .extend(drain_closed(&self.stderr, test_timeout(10)));
        (code, self.seen.join("\n"))
    }
}

/// `after` finds a line whichever order the server's threads logged it in.
///
/// The keep-alive loop logs "API server active" and the API thread logs "REST
/// API listening on", and nothing orders the two. On a macOS CI runner the
/// keep-alive line came first, so a wait that read only lines arriving after
/// the listening line never saw it and timed out after 30 s. This feeds the
/// two lines in that order and asks for them in the other.
#[test]
fn after_finds_a_line_that_arrived_before_the_one_waited_on_first() -> Result<(), TestError> {
    let child = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .tied_to_test()
        .spawn()?;
    let (tx, rx) = mpsc::channel();
    tx.send("INFO sipnab::app::batch: API server active".to_string())?;
    tx.send("INFO sipnab::output::api: REST API listening on 127.0.0.1:49650".to_string())?;
    let mut run = Spawned {
        child,
        stderr: rx,
        seen: Vec::new(),
    };

    assert_eq!(
        run.after("REST API listening on ", Duration::from_secs(5))
            .as_deref(),
        Some("127.0.0.1:49650")
    );
    assert!(
        run.after("API server active", Duration::from_millis(300))
            .is_some(),
        "a line read while waiting for another is still found"
    );
    Ok(())
}

/// A test that fails before `terminate` still reaps its child, so a red run
/// leaves no server behind. A child already reaped is past `try_wait`.
impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = terminate(&mut self.child);
    }
}

/// One HTTP/1.1 GET with a bearer token; returns the status and body.
fn http_get(addr: &str, path: &str, bearer: &str) -> Result<(u16, String), TestError> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer}\r\n\
         Connection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();
    Ok((status, body))
}

/// A relay named on a file-backed run is `not_permitted` over REST, and the
/// run still exits cleanly on SIGTERM.
///
/// The address is what `--rtpengine-control` names; the permit is what a live
/// source grants. A file run names the relay but holds no permit, so the
/// answer is the refusal that sends the operator to a live capture -- not the
/// `not_configured` a run that named nothing gets. Nothing is transmitted: the
/// route refuses before any relay is asked.
#[test]
fn a_named_relay_on_a_file_run_answers_not_permitted_over_rest() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let mut run = Spawned::start(
        &[
            "-N",
            "-I",
            CAPTURE,
            "--api",
            "127.0.0.1:0",
            "--api-plain-http",
            "--api-key",
            "k",
            "--rtpengine-control",
            "127.0.0.1:9",
            "--api-allow-relay-query",
        ],
        home.path(),
        Stdio::null(),
        Stdio::null(),
    )?;
    let addr = run
        .after("REST API listening on ", Duration::from_secs(30))
        .ok_or_else(|| format!("no listening line:\n{}", run.seen.join("\n")))?;
    // The keep-alive loop is where SIGTERM is honored; wait until the capture
    // has drained into it, so the shutdown exercises the whole run.
    assert!(
        run.after("API server active", Duration::from_secs(30))
            .is_some(),
        "the run must reach its keep-alive loop:\n{}",
        run.seen.join("\n")
    );

    let (status, body) = http_get(&addr, "/v1/relay/stats", "k")?;
    assert_eq!(status, 200, "a refusal is content, not a 4xx: {body}");
    let v: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(
        v["outcome"], "not_permitted",
        "a relay named on a file run is not_permitted, never not_configured: {body}"
    );

    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "SIGTERM ends a served run cleanly:\n{log}");
    Ok(())
}

/// Write one JSON-RPC message to the server's stdin.
fn send(stdin: &mut std::process::ChildStdin, msg: &serde_json::Value) -> Result<(), TestError> {
    writeln!(stdin, "{msg}")?;
    stdin.flush()?;
    Ok(())
}

/// Read JSON-RPC lines until the reply to `id` arrives.
fn reply(reader: &mut BufReader<std::process::ChildStdout>, id: i64) -> serde_json::Value {
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap_or(0) > 0,
            "sipnab closed stdout while waiting for reply {id}"
        );
        if let Ok(msg) = serde_json::from_str::<serde_json::Value>(line.trim())
            && msg["id"] == serde_json::json!(id)
        {
            return msg;
        }
    }
}

/// `--mcp-allow-save-findings` reaches the server the batch path builds, and
/// closing stdin ends the run with exit 0.
///
/// The same session also carries `--mcp-allow-tls-capture`, so that toggle's
/// arm of the builder runs on a real process too; the write is the one whose
/// effect a client can read back.
#[test]
fn the_mcp_toggles_reach_the_server_and_closing_stdin_ends_the_run() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let mut run = Spawned::start(
        &[
            "--mcp",
            "-N",
            "-I",
            CAPTURE,
            "--quiet",
            "--mcp-allow-save-findings",
            "--mcp-allow-tls-capture",
        ],
        home.path(),
        Stdio::piped(),
        Stdio::piped(),
    )?;
    let mut stdin = run.child.stdin.take().ok_or("stdin")?;
    let mut reader = BufReader::new(run.child.stdout.take().ok_or("stdout")?);
    send(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "1"}}
        }),
    )?;
    let _ = reply(&mut reader, 1);
    send(
        &mut stdin,
        &serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )?;
    send(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "save_findings",
                       "arguments": {"summary": "wiring check"}}
        }),
    )?;
    let saved = reply(&mut reader, 2);
    let text = saved["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("save_findings must be accepted: {saved}"))?;
    let v: serde_json::Value = serde_json::from_str(text)?;
    assert_eq!(v["recorded_total"], 1, "the flag armed the write: {v}");

    // The stdio client owns the lifetime: closing its end is how it leaves.
    drop(stdin);
    let deadline = Instant::now() + Duration::from_secs(30);
    let code = loop {
        if let Ok(Some(status)) = run.child.try_wait() {
            break status.code();
        }
        assert!(
            Instant::now() < deadline,
            "closing stdin must end an MCP stdio run"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(code, Some(0), "a client that leaves is a clean exit");
    Ok(())
}

// ── The run's pipeline options reach the servers' capture-file readers ────

/// A file root holding `hep.pcap`, a HEP copy of one call on loopback, and
/// `plain.pcap`, the capture every binary-driven case reads.
fn hep_file_root() -> Result<tempfile::TempDir, TestError> {
    let root = tempfile::tempdir()?;
    pcap_build::write_pcap(
        &root.path().join("hep.pcap"),
        &pcap_build::hep_call_frames("wiring-hep@example.com"),
    )?;
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(CAPTURE),
        root.path().join("plain.pcap"),
    )?;
    Ok(root)
}

/// `-E` on the command line reaches `GET /v1/captures/compare` through
/// `start_servers`: with it the HEP copy holds the call, without it no SIP.
#[test]
fn the_runs_hep_parse_reaches_the_rest_compare_route() -> Result<(), TestError> {
    let root = hep_file_root()?;
    let root_arg = root.path().to_str().ok_or("root is not UTF-8")?;
    for (flag, dialogs) in [(Some("-E"), 1), (None, 0)] {
        let home = tempfile::tempdir()?;
        let mut args = vec![
            "-N",
            "-I",
            CAPTURE,
            "--api",
            "127.0.0.1:0",
            "--api-plain-http",
            "--api-key",
            "k",
            "--api-file-root",
            root_arg,
        ];
        args.extend(flag);
        let mut run = Spawned::start(&args, home.path(), Stdio::null(), Stdio::null())?;
        let addr = run
            .after("REST API listening on ", Duration::from_secs(30))
            .ok_or_else(|| format!("no listening line:\n{}", run.seen.join("\n")))?;
        let (status, body) = http_get(
            &addr,
            "/v1/captures/compare?a=hep.pcap&b=plain.pcap&dimensions=state",
            "k",
        )?;
        assert_eq!(status, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            v["a"]["dialogs"], dialogs,
            "{flag:?}: the HEP copy's call count over REST: {body}"
        );
        let (code, log) = run.terminate();
        assert_eq!(code, Some(0), "SIGTERM ends a served run cleanly:\n{log}");
    }
    Ok(())
}

/// `-E` on the command line reaches MCP `compare_captures` through
/// `start_servers`: with it the HEP copy holds the call, without it no SIP.
#[test]
fn the_runs_hep_parse_reaches_mcp_compare_captures() -> Result<(), TestError> {
    let root = hep_file_root()?;
    let root_arg = root.path().to_str().ok_or("root is not UTF-8")?;
    for (flag, dialogs) in [(Some("-E"), 1), (None, 0)] {
        let home = tempfile::tempdir()?;
        let mut args = vec![
            "--mcp",
            "-N",
            "-I",
            CAPTURE,
            "--quiet",
            "--mcp-file-root",
            root_arg,
        ];
        args.extend(flag);
        let mut run = Spawned::start(&args, home.path(), Stdio::piped(), Stdio::piped())?;
        let mut stdin = run.child.stdin.take().ok_or("stdin")?;
        let mut reader = BufReader::new(run.child.stdout.take().ok_or("stdout")?);
        send(
            &mut stdin,
            &serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "1"}}
            }),
        )?;
        let _ = reply(&mut reader, 1);
        send(
            &mut stdin,
            &serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )?;
        send(
            &mut stdin,
            &serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "compare_captures",
                           "arguments": {"a": "hep.pcap", "b": "plain.pcap",
                                         "dimensions": ["state"]}}
            }),
        )?;
        let answer = reply(&mut reader, 2);
        let payload = answer["result"]["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|block| block["text"].as_str())
            .filter_map(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .find(|v| v.get("a").is_some())
            .ok_or_else(|| format!("compare_captures returned no comparison: {answer}"))?;
        assert_eq!(
            payload["a"]["dialogs"], dialogs,
            "{flag:?}: the HEP copy's call count over MCP: {payload}"
        );
        drop(stdin);
        let (code, log) = run.terminate();
        assert_eq!(code, Some(0), "closing stdin ends the run cleanly:\n{log}");
    }
    Ok(())
}

// ── The run's alias thresholds reach both doors ───────────────────────────

/// The post-dial-delay threshold the alias cases run with. `CAPTURE`'s one
/// call rings 500 ms after its INVITE, so `slow-setup` selects it at this
/// threshold and not at the shipped one.
const PDD_THRESHOLD: &str = "0.25";

/// `GET /v1/dialogs?filter=slow-setup` on a run started with
/// `--pdd-threshold` selects what `filter=pdd > <threshold>` selects, over a
/// real socket.
///
/// REST compiled `filter` with the bare expression parser, so the alias was a
/// `400`; and the thresholds the alias compares against were not handed to
/// the REST door, so a fixed parser alone would still have compared against
/// the shipped figure and selected nothing here.
#[test]
fn a_rest_alias_uses_the_runs_thresholds() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let mut run = Spawned::start(
        &[
            "-N",
            "-I",
            CAPTURE,
            "--api",
            "127.0.0.1:0",
            "--api-plain-http",
            "--api-key",
            "k",
            "--pdd-threshold",
            PDD_THRESHOLD,
        ],
        home.path(),
        Stdio::null(),
        Stdio::null(),
    )?;
    let addr = run
        .after("REST API listening on ", Duration::from_secs(30))
        .ok_or_else(|| format!("no listening line:\n{}", run.seen.join("\n")))?;
    assert!(
        run.after("API server active", Duration::from_secs(30))
            .is_some(),
        "the run must reach its keep-alive loop:\n{}",
        run.seen.join("\n")
    );

    let (status, by_alias) = http_get(&addr, "/v1/dialogs?filter=slow-setup", "k")?;
    assert_eq!(status, 200, "an alias is a filter REST accepts: {by_alias}");
    let (status, by_expr) = http_get(
        &addr,
        &format!("/v1/dialogs?filter=pdd%20%3E%20{PDD_THRESHOLD}"),
        "k",
    )?;
    assert_eq!(status, 200, "{by_expr}");
    let alias: serde_json::Value = serde_json::from_str(&by_alias)?;
    let expr: serde_json::Value = serde_json::from_str(&by_expr)?;
    assert_eq!(
        alias["total"], 1,
        "slow-setup at --pdd-threshold {PDD_THRESHOLD} selects the call: {by_alias}"
    );
    assert_eq!(alias, expr, "the alias answers what its expansion answers");

    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "SIGTERM ends a served run cleanly:\n{log}");
    Ok(())
}

/// The MCP `list_dialogs` tool's `filter: "slow-setup"` compares against the
/// run's `--pdd-threshold`, the same number `--filter slow-setup` and the
/// REST door use.
///
/// The server the run builds was never handed the run's alias thresholds, so
/// every MCP alias compared against the shipped figures whatever the command
/// line or config said.
#[test]
fn an_mcp_alias_uses_the_runs_thresholds() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let mut run = Spawned::start(
        &[
            "--mcp",
            "-N",
            "-I",
            CAPTURE,
            "--quiet",
            "--pdd-threshold",
            PDD_THRESHOLD,
        ],
        home.path(),
        Stdio::piped(),
        Stdio::piped(),
    )?;
    let mut stdin = run.child.stdin.take().ok_or("stdin")?;
    let mut reader = BufReader::new(run.child.stdout.take().ok_or("stdout")?);
    send(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "1"}}
        }),
    )?;
    let _ = reply(&mut reader, 1);
    send(
        &mut stdin,
        &serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )?;
    // Ask until the replay has been read to its end. A page asked for before
    // that legitimately counts only what has loaded so far, and `--quiet`
    // leaves no log line to wait on: a local pre-commit run on an aarch64
    // host (2026-10-11) got `source_exhausted: false, total_matched: 0` from a
    // first call.
    let deadline = Instant::now() + Duration::from_secs(30);
    let v = loop {
        send(
            &mut stdin,
            &serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "list_dialogs",
                           "arguments": {"filter": "slow-setup"}}
            }),
        )?;
        let answer = reply(&mut reader, 2);
        let text = answer["result"]["content"][0]["text"]
            .as_str()
            .ok_or_else(|| format!("list_dialogs must answer: {answer}"))?;
        let v: serde_json::Value = serde_json::from_str(text)?;
        if v["source_exhausted"] == serde_json::json!(true) {
            break v;
        }
        assert!(
            Instant::now() < deadline,
            "the replay was not read to its end within 30 s: {v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        v["total_matched"], 1,
        "slow-setup at --pdd-threshold {PDD_THRESHOLD} selects the call: {v}"
    );

    drop(stdin);
    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "closing stdin ends the run cleanly:\n{log}");
    Ok(())
}

// ── The run's --content-deny-header reaches both doors ───────────────────

/// The Call-ID of the one call in `CAPTURE`.
const CAPTURE_CALL_ID: &str = "test-call-1@192.0.2.1";

/// `GET /v1/dialogs/{id}/vcon` on a run started with `--content-deny-header`
/// withholds a dialog that carries the header, over a real socket.
///
/// The REST door was never handed the flag, so it exported the container the
/// batch export would have suppressed. Every message carries `CSeq`, so
/// naming it denies the capture's one call.
#[cfg(feature = "vcon")]
#[test]
fn the_rest_vcon_export_honors_the_runs_deny_header() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let mut run = Spawned::start(
        &[
            "-N",
            "-I",
            CAPTURE,
            "--api",
            "127.0.0.1:0",
            "--api-plain-http",
            "--api-key",
            "k",
            "--content-deny-header",
            "CSeq",
        ],
        home.path(),
        Stdio::null(),
        Stdio::null(),
    )?;
    let addr = run
        .after("REST API listening on ", Duration::from_secs(30))
        .ok_or_else(|| format!("no listening line:\n{}", run.seen.join("\n")))?;
    assert!(
        run.after("API server active", Duration::from_secs(30))
            .is_some(),
        "the run must reach its keep-alive loop:\n{}",
        run.seen.join("\n")
    );
    let (status, body) = http_get(&addr, &format!("/v1/dialogs/{CAPTURE_CALL_ID}/vcon"), "k")?;
    assert_eq!(status, 403, "a denied dialog's vCon is withheld: {body}");
    assert!(body.contains("content-deny-header"), "{body}");

    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "SIGTERM ends a served run cleanly:\n{log}");
    Ok(())
}

/// MCP `export_vcon` on a run started with `--content-deny-header` refuses a
/// dialog that carries the header.
///
/// The MCP server the run builds was never handed the flag, so an agent got
/// the container the batch export would have suppressed.
#[cfg(feature = "vcon")]
#[test]
fn the_mcp_vcon_export_honors_the_runs_deny_header() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let mut run = Spawned::start(
        &[
            "--mcp",
            "-N",
            "-I",
            CAPTURE,
            "--quiet",
            "--content-deny-header",
            "CSeq",
        ],
        home.path(),
        Stdio::piped(),
        Stdio::piped(),
    )?;
    let mut stdin = run.child.stdin.take().ok_or("stdin")?;
    let mut reader = BufReader::new(run.child.stdout.take().ok_or("stdout")?);
    send(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "1"}}
        }),
    )?;
    let _ = reply(&mut reader, 1);
    send(
        &mut stdin,
        &serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )?;
    // Ask until the replay has loaded the call: before that the Call-ID is
    // unknown and the refusal would be the not-found one, not the deny.
    let deadline = Instant::now() + Duration::from_secs(30);
    let answer = loop {
        send(
            &mut stdin,
            &serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "export_vcon",
                           "arguments": {"call_id": CAPTURE_CALL_ID}}
            }),
        )?;
        let answer = reply(&mut reader, 2);
        if answer.to_string().contains("content-deny-header") {
            break answer;
        }
        assert!(
            Instant::now() < deadline,
            "export_vcon never refused the denied dialog within 30 s: {answer}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        answer.get("error").is_some(),
        "the deny is an error, not a container: {answer}"
    );

    drop(stdin);
    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "closing stdin ends the run cleanly:\n{log}");
    Ok(())
}

// ── The run's [filters] reach both doors ─────────────────────────────────

/// A config whose `[filters]` defines one name that selects `CAPTURE`'s call
/// and one that selects nothing, written into `home`.
fn named_filters_config(home: &std::path::Path) -> Result<std::path::PathBuf, TestError> {
    let path = home.join("filters.toml");
    std::fs::write(
        &path,
        "[filters]\n\
         the-call = \"call_id == 'test-call-1@192.0.2.1'\"\n\
         nobody = \"to.user == 'no-such-user'\"\n\
         wrapped = \"@the-call AND method == 'INVITE'\"\n",
    )?;
    Ok(path)
}

/// `GET /v1/dialogs?filter=@name` resolves through the run's `[filters]`,
/// including a name built from another name, and an undefined name is a 400
/// that says so.
#[test]
fn a_rest_filter_takes_the_runs_named_filters() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let config = named_filters_config(home.path())?;
    let config = config.to_str().ok_or("utf-8 path")?;
    let mut run = Spawned::start(
        &[
            "-N",
            "-I",
            CAPTURE,
            "--config",
            config,
            "--api",
            "127.0.0.1:0",
            "--api-plain-http",
            "--api-key",
            "k",
        ],
        home.path(),
        Stdio::null(),
        Stdio::null(),
    )?;
    let addr = run
        .after("REST API listening on ", Duration::from_secs(30))
        .ok_or_else(|| format!("no listening line:\n{}", run.seen.join("\n")))?;
    assert!(
        run.after("API server active", Duration::from_secs(30))
            .is_some(),
        "the run must reach its keep-alive loop:\n{}",
        run.seen.join("\n")
    );
    for (name, total) in [("the-call", 1), ("wrapped", 1), ("nobody", 0)] {
        let (status, body) = http_get(&addr, &format!("/v1/dialogs?filter=%40{name}"), "k")?;
        assert_eq!(status, 200, "@{name}: {body}");
        let v: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(v["total"], total, "@{name}: {body}");
    }
    let (status, body) = http_get(&addr, "/v1/dialogs?filter=%40undefined", "k")?;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.contains("'@undefined' is not a defined filter"),
        "{body}"
    );
    assert!(
        body.contains("nobody, the-call, wrapped"),
        "names what is defined: {body}"
    );

    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "SIGTERM ends a served run cleanly:\n{log}");
    Ok(())
}

/// The MCP `list_dialogs` tool's `filter: "@name"` resolves through the
/// run's `[filters]`, the same table REST and the CLI use.
#[test]
fn an_mcp_filter_takes_the_runs_named_filters() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let config = named_filters_config(home.path())?;
    let config = config.to_str().ok_or("utf-8 path")?;
    let mut run = Spawned::start(
        &["--mcp", "-N", "-I", CAPTURE, "--quiet", "--config", config],
        home.path(),
        Stdio::piped(),
        Stdio::piped(),
    )?;
    let mut stdin = run.child.stdin.take().ok_or("stdin")?;
    let mut reader = BufReader::new(run.child.stdout.take().ok_or("stdout")?);
    send(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "1"}}
        }),
    )?;
    let _ = reply(&mut reader, 1);
    send(
        &mut stdin,
        &serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )?;
    let mut id = 1;
    let mut ask = |filter: &str| -> Result<serde_json::Value, TestError> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            id += 1;
            send(
                &mut stdin,
                &serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": "list_dialogs", "arguments": {"filter": filter}}
                }),
            )?;
            let answer = reply(&mut reader, id);
            if answer["result"]["isError"] == serde_json::json!(true)
                || answer.get("error").is_some()
            {
                return Ok(answer);
            }
            let text = answer["result"]["content"][0]["text"]
                .as_str()
                .ok_or_else(|| format!("list_dialogs must answer: {answer}"))?;
            let v: serde_json::Value = serde_json::from_str(text)?;
            if v["source_exhausted"] == serde_json::json!(true) {
                return Ok(v);
            }
            assert!(
                Instant::now() < deadline,
                "the replay was not read within 30 s: {v}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    assert_eq!(ask("@the-call")?["total_matched"], 1);
    assert_eq!(ask("@wrapped")?["total_matched"], 1);
    assert_eq!(ask("@nobody")?["total_matched"], 0);
    let refused = ask("@undefined")?.to_string();
    assert!(refused.contains("is not a defined filter"), "{refused}");

    drop(stdin);
    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "closing stdin ends the run cleanly:\n{log}");
    Ok(())
}

// ── A [[vcon.rule]] writes while a door is open ──────────────────────────

/// A config whose one `[[vcon.rule]]` selects `CAPTURE`'s call and writes it
/// into `out`, written into `home`.
#[cfg(feature = "vcon")]
fn vcon_rule_config(
    home: &std::path::Path,
    out: &std::path::Path,
) -> Result<std::path::PathBuf, TestError> {
    let path = home.join("rule.toml");
    std::fs::write(
        &path,
        format!(
            "[[vcon.rule]]\n\
             name = \"the-call\"\n\
             when = \"call_id == '{CAPTURE_CALL_ID}'\"\n\
             dir = \"{}\"\n\
             audio = \"omit\"\n",
            out.display()
        ),
    )?;
    Ok(path)
}

/// The vCon containers in `dir`.
#[cfg(feature = "vcon")]
fn written_containers(dir: &std::path::Path) -> Result<usize, TestError> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(0);
    };
    let mut n = 0;
    for entry in entries {
        if entry?.path().to_string_lossy().ends_with(".vcon.json") {
            n += 1;
        }
    }
    Ok(n)
}

/// A `[[vcon.rule]]` writes its container on a run that also serves `--api`,
/// and `GET /v1/persistence` reports the run as authorized and writing.
///
/// The REST door's persistence gate took its ceiling from the export FLAGS
/// alone, so a run whose only writer was a configured rule got a gate that
/// was never authorized, and the exporter, which consults that gate, wrote
/// nothing and said nothing. The same config without `--api` wrote the call.
#[cfg(feature = "vcon")]
#[test]
fn a_vcon_rule_writes_while_the_rest_api_serves() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let out = home.path().join("out");
    let config = vcon_rule_config(home.path(), &out)?;
    let config = config.to_string_lossy();
    let mut run = Spawned::start(
        &[
            "-N",
            "-I",
            CAPTURE,
            "--config",
            &config,
            "--api",
            "127.0.0.1:0",
            "--api-plain-http",
            "--api-key",
            "k",
        ],
        home.path(),
        Stdio::null(),
        Stdio::null(),
    )?;
    let addr = run
        .after("REST API listening on ", Duration::from_secs(30))
        .ok_or_else(|| format!("no listening line:\n{}", run.seen.join("\n")))?;
    // The keep-alive loop comes after the end-of-run export, so the container
    // is on disk by the time this line is logged.
    assert!(
        run.after("API server active", Duration::from_secs(30))
            .is_some(),
        "the run must reach its keep-alive loop:\n{}",
        run.seen.join("\n")
    );

    let (status, body) = http_get(&addr, "/v1/persistence", "k")?;
    assert_eq!(status, 200, "{body}");
    let gate: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(
        gate,
        serde_json::json!({"authorized": true, "enabled": true}),
        "a configured rule authorizes this run to write content"
    );
    assert_eq!(
        written_containers(&out)?,
        1,
        "the rule writes the call while --api serves:\n{}",
        run.seen.join("\n")
    );

    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "SIGTERM ends a served run cleanly:\n{log}");
    Ok(())
}

/// A `[[vcon.rule]]` writes its container on a run that also serves `--mcp`.
///
/// The MCP door is built by the same `start_servers` and shares the one
/// persistence gate, so it failed the same way: the rule wrote nothing.
#[cfg(feature = "vcon")]
#[test]
fn a_vcon_rule_writes_while_mcp_serves() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let out = home.path().join("out");
    let config = vcon_rule_config(home.path(), &out)?;
    let config = config.to_string_lossy();
    let mut run = Spawned::start(
        &["--mcp", "-N", "-I", CAPTURE, "--config", &config],
        home.path(),
        Stdio::piped(),
        Stdio::null(),
    )?;
    // Held open, so the stdio client stays connected while the run reads the
    // capture to its end and exports.
    let stdin = run.child.stdin.take().ok_or("stdin")?;
    assert!(
        run.after("MCP server active", Duration::from_secs(30))
            .is_some(),
        "the run must reach its keep-alive loop:\n{}",
        run.seen.join("\n")
    );
    assert_eq!(
        written_containers(&out)?,
        1,
        "the rule writes the call while --mcp serves:\n{}",
        run.seen.join("\n")
    );

    drop(stdin);
    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "closing stdin ends the run cleanly:\n{log}");
    Ok(())
}

/// A run with no writer reports `authorized: false`, config file or not: the
/// fix counts a configured rule, not any config file.
#[cfg(feature = "vcon")]
#[test]
fn a_config_without_a_rule_does_not_authorize_persistence() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let config = named_filters_config(home.path())?;
    let config = config.to_string_lossy();
    let mut run = Spawned::start(
        &[
            "-N",
            "-I",
            CAPTURE,
            "--config",
            &config,
            "--api",
            "127.0.0.1:0",
            "--api-plain-http",
            "--api-key",
            "k",
        ],
        home.path(),
        Stdio::null(),
        Stdio::null(),
    )?;
    let addr = run
        .after("REST API listening on ", Duration::from_secs(30))
        .ok_or_else(|| format!("no listening line:\n{}", run.seen.join("\n")))?;
    let (status, body) = http_get(&addr, "/v1/persistence", "k")?;
    assert_eq!(status, 200, "{body}");
    let gate: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(
        gate,
        serde_json::json!({"authorized": false, "enabled": false}),
        "a run with no writer has nothing to authorize"
    );

    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "SIGTERM ends a served run cleanly:\n{log}");
    Ok(())
}

// ── A deprecated flag says so ────────────────────────────────────────────

/// `--mcp-sampling-budget` is still accepted, the run says at startup that
/// it has no effect and that 0.6.0 removes it, and the server serves.
///
/// sipnab never sends an MCP sampling request: SEP-2577 deprecated sampling.
/// The flag stays through 0.5.x, so a service file that still carries it
/// keeps starting after a patch upgrade.
#[test]
fn the_sampling_budget_flag_warns_at_startup() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let mut run = Spawned::start(
        &["--mcp", "-N", "-I", CAPTURE, "--mcp-sampling-budget", "5"],
        home.path(),
        Stdio::null(),
        Stdio::null(),
    )?;
    let warning = run
        .after("--mcp-sampling-budget", Duration::from_secs(30))
        .ok_or_else(|| format!("no warning naming the flag:\n{}", run.seen.join("\n")))?;
    for needle in ["no effect", "0.6.0"] {
        assert!(
            warning.contains(needle),
            "the warning names `{needle}`: {warning}"
        );
    }
    let (code, log) = run.terminate();
    assert_eq!(code, Some(0), "the flag is still accepted:\n{log}");
    Ok(())
}

include!("support/child_lifetime.rs");
