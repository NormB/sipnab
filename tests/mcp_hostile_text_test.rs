// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What an exec hook, a packet or an MCP client writes stays where it
//! belongs: off the JSON-RPC wire, inside one log line, and under the limits
//! of a call.
//!
//! Each test runs the real binary, because the rule is about how two parts of
//! one process share a descriptor, a log or a limit.

#![cfg(all(unix, feature = "native", feature = "mcp"))]

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[path = "support/pcap_build.rs"]
mod pcap_build;
#[path = "support/run.rs"]
mod run;

type TestError = Box<dyn std::error::Error>;

/// How long one step may take before the test fails instead of hanging.
const STEP: Duration = Duration::from_secs(60);

/// A `sipnab --mcp` on standard input and output.
struct Session {
    /// Killed on drop, if it still runs.
    child: Child,
    /// Its standard output, line by line.
    lines: mpsc::Receiver<String>,
    /// All of its standard error, once it has ended.
    log: mpsc::Receiver<String>,
}

impl Session {
    /// Start sipnab with `args` and complete the handshake.
    fn start(args: &[&str]) -> Result<Self, TestError> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["--mcp", "-N", "--quiet"])
            .args(args)
            .env("SIPNAB_LOG", "info")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .tied_to_test()
            .spawn()?;
        let stdout = child.stdout.take().ok_or("no stdout pipe")?;
        let mut stderr = child.stderr.take().ok_or("no stderr pipe")?;
        let (line, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for text in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line.send(text).is_err() {
                    break;
                }
            }
        });
        let (whole, log) = mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stderr.read_to_end(&mut bytes);
            let _ = whole.send(String::from_utf8_lossy(&bytes).into_owned());
        });
        let mut session = Self { child, lines, log };
        session.ask(
            json!(1),
            "initialize",
            &json!({
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "hostile-text-test", "version": "1"}
            }),
        )?;
        session.write(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
        Ok(session)
    }

    /// Send one message.
    fn write(&mut self, message: &Value) -> Result<(), TestError> {
        let stdin = self.child.stdin.as_mut().ok_or("no stdin pipe")?;
        writeln!(stdin, "{message}")?;
        stdin.flush()?;
        Ok(())
    }

    /// Send one request and return its answer.
    fn ask(&mut self, id: Value, method: &str, params: &Value) -> Result<Value, TestError> {
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        loop {
            let line = self
                .lines
                .recv_timeout(STEP)
                .map_err(|e| format!("no answer to {method}: {e}"))?;
            let message = on_the_wire(&line)?;
            if message["id"] == id {
                return Ok(message);
            }
        }
    }

    /// Call one tool.
    fn call(&mut self, id: Value, tool: &str, arguments: &Value) -> Result<Value, TestError> {
        self.ask(
            id,
            "tools/call",
            &json!({"name": tool, "arguments": arguments}),
        )
    }

    /// End the session as a client does, check the rest of the wire, and
    /// return the log.
    fn finish(mut self) -> Result<String, TestError> {
        drop(self.child.stdin.take());
        let log = self
            .log
            .recv_timeout(STEP)
            .map_err(|e| format!("sipnab did not end with its client: {e}"))?;
        self.child.wait()?;
        while let Ok(line) = self.lines.recv_timeout(STEP) {
            on_the_wire(&line)?;
        }
        Ok(log)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `line` as the JSON-RPC message every line of the wire must be.
fn on_the_wire(line: &str) -> Result<Value, TestError> {
    let message: Value = serde_json::from_str(line)
        .map_err(|e| format!("a line of the MCP wire is no message ({e}): {line}"))?;
    if message["jsonrpc"] == "2.0" {
        Ok(message)
    } else {
        Err(format!("a line of the MCP wire is no JSON-RPC message: {line}").into())
    }
}

/// A hook that prints cannot write on the MCP wire, and one that reads cannot
/// take a request from it: neither the dialog hook nor the alert hook.
#[test]
fn hook_output_never_reaches_stdio_mcp_wire() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let hook = |name: &str| {
        let at = dir.path().display();
        format!(
            "echo 'printed by the {name} hook'; \
             if read -r line; then echo \"$line\" > '{at}/stolen'; fi; : > '{at}/{name}'"
        )
    };
    let (dialog, alert) = (hook("dialog"), hook("alert"));
    let mut session = Session::start(&[
        "-I",
        "tests/fixtures/sip-scanner-and-register-flood.pcap",
        "--kill-scanner",
        "--on-dialog-exec",
        &dialog,
        "--alert",
        "exec",
        "--alert-exec",
        &alert,
    ])?;
    let ran = |name: &str| dir.path().join(name).exists();
    let end = Instant::now() + STEP;
    let mut id = 2;
    while !(ran("dialog") && ran("alert")) {
        assert!(Instant::now() < end, "the two hooks never both ran");
        session.call(json!(id), "server_capabilities", &json!({}))?;
        id += 1;
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = session.finish()?;
    assert!(!ran("stolen"), "a hook read a request of the MCP client");
    for name in ["dialog", "alert"] {
        assert!(
            log.contains(&format!("printed by the {name} hook")),
            "the output of the {name} hook goes to standard error: {log}"
        );
    }
    Ok(())
}

/// The operator's hook runs whatever a header holds.
#[test]
fn hook_runs_when_header_contains_nul() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("nul.pcap");
    pcap_build::write_pcap(
        &pcap,
        &pcap_build::sip_call_frames("nul-call", "z9hG4bKnul", "al\0ice", "bob"),
    )?;
    let out = dir.path().join("from");
    let hook = format!("printf '%s\\n' \"$SIPNAB_FROM\" >> '{}'", out.display());
    let (_, log, code) = run::run(
        &[
            "-N",
            "-I",
            &pcap.display().to_string(),
            "--no-cli-print",
            "--on-dialog-exec",
            &hook,
        ],
        Some("warn"),
    )?;
    assert_eq!(code, Some(0), "the run fails: {log}");
    let seen =
        std::fs::read_to_string(&out).map_err(|e| format!("the hook did not run ({e}): {log}"))?;
    assert!(
        seen.lines().next() == Some("al\u{fffd}ice"),
        "the hook sees the name with the byte replaced: {seen:?}"
    );
    Ok(())
}

/// Text an MCP client writes cannot begin a log line, nor forge a field of
/// the audit line: not a tool name, a request id or a finding.
#[test]
fn caller_text_stays_on_one_log_line() -> Result<(), TestError> {
    const FORGED: &str = "x\n2026-12-01T00:00:00Z  INFO mcp_audit: tool=forged id=7 \
                          caller=\"stdio\" outcome=ok";
    let mut session = Session::start(&[
        "-I",
        "tests/fixtures/sip_call.pcap",
        "--mcp-allow-save-findings",
    ])?;
    let unknown = session.call(json!(2), FORGED, &json!({}))?;
    assert!(
        unknown["error"].is_object(),
        "no tool has that name: {unknown}"
    );
    session.call(json!(FORGED), "server_capabilities", &json!({}))?;
    let saved = session.call(
        json!(3),
        "save_findings",
        &json!({"summary": FORGED, "detail": FORGED, "call_id": FORGED}),
    )?;
    assert!(
        saved["result"]["isError"] != true && saved["error"].is_null(),
        "the finding is saved: {saved}"
    );
    let log = session.finish()?;
    assert_eq!(
        log.lines()
            .filter(|l| l.contains("mcp_audit: tool=server_capabilities"))
            .count(),
        1,
        "the real call has its line: {log}"
    );
    assert!(
        log.contains("MCP agent recorded a finding: x"),
        "the finding has its line: {log}"
    );
    for line in log.lines() {
        assert!(
            !line.starts_with("  | "),
            "a client's text went on to a second line: {line}"
        );
        // The FIRST mark on a line is what a reader takes for its event. The
        // arguments of a real audit line repeat the text behind it.
        let first = line.split("mcp_audit: tool=").nth(1);
        assert!(
            line.contains("recorded a finding") || !first.is_some_and(|t| t.starts_with("forged")),
            "a client's text reads as an audit line: {line}"
        );
        assert!(
            !line.contains("mcp_audit: tool=x ") && !line.contains(" id=x "),
            "a client's text ends its field: {line}"
        );
    }
    Ok(())
}

/// A subscription and a listing of the file root count against the client's
/// rate, and each leaves its audit line.
#[test]
fn subscribe_is_rate_limited_and_audited() -> Result<(), TestError> {
    for (method, params) in [
        (
            "resources/subscribe",
            json!({"uri": "sipnab://live/dialogs"}),
        ),
        ("resources/list", json!({})),
    ] {
        let mut session = Session::start(&[
            "-I",
            "tests/fixtures/sip_call.pcap",
            "--mcp-rate-limit-per-peer",
            "2",
        ])?;
        // More than any two windows of one second allow, so where the windows
        // fall does not matter.
        let mut refused = 0;
        for id in 2..42 {
            let answer = session.ask(json!(id), method, &params)?;
            refused += usize::from(answer["error"].is_object());
        }
        let log = session.finish()?;
        let audited = |outcome: &str| {
            log.lines()
                .filter(|l| {
                    l.contains(&format!("mcp_audit: tool={method} "))
                        && l.contains(&format!(" outcome={outcome} "))
                })
                .count()
        };
        assert!(refused > 0, "forty {method} requests, none refused");
        assert_eq!(
            audited("refused"),
            refused,
            "each refused {method} has its audit line: {log}"
        );
        assert_eq!(
            audited("ok"),
            40 - refused,
            "each answered {method} has its audit line: {log}"
        );
    }
    Ok(())
}

include!("support/child_lifetime.rs");
