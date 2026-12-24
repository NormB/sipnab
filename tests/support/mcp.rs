// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Shared HTTP-MCP end-to-end test harness.
//!
//! Spawns `sipnab --mcp --mcp-transport http` against a fixture pcap and drives
//! it with a tiny raw-`TcpStream` HTTP/1.1 client (no HTTP-client dependency,
//! matching the API tests). Previously each of `mcp_http_test.rs`,
//! `mcp_token_test.rs`, and `mcp_token_rotation_test.rs` carried its own copy of
//! `spawn_http` / `shutdown` / the POST helper; this is the single shared copy.
//!
//! This file lives in a `tests/` subdirectory, so cargo does not compile it as
//! its own test binary; consumers include it with
//! `#[path = "support/mcp.rs"] mod mcp;`.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

include!("timeout.rs");
include!("teardown.rs");

/// The error a fallible helper here returns: any error, boxed, so `?` works
/// on I/O, parse and JSON errors alike.
pub type TestError = Box<dyn std::error::Error>;

/// A minimal HTTP response: status code, response headers, and body.
///
/// Headers are kept rather than discarded because the whole point of an
/// RFC 9728 / RFC 6750 challenge is a HEADER: a 401 whose body is empty and
/// whose `WWW-Authenticate` is missing looks identical, over a status-code-only
/// client, to a conformant one. Names are lowercased on capture so a test never
/// depends on the casing a server happens to emit.
pub struct HttpResponse {
    pub status: u16,
    /// `(lowercased-name, value)` in wire order; a repeated header appears once
    /// per occurrence rather than being folded, so a test can assert there is
    /// exactly one `WWW-Authenticate`.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    /// The first value of `name` (case-insensitive), or `None` when absent.
    pub fn header(&self, name: &str) -> Option<&str> {
        let want = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == want)
            .map(|(_, v)| v.as_str())
    }

    /// How many times `name` (case-insensitive) appears in the response.
    pub fn header_count(&self, name: &str) -> usize {
        let want = name.to_ascii_lowercase();
        self.headers.iter().filter(|(k, _)| *k == want).count()
    }
}

/// Absolute path to a file under `tests/fixtures/`.
///
/// # Arguments
/// * `path` — filename relative to the fixtures directory.
pub fn fixture(path: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(path)
}

/// Spawn sipnab with HTTP MCP and the given args; return the child + the bind
/// address it actually started on (with `--mcp-bind …:0` the OS assigns an
/// ephemeral port, so concurrent runs never collide). Reads stderr for the
/// "listening on" log line.
///
/// The base args do NOT include `--mcp-bind`; the caller supplies it (see
/// `spawn_http_loopback` for the common `127.0.0.1:0` case).
///
/// # Returns
/// `Some((server, addr))` once the "listening on" line appears; `None` if the
/// server refuses to start or times out after 5s (child is reaped). The
/// server is stopped when the returned [`HttpServer`] is dropped, on every
/// path out of the test, a panic included.
///
/// # Side effects
/// Spawns the sipnab binary (binding an ephemeral HTTP port) plus a stderr
/// reader thread; on failure paths the child is stopped with `terminate`.
pub fn spawn_http(extra_args: &[&str]) -> Result<Option<(HttpServer, String)>, TestError> {
    let binary = env!("CARGO_BIN_EXE_sipnab");
    let pcap = fixture("sip_call.pcap");
    let pcap_str = pcap.to_string_lossy().to_string();

    let mut cmd = Command::new(binary);
    cmd.args([
        "-N",
        "-I",
        &pcap_str,
        "--mcp",
        "--mcp-transport",
        "http",
        "--mcp-plain-http",
        "--quiet",
    ]);
    for a in extra_args {
        cmd.arg(a);
    }
    cmd.env("SIPNAB_LOG", "info");
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.tied_to_test().spawn()?;
    let stderr = child.stderr.take().ok_or("the child has no stderr pipe")?;

    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    let deadline = Instant::now() + test_timeout(5);
    while Instant::now() < deadline {
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(200)) {
            if let Some(addr) = line.split("listening on ").nth(1) {
                return Ok(Some((HttpServer::new(child), addr.trim().to_string())));
            }
            if line.contains("refuses to start") {
                let _ = terminate(&mut child);
                return Ok(None);
            }
        } else if let Ok(Some(_)) = child.try_wait() {
            return Ok(None);
        }
    }
    let _ = terminate(&mut child);
    Ok(None)
}

/// `spawn_http` bound to loopback: prepends `--mcp-bind 127.0.0.1:0` to
/// `extra_args`. The common case for tests that don't vary the bind address.
pub fn spawn_http_loopback(extra_args: &[&str]) -> Result<Option<(HttpServer, String)>, TestError> {
    let mut args: Vec<&str> = vec!["--mcp-bind", "127.0.0.1:0"];
    args.extend_from_slice(extra_args);
    spawn_http(&args)
}

/// A spawned sipnab HTTP server, stopped and reaped when this is dropped.
///
/// A test that holds a bare `Child` stops it only if it reaches its
/// `shutdown` call. A failing assertion unwinds past that call, and the
/// server kept running, reparented to PID 1, with every file descriptor the
/// test binary had inherited. On 2026-11-09 five leaked servers held the
/// host's shared test-queue lock that way after their run had ended. `Drop`
/// runs on every path out of the test, the unwind included.
pub struct HttpServer {
    child: Child,
}

impl HttpServer {
    /// Take ownership of a spawned server so it is stopped on drop.
    pub fn new(child: Child) -> Self {
        Self { child }
    }

    /// The server's process id.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Take the server's stderr pipe, for a test that reads what it logs.
    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.stderr.take()
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        let _ = terminate(&mut self.child);
    }
}

/// Stops a spawned sipnab server now and waits for it to exit.
///
/// Dropping the [`HttpServer`] does the same; this names the point in a test
/// where the server stops.
///
/// # Side effects
/// Sends SIGTERM to the child process and reaps it, SIGKILLing it only if it
/// is still running once the grace period ends (see `terminate`).
pub fn shutdown(server: HttpServer) {
    drop(server);
}

/// The canonical JSON-RPC `initialize` request body.
pub fn initialize_payload() -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}
    })
}

/// POST a JSON-RPC `initialize` to `http://addr/mcp` with an optional bearer
/// token and return the HTTP status code.
pub fn initialize_status(addr: &str, bearer: Option<&str>) -> Result<u16, TestError> {
    post_status(&format!("http://{addr}/mcp"), bearer, &initialize_payload())
}

/// Issue a raw-TCP HTTP POST of `body` as JSON and return the status code only
/// (0 if the status line is unparsable).
pub fn post_status(
    url: &str,
    bearer: Option<&str>,
    body: &serde_json::Value,
) -> Result<u16, TestError> {
    Ok(post_json(url, bearer, body)?.status)
}

/// Issue a raw-TCP HTTP POST of `body` as JSON and return the parsed status
/// code + response body (status 0 if the status line is unparsable).
///
/// # Arguments
/// * `url` — plain `http://host:port/path` URL.
/// * `bearer` — optional bearer token for the Authorization header.
/// * `body` — JSON payload to serialize and send.
///
/// # Side effects
/// Opens a TCP connection with a 5s read timeout.
pub fn post_json(
    url: &str,
    bearer: Option<&str>,
    body: &serde_json::Value,
) -> Result<HttpResponse, TestError> {
    let body_str = serde_json::to_string(body)?;
    send(url, "POST", bearer, &[], Some(&body_str))
}

/// Issue a raw-TCP HTTP `GET` and return the parsed status, headers and body.
///
/// The metadata half of RFC 9728 is a `GET` at a well-known path (§3.1: "A
/// protected resource metadata document MUST be queried using an HTTP GET
/// request"), so the harness needs a verb it did not previously have. Kept as
/// a raw `TcpStream` for the same reason `post_json` is: these tests carry no
/// HTTP-client dependency.
///
/// # Arguments
/// * `url` — plain `http://host:port/path` URL.
/// * `bearer` — optional bearer token; `None` sends no `Authorization` header,
///   which is what proves an endpoint is reachable unauthenticated.
pub fn get(url: &str, bearer: Option<&str>) -> Result<HttpResponse, TestError> {
    send(url, "GET", bearer, &[], None)
}

/// One raw HTTP/1.1 request/response exchange over a fresh connection.
///
/// `Connection: close` plus `read_to_end` is what makes a response bounded
/// without parsing `Content-Length` or chunked framing.
///
/// # Side effects
/// Opens a TCP connection with a 5s read timeout and closes it.
fn send(
    url: &str,
    method: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<HttpResponse, TestError> {
    let parsed = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("not an http:// URL: {url}"))?;
    let (authority, path) = parsed.split_once('/').unwrap_or((parsed, ""));
    let (host, port_str) = authority
        .rsplit_once(':')
        .ok_or_else(|| format!("no host:port in {url}"))?;
    let port: u16 = port_str.parse()?;

    let mut req = format!(
        "{method} /{path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Accept: application/json, text/event-stream\r\n\
         Connection: close\r\n"
    );
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    if let Some(b) = bearer {
        req.push_str(&format!("Authorization: Bearer {b}\r\n"));
    }
    for (name, value) in extra_headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    exchange(host, port, &req)
}

/// POST the canonical `initialize` to `http://{addr}/mcp` with the media-type
/// headers given here and no others: one `Accept` line per entry of `accept`
/// (none when it is empty) and `content_type` as the `Content-Type`.
///
/// [`post_json`] always sends the canonical pair, so it cannot reach the
/// server's `Accept` and `Content-Type` checks; this helper exists to drive
/// them.
///
/// # Side effects
/// Opens a TCP connection with a 5s read timeout and closes it.
pub fn post_initialize_with_media_types(
    addr: &str,
    accept: &[&str],
    content_type: &str,
) -> Result<HttpResponse, TestError> {
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("no host:port in {addr}"))?;
    let port: u16 = port_str.parse()?;
    let body = serde_json::to_string(&initialize_payload())?;
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Connection: close\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n",
        body.len()
    );
    for value in accept {
        req.push_str(&format!("Accept: {value}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    exchange(host, port, &req)
}

/// Write the complete HTTP/1.1 request `req` to `host:port` over a fresh
/// connection and parse the reply.
///
/// `Connection: close` in `req` plus `read_to_end` is what makes the
/// response bounded without parsing `Content-Length` or chunked framing.
///
/// # Side effects
/// Opens a TCP connection with a 5s read timeout and closes it.
fn exchange(host: &str, port: u16, req: &str) -> Result<HttpResponse, TestError> {
    let mut stream = TcpStream::connect((host, port))?;
    stream.set_read_timeout(Some(test_timeout(5)))?;
    stream.write_all(req.as_bytes())?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    let s = String::from_utf8_lossy(&resp);
    let (head, body) = s.split_once("\r\n\r\n").unwrap_or((&s, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Ok(HttpResponse {
        status,
        headers,
        body: body.to_string(),
    })
}

// ── HTTP session ───────────────────────────────────────────────────

/// POST `body` to `http://{addr}/mcp` inside the session `session` (none for
/// `initialize`), returning the reply with a chunked body decoded.
///
/// `tools/call` over Streamable HTTP needs the `Mcp-Session-Id` the
/// `initialize` reply carries, and its answer arrives as a chunked SSE
/// stream; the sessionless helpers above need neither.
///
/// # Side effects
/// Opens a TCP connection with a 5s read timeout and closes it.
pub fn post_session(
    addr: &str,
    session: Option<&str>,
    body: &serde_json::Value,
) -> Result<HttpResponse, TestError> {
    let body_str = serde_json::to_string(body)?;
    let headers: Vec<(&str, &str)> = session.map(|s| ("Mcp-Session-Id", s)).into_iter().collect();
    let mut reply = send(
        &format!("http://{addr}/mcp"),
        "POST",
        None,
        &headers,
        Some(&body_str),
    )?;
    if reply
        .header("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        reply.body = dechunk(&reply.body);
    }
    Ok(reply)
}

/// Decode an HTTP/1.1 chunked body. Tolerant of a missing terminal chunk,
/// because the caller's JSON parse decides whether enough arrived.
fn dechunk(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
            break;
        };
        if size == 0 || after.len() < size {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].strip_prefix("\r\n").unwrap_or(&after[size..]);
    }
    out
}

/// The last JSON-RPC message in a body that is plain JSON or an SSE stream
/// of `data:` lines.
pub fn last_json_message(body: &str) -> Result<serde_json::Value, TestError> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body.trim()) {
        return Ok(v);
    }
    Ok(body
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str::<serde_json::Value>(d.trim()).ok())
        .next_back()
        .ok_or_else(|| format!("no JSON-RPC message in body: {body:?}"))?)
}

/// `initialize` plus `notifications/initialized` against an unauthenticated
/// loopback server, returning the session id.
pub fn establish_session(addr: &str) -> Result<String, TestError> {
    let init = post_session(addr, None, &initialize_payload())?;
    if init.status != 200 {
        return Err(format!("initialize answered {}: {}", init.status, init.body).into());
    }
    let session = init
        .header("mcp-session-id")
        .ok_or("the initialize reply carries no Mcp-Session-Id")?
        .to_string();
    let notify = post_session(
        addr,
        Some(&session),
        &serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )?;
    if notify.status != 202 && notify.status != 200 {
        return Err(format!("initialized answered {}: {}", notify.status, notify.body).into());
    }
    Ok(session)
}

/// One JSON-RPC request inside `session`, returning the answering message.
pub fn session_request(
    addr: &str,
    session: &str,
    id: i64,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, TestError> {
    let reply = post_session(
        addr,
        Some(session),
        &serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
    )?;
    if reply.status != 200 {
        return Err(format!("{method} answered {}: {}", reply.status, reply.body).into());
    }
    last_json_message(&reply.body)
}

// ── stdio session ───────────────────────────────────────────────────

/// A loaded `sipnab --mcp` process that answers repeated tool calls.
///
/// Pagination cannot be tested one process at a time: each call has to feed the
/// previous response's `next_cursor` back in, and a fresh replay per page both
/// costs a reload and proves nothing about resuming. So the session outlives a
/// single call and the capture loads once.
pub struct McpSession {
    /// The running server. Kept so `stdin` stays open and `Drop` can stop it.
    child: std::process::Child,
    /// Line reader over the server's stdout, which is the JSON-RPC wire.
    reader: BufReader<std::process::ChildStdout>,
    /// Next JSON-RPC request id, so replies are matched rather than assumed.
    next_id: i64,
}

impl McpSession {
    /// Spawn `sipnab --mcp` on `pcap`, handshake, and wait for the replay to drain.
    ///
    /// The wait matters: without it these tests raced the pcap reader and passed
    /// on Linux by luck, while macOS saw an empty store and reported "no messages
    /// are held", "call_id not found" and an empty dialog list. A test that wins a
    /// race on one platform is an unobserved failure, not a pass. Polling
    /// `capture_status` until the file source drains is exactly what that tool is
    /// for.
    pub fn start(pcap: &str, extra: &[&str]) -> Result<Self, TestError> {
        let mut argv: Vec<&str> = vec!["--mcp", "-N", "-I", pcap, "--quiet"];
        argv.extend_from_slice(extra);
        let mut session = Self::spawn(&argv)?;

        // Bounded, so a genuine hang fails the test rather than running forever.
        const MAX_POLLS: usize = 200;
        let mut loaded = false;
        for _ in 0..MAX_POLLS {
            let msg = session.call("capture_status", serde_json::json!({}))?;
            let text = msg["result"]["content"][0]["text"].as_str().unwrap_or("{}");
            let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
            if v["source_exhausted"] == true {
                loaded = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(loaded, "capture never finished loading for {pcap}");
        Ok(session)
    }

    /// Spawn `sipnab` with exactly `argv` and handshake, without waiting for
    /// any capture to drain: for a live source, such as a HEP listener, that
    /// never drains.
    pub fn start_live(argv: &[&str]) -> Result<Self, TestError> {
        Self::spawn(argv)
    }

    /// Spawn `sipnab` with `argv` and send the MCP handshake.
    fn spawn(argv: &[&str]) -> Result<Self, TestError> {
        let manifest = env!("CARGO_MANIFEST_DIR");
        let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(manifest)
            .args(argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .tied_to_test()
            .spawn()?;

        {
            let stdin = child.stdin.as_mut().ok_or("the child has no stdin pipe")?;
            writeln!(
                stdin,
                "{}",
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                               "clientInfo": {"name": "t", "version": "1"}}
                })
            )?;
            writeln!(
                stdin,
                "{}",
                serde_json::json!({
                    "jsonrpc": "2.0", "method": "notifications/initialized"
                })
            )?;
            stdin.flush()?;
        }

        let stdout = child.stdout.take().ok_or("the child has no stdout pipe")?;
        Ok(Self {
            child,
            reader: BufReader::new(stdout),
            next_id: 2,
        })
    }

    /// Issue one `tools/call` and return the raw JSON-RPC reply.
    ///
    /// Raw rather than unwrapped, so callers can assert on refusals as well as
    /// results — a tool that must reject an argument combination is tested here
    /// the same way as one that must answer it.
    pub fn call(
        &mut self,
        tool: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, TestError> {
        let id = self.next_id;
        self.next_id += 1;
        {
            let stdin = self
                .child
                .stdin
                .as_mut()
                .ok_or("the child has no stdin pipe")?;
            writeln!(
                stdin,
                "{}",
                serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": tool, "arguments": args}
                })
            )?;
            stdin.flush()?;
        }
        let mut line = String::new();
        loop {
            line.clear();
            if self.reader.read_line(&mut line).unwrap_or(0) == 0 {
                return Err(format!("sipnab closed stdout while waiting for {tool}").into());
            }
            let Ok(msg) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
                continue;
            };
            if msg["id"] == serde_json::json!(id) {
                return Ok(msg);
            }
        }
    }

    /// Issue one `tools/call` and return the parsed payload, failing on a refusal.
    pub fn ok(
        &mut self,
        tool: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, TestError> {
        let msg = self.call(tool, args)?;
        ok_payload(&msg)
    }

    /// Stop the server the way `Drop` does and return how it exited.
    pub fn stop(mut self) -> std::io::Result<std::process::ExitStatus> {
        terminate(&mut self.child)
    }

    /// The tool names this server advertises, sorted.
    ///
    /// Registration and permission are separate questions here: a tool the
    /// operator did not enable is still listed and refuses when called, so an
    /// agent can tell "not permitted on this server" from "this build cannot
    /// do it at all".
    pub fn list_tools(&mut self) -> Result<Vec<String>, TestError> {
        let mut names: Vec<String> = self
            .tool_definitions()?
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect();
        names.sort();
        Ok(names)
    }

    /// Every tool definition `tools/list` returns, as the server sent it:
    /// name, description, input schema and, when output schemas are on, the
    /// output schema.
    pub fn tool_definitions(&mut self) -> Result<Vec<serde_json::Value>, TestError> {
        let id = self.next_id;
        self.next_id += 1;
        {
            let stdin = self
                .child
                .stdin
                .as_mut()
                .ok_or("the child has no stdin pipe")?;
            writeln!(
                stdin,
                "{}",
                serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"})
            )?;
            stdin.flush()?;
        }
        let mut line = String::new();
        loop {
            line.clear();
            if self.reader.read_line(&mut line).unwrap_or(0) == 0 {
                return Err("sipnab closed stdout while waiting for tools/list".into());
            }
            let Ok(msg) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
                continue;
            };
            if msg["id"] == serde_json::json!(id) {
                return Ok(msg["result"]["tools"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default());
            }
        }
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        let _ = terminate(&mut self.child);
    }
}

/// Call a tool with extra CLI args, waiting for the capture to load first.
///
/// Returns the raw JSON-RPC message so callers can assert on errors as well as
/// results.
pub fn call_tool_with_args(
    pcap: &str,
    extra: &[&str],
    tool: &str,
    args: serde_json::Value,
) -> Result<serde_json::Value, TestError> {
    McpSession::start(pcap, extra)?.call(tool, args)
}

/// Unwrap a successful tool result to its parsed JSON payload.
pub fn ok_payload(msg: &serde_json::Value) -> Result<serde_json::Value, TestError> {
    let text = msg["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("expected success, got {msg}"))?;
    Ok(serde_json::from_str(text)?)
}

include!("child_lifetime.rs");
