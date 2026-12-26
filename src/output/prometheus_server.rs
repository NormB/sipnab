// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Standalone Prometheus metrics HTTP server.
//!
//! Provides a minimal HTTP/1.1 server that serves the `/metrics` endpoint
//! using a raw TCP listener and plain threads — no axum/tokio runtime is
//! involved (note the module itself is still compiled under the `api`
//! feature gate in `super`).
//!
//! Started when `--metrics <addr:port>` is specified without `--api`.
//! Concurrency is capped at the caller's `max_conn`
//! ([`DEFAULT_MAX_CONCURRENT_CONNECTIONS`] unless an operator raised it);
//! optional HTTP Basic auth protects non-loopback binds.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::RwLock;

use crate::host_allowlist::{HostAllowlist, HostRejection};
use crate::listener_drops::{Listener, Reason, note};
use crate::output::prometheus::{PrometheusMetrics, format_metrics};
use crate::rtp::stream_store::StreamStore;
use crate::sip::dialog_store::DialogStore;
use crate::timed_io::Socket;

/// Default number of metrics connections handled concurrently. Beyond this,
/// new connections are answered `503` and closed immediately, so a burst of
/// slow clients cannot exhaust threads and make monitoring unavailable
/// (SN-02, CWE-770). Prometheus scrapes are infrequent and cheap, so a small
/// ceiling is ample for legitimate use.
///
/// Ample is not the same as universal, which is why this is now a default
/// rather than the number. An HA pair of Prometheus servers, a federating
/// parent, a `remote_write` shard, an alertmanager sidecar and one engineer's
/// `curl` are six clients before anyone has done anything unusual, and a scrape
/// refused with `503` leaves a gap in the series that looks like the CAPTURE
/// died — the one failure an operator must not be told about wrongly. Raise it
/// with `--metrics-max-conn` or `[limits] metrics_max_conn`.
///
/// The FLOOR is 1, enforced by clap and by
/// [`crate::config::LimitsConfig::validate`]. At 0 the gate refuses every
/// connection and the endpoint is permanently `503`, which inverts the
/// mechanism into the outage it exists to prevent — the same judgement
/// [`crate::config::MIN_TRACKED_PEERS`] records for the rate-limit map.
///
/// Read from [`crate::cli::Cli::DEFAULT_METRICS_MAX_CONN`] rather than stated
/// here, because this module is compiled only for a `metrics` build while the
/// resolver that answers for it is compiled for every native one.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = crate::cli::Cli::DEFAULT_METRICS_MAX_CONN;

/// Bounds the number of in-flight metrics connections. A permit is taken per
/// accepted connection and released (via `ConnPermit`'s `Drop`) when its
/// handler finishes.
struct ConnGate {
    /// Current in-flight connection count, shared with issued permits.
    active: Arc<AtomicUsize>,
    /// Maximum simultaneous connections before refusals.
    max: usize,
}

/// RAII permit from `ConnGate::try_acquire`; decrements the in-flight count
/// when dropped.
struct ConnPermit {
    /// Shared in-flight counter to decrement on drop.
    active: Arc<AtomicUsize>,
}

impl Drop for ConnPermit {
    /// Release the slot by decrementing the shared in-flight counter.
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ConnGate {
    /// Create a gate allowing at most `max` simultaneous connections.
    fn new(max: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    /// Reserve a slot, or `None` if the concurrency cap is already reached.
    /// Increments the shared counter optimistically and backs out on refusal.
    fn try_acquire(&self) -> Option<ConnPermit> {
        let prev = self.active.fetch_add(1, Ordering::SeqCst);
        if prev >= self.max {
            self.active.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(ConnPermit {
                active: Arc::clone(&self.active),
            })
        }
    }
}

/// Who the metrics endpoint answers: the Basic-auth credential it demands
/// and the `Host` names it serves.
#[derive(Debug, Clone, Default)]
pub struct MetricsAccess {
    /// Expected `user:pass` credential (`--metrics-auth` /
    /// `--metrics-auth-file`), or `None` to disable auth (loopback binds
    /// only).
    pub basic_auth: Option<String>,
    /// `--metrics-allowed-host` additions to the `Host` allowlist
    /// ([`crate::host_allowlist`]: loopback names and the bound address by
    /// default); a literal `*` disables the check.
    pub allowed_hosts: Vec<String>,
    /// The plain HTTP the endpoint may serve; by default none.
    pub plain_http: crate::plain_http::PlainHttp,
}

/// What the log calls this listener when it serves HTTPS.
const SURFACE: &str = "metrics TLS";

/// Start a standalone Prometheus metrics HTTP server in a background thread.
///
/// Serves `/metrics` with Prometheus text exposition format. Any other path
/// returns 404. A request whose `Host` is not on the allowlist gets 403 (400
/// when it has no `Host` or a malformed one) before anything else, the rule
/// the REST API and MCP apply against DNS rebinding. Optionally requires HTTP
/// Basic authentication when `access.basic_auth` is `Some("user:pass")`.
///
/// # Arguments
///
/// * `bind_addr` — Address to listen on.
/// * `dialog_store` — Shared dialog store snapshotted per scrape.
/// * `stream_store` — Shared stream store snapshotted per scrape.
/// * `access` — the Basic-auth credential and the `Host` allowlist
///   additions.
/// * `capture_meter` — Optional capture-queue meter for queue-depth and
///   backpressure gauges.
/// * `tls` — from [`metrics_tls_config`]: `Some` serves HTTPS only on the
///   port, `None` plain HTTP.
/// * `max_conn` — Simultaneous connections before further ones get `503`.
///   Clamped up to 1: a zero gate refuses every scrape, and the operator-facing
///   refusal happens earlier, in `crate::config::LimitsConfig::validate` and in
///   clap, so it can name the key.
///
/// # Returns
///
/// The `JoinHandle` of the detached `metrics-server` accept-loop thread.
///
/// # Errors
///
/// Fails when the bind is non-loopback with no `basic_auth` configured
/// (fail-closed policy, SN-02), or with neither `tls` nor
/// `access.plain_http` allowing it, when the TCP listener cannot be bound,
/// or when the server thread cannot be spawned.
///
/// # Side effects
///
/// Binds a TCP listener, spawns a long-lived accept-loop thread that in
/// turn spawns one short-lived `metrics-conn` thread per accepted
/// connection (bounded by the connection gate; excess connections get an
/// immediate 503, or a closed connection over HTTPS), logs the bound address,
/// and warns when it serves plain HTTP. The loop exits on shutdown request.
pub fn start_metrics_server(
    bind_addr: SocketAddr,
    dialog_store: Arc<RwLock<DialogStore>>,
    stream_store: Arc<RwLock<StreamStore>>,
    access: MetricsAccess,
    capture_meter: Option<crate::capture::channel::CaptureMeter>,
    tls: Option<Arc<rustls::ServerConfig>>,
    max_conn: usize,
) -> anyhow::Result<(SocketAddr, std::thread::JoinHandle<()>)> {
    let MetricsAccess {
        basic_auth,
        allowed_hosts,
        plain_http,
    } = access;
    // Fail closed on a non-loopback bind without authentication, matching
    // the REST API and MCP HTTP transports (SN-02). An unauthenticated
    // metrics endpoint on a routable address publishes dialog/message/
    // stream counts and security-event counters to anyone who can reach it.
    if !bind_addr.ip().is_loopback() && basic_auth.is_none() {
        anyhow::bail!(
            "metrics server refuses to start: --metrics {bind_addr} is non-loopback \
             but no --metrics-auth / --metrics-auth-file was supplied. Bind to \
             127.0.0.1, or set credentials to publish on a routable address."
        );
    }
    plain_http
        .check(
            crate::plain_http::HttpListener::Metrics,
            bind_addr,
            tls.is_some(),
        )
        .map_err(anyhow::Error::msg)?;

    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| anyhow::anyhow!("Failed to bind metrics server on {bind_addr}: {e}"))?;

    // Log the actual bound address: with port 0 the OS assigns an ephemeral
    // port, so logging `bind_addr` would print ":0" (mirrors the REST API/HEP).
    // Returned to the caller, not just logged. With `--metrics 127.0.0.1:0`
    // the OS picks the port, and a log line is not a value a caller can use;
    // handing it back is what lets a test bind :0 and still know where to
    // connect. That is the whole reason the port-reservation race below could
    // exist at all -- see the note on the test helper.
    let actual_addr = listener.local_addr().unwrap_or(bind_addr);
    if tls.is_some() {
        tracing::info!(
            "Prometheus metrics server serves HTTPS only ({})",
            crate::tls_files::served_versions(crate::tls_files::active_rules())
        );
    }
    tracing::info!("Prometheus metrics server listening on {actual_addr}");
    // Built from the bound address, which is the one `--metrics` named.
    let hosts = host_allowlist(actual_addr, &allowed_hosts);

    let handle = std::thread::Builder::new()
        .name("metrics-server".to_string())
        .spawn(move || {
            let gate = ConnGate::new(max_conn.max(1));
            for stream in listener.incoming() {
                if crate::signals::shutdown_requested() {
                    break;
                }
                // This loop waits for a connection and for nothing else, so
                // the day's first scrape brings the day's warning.
                if tls.is_some() {
                    crate::tls_files::expiry::check(SURFACE, chrono::Utc::now());
                }

                let mut stream = match stream {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!("Metrics server accept error: {e}");
                        continue;
                    }
                };

                // Refuse when at the concurrency cap so one slow client cannot
                // monopolize the server and starve legitimate scrapes.
                let Some(permit) = gate.try_acquire() else {
                    note(Listener::Metrics, Reason::Full);
                    // Over HTTPS a plain-text 503 would be garbage to the
                    // client, and a handshake is the work being refused, so
                    // the connection is closed instead.
                    if tls.is_none() {
                        let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
                        write_simple(&mut stream, "503 Service Unavailable", "503 Busy\n");
                    }
                    continue;
                };

                // Hand off to a short-lived worker so a slow request only
                // occupies one of the bounded slots, not the accept loop.
                let dialog_store = Arc::clone(&dialog_store);
                let stream_store = Arc::clone(&stream_store);
                let basic_auth = basic_auth.clone();
                let hosts = Arc::clone(&hosts);
                let capture_meter = capture_meter.clone();
                let tls = tls.clone();
                let spawned = std::thread::Builder::new()
                    .name("metrics-conn".to_string())
                    .spawn(move || {
                        // permit is moved in and dropped when the handler ends.
                        let _permit = permit;
                        // Set before the handshake, so a client holds this
                        // one slot for a bounded time however slowly it
                        // speaks, over HTTPS as over HTTP.
                        let mut stream = Socket {
                            sock: stream,
                            deadline: Some(std::time::Instant::now() + REQUEST_DEADLINE),
                        };
                        let serve = |s: &mut dyn Connection| {
                            handle_metrics_connection(
                                s,
                                &dialog_store,
                                &stream_store,
                                &hosts,
                                basic_auth.as_deref(),
                                capture_meter.as_ref(),
                            )
                        };
                        // A request body is never read: the connection ends
                        // with a FIN after it is read and dropped, not with
                        // the reset unread bytes cause.
                        let linger = |sock: &mut std::net::TcpStream, after| {
                            if after == crate::early_answer::AfterAnswer::CloseAndDrain {
                                let _ = crate::early_answer::linger_close(
                                    sock,
                                    crate::early_answer::DRAIN_MAX_BYTES,
                                    crate::early_answer::DRAIN_MAX_TIME,
                                );
                            }
                        };
                        match tls {
                            None => {
                                let after = serve(&mut stream);
                                linger(&mut stream.sock, after);
                            }
                            Some(config) => {
                                let Ok(conn) = rustls::ServerConnection::new(config) else {
                                    return;
                                };
                                let peer = stream.sock.peer_addr().ok().map(|a| a.ip());
                                let mut tls = rustls::StreamOwned::new(conn, stream);
                                // The handshake runs here rather than inside
                                // the first read, so a refused one is logged
                                // with the reason, as the other listeners do.
                                while tls.conn.is_handshaking() {
                                    match tls.conn.complete_io(&mut tls.sock) {
                                        Ok((0, 0)) => return,
                                        Ok(_) => {}
                                        Err(e) => {
                                            if e.kind() == std::io::ErrorKind::TimedOut {
                                                note(Listener::Metrics, Reason::Slow);
                                            }
                                            let peer = peer.map_or_else(
                                                || "an unknown peer".to_string(),
                                                |ip| ip.to_string(),
                                            );
                                            tracing::debug!(
                                                "Metrics TLS handshake with {peer} failed: {}",
                                                crate::tls_files::describe(&e)
                                            );
                                            return;
                                        }
                                    }
                                }
                                crate::tls_files::unapproved::accepted(peer, &tls.conn);
                                let after = serve(&mut tls);
                                tls.conn.send_close_notify();
                                let _ = tls.flush();
                                linger(&mut tls.sock.sock, after);
                            }
                        }
                    });
                if spawned.is_err() {
                    tracing::debug!("Metrics server: failed to spawn connection handler");
                }
            }
        })
        .map_err(|e| anyhow::anyhow!("Failed to spawn metrics server thread: {e}"))?;

    Ok((actual_addr, handle))
}

/// The `Host` allowlist for `bind` plus the operator's additions, logged as
/// it takes effect, as the MCP transport logs its own.
fn host_allowlist(bind: SocketAddr, extra_allowed_hosts: &[String]) -> Arc<HostAllowlist> {
    let hosts = Arc::new(HostAllowlist::new(bind, extra_allowed_hosts));
    if hosts.is_disabled() {
        tracing::warn!(
            "metrics server host-header check disabled via --metrics-allowed-host '*' \
             — pair this with a network-level source-IP allowlist."
        );
    } else {
        tracing::info!(
            "metrics server allowed Host headers: {:?}",
            hosts.describe()
        );
    }
    hosts
}

/// How long a client has for its TLS handshake and its request head
/// together: three round trips, for which five seconds is generous. All the
/// reads end by it. A limit on each read alone let a client that sent one
/// byte every few seconds hold its slot for days.
const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a client has to take its whole answer. A scrape is some hundred
/// kilobytes, and Prometheus itself gives up after ten seconds by default. A
/// client that reads nothing holds a slot for this long.
const ANSWER_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// The most bytes of a request head, request line and header lines
/// together, the endpoint reads. A scrape sends a few hundred. Without a
/// bound, one connection that never ended a header line grew the line in
/// memory for as long as it kept sending: 2 GB in under five seconds, before
/// the `Host` and credential checks.
const MAX_REQUEST_HEAD_BYTES: u64 = 16 * 1024;

/// A connection the handler reads a request from and writes a response to:
/// the TCP stream itself, or a TLS stream over it.
trait Connection: Read + Write {
    /// End every read and write by `deadline`.
    fn end_by(&mut self, deadline: std::time::Instant);
}

impl Connection for Socket {
    fn end_by(&mut self, deadline: std::time::Instant) {
        self.deadline = Some(deadline);
    }
}

impl Connection for rustls::StreamOwned<rustls::ServerConnection, Socket> {
    fn end_by(&mut self, deadline: std::time::Instant) {
        self.sock.end_by(deadline);
    }
}

/// The HTTPS configuration `--metrics-tls-cert` / `--metrics-tls-key` ask
/// for, or `None` for plain HTTP.
///
/// Called before the server starts, so a bad file stops the run naming it.
/// The files are read by `crate::tls_files::server_config`, the reader the
/// REST API, MCP over HTTP and the HEP listener use. No ALPN protocol is
/// offered: the server speaks HTTP/1.1 only and a client that sends no ALPN
/// is the common case for a scraper.
///
/// # Errors
///
/// Only one of the two flags; an unreadable file; no certificate; no private
/// key; a key every user can read; or a key that is not the
/// certificate's. Each names the file or flag at fault.
///
/// # Side effects
///
/// Reads and stats both files.
pub fn metrics_tls_config(
    first_file: Option<&str>,
    second_file: Option<&str>,
) -> anyhow::Result<Option<Arc<rustls::ServerConfig>>> {
    if let Some(problem) =
        crate::cli::tls_pair_problem(crate::cli::METRICS_TLS_FLAGS, first_file, second_file)
    {
        anyhow::bail!(problem);
    }
    let (Some(chain), Some(pem)) = (first_file, second_file) else {
        return Ok(None);
    };
    crate::tls_files::server_config(
        std::path::Path::new(chain),
        std::path::Path::new(pem),
        SURFACE,
        crate::cli::METRICS_TLS_FLAGS,
        Vec::new(),
    )
    .map(Some)
}

/// Write a minimal `Connection: close` HTTP response with a plain-text body.
/// Best-effort: write errors are swallowed.
fn write_simple(stream: &mut dyn Write, status_line: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len(),
    );
    send(stream, response.as_bytes());
}

/// Write `bytes`. A failure ends the connection and is not an error of the
/// server's; a client that did not take them in time is counted.
fn send(stream: &mut dyn Write, bytes: &[u8]) {
    if let Err(e) = stream.write_all(bytes)
        && e.kind() == std::io::ErrorKind::TimedOut
    {
        note(Listener::Metrics, Reason::Stalled);
    }
}

/// Handle one metrics connection: parse the request line and headers, check
/// the `Host`, enforce Basic auth when configured, and serve `/metrics` (or
/// 404). Owns `stream` for the connection's lifetime.
///
/// # Arguments
///
/// * `stream` — The accepted connection, plain TCP or TLS over it, with the
///   deadline of its request already set.
/// * `dialog_store` / `stream_store` — Stores snapshotted by
///   `collect_metrics` on a `/metrics` hit.
/// * `hosts` — The `Host` allowlist, checked before anything else.
/// * `basic_auth` — Expected `user:pass`, or `None` for no auth.
/// * `capture_meter` — Optional capture-queue meter.
///
/// # Returns
///
/// What follows the answer, by [`crate::early_answer::after_answer`]: the
/// endpoint never reads a request body, so a request that declared one
/// leaves it unread, and the caller ends the connection with
/// [`crate::early_answer::linger_close`] rather than a reset.
///
/// # Side effects
///
/// Reads the request from the connection, takes store read locks while collecting metrics, and
/// writes a 200/400/401/403/404 response. All I/O is best-effort; malformed
/// requests simply end the connection.
fn handle_metrics_connection(
    stream: &mut dyn Connection,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    hosts: &HostAllowlist,
    basic_auth: Option<&str>,
    capture_meter: Option<&crate::capture::channel::CaptureMeter>,
) -> crate::early_answer::AfterAnswer {
    let request = read_request_head(stream);
    if request.too_slow {
        note(Listener::Metrics, Reason::Slow);
        return crate::early_answer::AfterAnswer::Close;
    }
    let after = request.after_answer();
    stream.end_by(std::time::Instant::now() + ANSWER_DEADLINE);
    answer_metrics_request(
        stream,
        &request,
        dialog_store,
        stream_store,
        hosts,
        basic_auth,
        capture_meter,
    );
    after
}

/// What the metrics endpoint reads of a request: its head only.
#[derive(Debug, Default)]
struct RequestHead {
    /// The request line was read; when it was not, nothing is answered.
    line_read: bool,
    /// The request target, empty when the line names none.
    path: String,
    /// The `Authorization` value, when present.
    authorization: Option<String>,
    /// The first `Host` value, when present.
    host: Option<String>,
    /// More than one `Host` header was sent, which
    /// [RFC 9112 section 3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2)
    /// answers with `400`.
    repeated_host: bool,
    /// The `Content-Length`, when it is one number.
    content_length: Option<u64>,
    /// A `Transfer-Encoding` was sent: a body of unknown length follows.
    transfer_encoding: bool,
    /// `Expect: 100-continue` was sent.
    expects_continue: bool,
    /// The head ran past [`MAX_REQUEST_HEAD_BYTES`] before its blank line;
    /// the rest of it was never read.
    too_large: bool,
    /// The head was not whole at the deadline; it is not answered.
    too_slow: bool,
}

impl RequestHead {
    /// What follows the answer to this request: its body is never read, so
    /// any body it declared is left unread, and neither is the rest of a
    /// head that ran past the bound.
    fn after_answer(&self) -> crate::early_answer::AfterAnswer {
        if self.too_large {
            return crate::early_answer::AfterAnswer::CloseAndDrain;
        }
        let body_left = self.transfer_encoding || self.content_length.is_some_and(|n| n > 0);
        crate::early_answer::after_answer(
            body_left,
            self.expects_continue,
            self.content_length,
            crate::early_answer::DRAIN_MAX_BYTES,
        )
    }
}

/// Read the request line and header lines from `stream`, up to the blank
/// line and at most [`MAX_REQUEST_HEAD_BYTES`]. A read that fails ends the
/// head where it stopped.
fn read_request_head(stream: &mut dyn Connection) -> RequestHead {
    let mut head = RequestHead::default();
    let mut reader = BufReader::new(Read::take(&mut *stream, MAX_REQUEST_HEAD_BYTES));
    let mut request_line = String::new();
    if let Err(e) = reader.read_line(&mut request_line) {
        head.too_slow = e.kind() == std::io::ErrorKind::TimedOut;
        return head;
    }
    head.line_read = true;
    head.path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                head.too_slow = true;
                break;
            }
            Ok(0) | Err(_) => {
                head.too_large = reader.get_ref().limit() == 0;
                break;
            }
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    break; // End of headers
                }
                if let Some(value) = strip_authorization(trimmed) {
                    head.authorization = Some(value.to_string());
                } else if let Some((name, value)) = trimmed.split_once(':') {
                    let name = name.trim();
                    if name.eq_ignore_ascii_case("host") {
                        if head.host.is_some() {
                            head.repeated_host = true;
                        } else {
                            head.host = Some(value.trim().to_string());
                        }
                    } else if name.eq_ignore_ascii_case("content-length") {
                        head.content_length = crate::early_answer::content_length(value.as_bytes());
                    } else if name.eq_ignore_ascii_case("transfer-encoding") {
                        head.transfer_encoding = true;
                    } else if name.eq_ignore_ascii_case("expect") {
                        head.expects_continue = crate::early_answer::is_continue(value.as_bytes());
                    }
                }
            }
        }
    }
    head
}

/// Write the answer to `request`: 400 or 403 for a `Host` not on `hosts`,
/// 401 without the credentials, the metrics on `/metrics`, else 404.
fn answer_metrics_request(
    stream: &mut dyn Connection,
    request: &RequestHead,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    hosts: &HostAllowlist,
    basic_auth: Option<&str>,
    capture_meter: Option<&crate::capture::channel::CaptureMeter>,
) {
    let path = &request.path;
    let auth_header = request.authorization.as_deref();
    if !request.line_read {
        return;
    }
    if request.too_large {
        write_simple(
            stream,
            "431 Request Header Fields Too Large",
            "431 Request Header Fields Too Large\n",
        );
        return;
    }

    // First: a request from a rebound name is refused before the credential
    // check, so it learns nothing about the credential it lacks.
    let verdict = if request.repeated_host {
        Err(HostRejection::Malformed)
    } else {
        hosts.check(request.host.as_deref().map(str::as_bytes), None)
    };
    if let Err(rejection) = verdict {
        tracing::warn!(
            "metrics server refused a request by its Host header \
             (possible DNS rebinding): {rejection:?}"
        );
        let status = if rejection.status() == 400 {
            "400 Bad Request"
        } else {
            "403 Forbidden"
        };
        let body = format!("{}\n", rejection.message("--metrics-allowed-host"));
        write_simple(stream, status, &body);
        return;
    }

    // Check Basic auth if configured.
    if let Some(expected_creds) = basic_auth {
        let authenticated = auth_header.is_some_and(|auth| check_basic_auth(auth, expected_creds));
        if !authenticated {
            let body = "401 Unauthorized\n";
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\n\
                 WWW-Authenticate: Basic realm=\"sipnab metrics\"\r\n\
                 Content-Type: text/plain\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n\
                 {}",
                body.len(),
                body
            );
            send(stream, response.as_bytes());
            return;
        }
    }

    if path == "/metrics" {
        let metrics = collect_metrics(dialog_store, stream_store, capture_meter);
        let body = format_metrics(&metrics);
        let response = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {}",
            body.len(),
            body
        );
        send(stream, response.as_bytes());
    } else {
        write_simple(stream, "404 Not Found", "404 Not Found\n");
    }
}

/// Extract the value of an `Authorization` request header line, or `None`
/// if the line is not an Authorization header.
///
/// Per RFC 7230 the field name is case-insensitive and any amount of optional
/// whitespace (OWS) may surround the field value, so the match is robust to
/// odd-but-valid casings (`AUTHORIZATION:`) and spacing (`authorization:\t…`).
fn strip_authorization(line: &str) -> Option<&str> {
    let (name, value) = line.split_once(':')?;
    if name.eq_ignore_ascii_case("Authorization") {
        Some(value.trim())
    } else {
        None
    }
}

/// Case-insensitively strip an auth-scheme token from a credentials value and
/// return the remaining credentials with surrounding whitespace removed, or
/// `None` if the scheme does not match.
///
/// Per RFC 7235 the scheme is case-insensitive and separated from the
/// credentials by one or more spaces (or tabs); this tolerates arbitrary
/// leading whitespace and multiple separators.
fn strip_auth_scheme<'a>(value: &'a str, scheme: &str) -> Option<&'a str> {
    let (found, rest) = value.trim_start().split_once(char::is_whitespace)?;
    if found.eq_ignore_ascii_case(scheme) {
        Some(rest.trim())
    } else {
        None
    }
}

/// Check HTTP Basic authentication.
///
/// `auth_value` is the value of the Authorization header (e.g., "Basic dXNlcjpwYXNz").
/// `expected_creds` is the expected "user:pass" string.
///
/// # Returns
///
/// `true` only when the base64 payload decodes to valid UTF-8 equal to
/// `expected_creds` (compared in constant time); `false` for a missing
/// `Basic` scheme, bad base64, or non-UTF-8.
///
/// Per RFC 7235 the auth-scheme is case-insensitive and separated from the
/// credentials by one or more spaces (or tabs), so `basic`, `BASIC` and extra
/// inter-token whitespace are accepted. The token comparison itself is
/// unchanged: exact and constant-time.
fn check_basic_auth(auth_value: &str, expected_creds: &str) -> bool {
    let Some(encoded) = strip_auth_scheme(auth_value, "Basic") else {
        return false;
    };

    use base64::Engine;
    let Ok(decoded_bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return false;
    };

    let Ok(decoded) = String::from_utf8(decoded_bytes) else {
        return false;
    };

    // Constant-time comparison to prevent timing attacks
    crate::crypto::constant_time_eq(decoded.as_bytes(), expected_creds.as_bytes())
}

/// Parse a bind address string into a `SocketAddr`.
///
/// Same logic as the API bind address parser: accepts `:port`, `port`, or
/// `addr:port` (bare/`:port` forms bind loopback).
///
/// # Errors
///
/// Returns `crate::Error::InvalidBindAddr` (carrying the input and a
/// reason string) when no form parses.
pub fn parse_metrics_addr(addr: &str) -> Result<SocketAddr, crate::Error> {
    crate::output::parse_listen_addr(addr, "metrics bind address")
}

/// Collect current metrics from the dialog and stream stores.
///
/// Populates per-state dialog counts, per-method message counts, per-class
/// response counts, per-type media diagnosis counts, the active-stream
/// gauge, and (when a meter is supplied) capture queue depth and
/// backpressure counters — on top of the process-wide counters
/// `PrometheusMetrics::for_scrape` loads (captured packets, reassembly
/// timeouts, security alerts, and the capture-quality block: kernel drops,
/// interface drops and invalid timestamps).
///
/// # Side effects
///
/// Takes the dialog- and stream-store read locks (dialog first, matching
/// the REST API; both dropped before returning).
fn collect_metrics(
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    capture_meter: Option<&crate::capture::channel::CaptureMeter>,
) -> PrometheusMetrics {
    // `for_scrape`, never `default`: the two scalar counters and the alert
    // family are fed by the capture path, not by these stores, and a
    // `default()` here published a literal `0` for a live capture.
    collect_metrics_onto(
        PrometheusMetrics::for_scrape(),
        dialog_store,
        stream_store,
        capture_meter,
    )
}

/// [`collect_metrics`], onto a base the caller already read.
///
/// Split out so a caller can take ONE `for_scrape()` snapshot and drive both
/// scrape doors from it. `for_scrape()` reads process-global capture tallies,
/// and a test comparing the two doors called it twice: any other test decoding
/// a frame in between moved the counters, and the doors "disagreed" about a
/// capture that had changed underneath them rather than about the rule under
/// test. That failure reached CI on 2026-09-09, and its message was a ten
/// kilobyte diff of two expositions -- which reads exactly like the defect this
/// comparison exists to catch.
///
/// Production still calls `for_scrape()` once per scrape, which is the same
/// thing it always did.
fn collect_metrics_onto(
    base: PrometheusMetrics,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    capture_meter: Option<&crate::capture::channel::CaptureMeter>,
) -> PrometheusMetrics {
    let mut metrics = base;

    if let Some(meter) = capture_meter {
        metrics.apply_meter(meter);
    }

    // One assembler, shared with the REST `/metrics` handler. They used to be
    // two: this one published `state="Completed"` where the other published
    // `state="completed"`, and the dashboards in `contrib/` query the
    // lowercase form -- so their "Active Dialogs" panel read empty here, which
    // looks exactly like an idle switch.
    {
        let ds = dialog_store.read();
        let ss = stream_store.read();
        crate::output::prometheus::populate_from_stores(&mut metrics, &ds, &ss);
    }

    metrics
}

/// Tests for address parsing, Basic-auth checking, the connection gate,
/// bind policy, and end-to-end HTTP behavior on ephemeral ports.
#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// An unreadable `--metrics-tls-key` is refused with the flag, the
    /// path and the reason in the message, by the rule MCP and REST use.
    #[test]
    fn metrics_tls_config_names_the_flag_path_and_reason_for_an_unreadable_key()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (cert, _) = crate::tls_files::self_signed_pair(dir.path())?;
        let absent = dir.path().join("absent.key");
        let err = metrics_tls_config(cert.to_str(), absent.to_str())
            .err()
            .ok_or("an unreadable key must be refused")?
            .to_string();
        assert!(
            err.starts_with("--metrics-tls-key: "),
            "names the flag: {err}"
        );
        assert!(
            err.contains(&*absent.to_string_lossy()),
            "names the path: {err}"
        );
        assert!(err.contains("No such file or directory"), "says why: {err}");
        Ok(())
    }

    /// A bare port string binds to `127.0.0.1:<port>`.
    #[test]
    fn parse_metrics_addr_port_only() -> Result<(), TestError> {
        let addr = parse_metrics_addr("9100")?;
        assert_eq!(addr, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100));
        Ok(())
    }

    /// The `:port` shorthand binds to `127.0.0.1:<port>`.
    #[test]
    fn parse_metrics_addr_colon_port() -> Result<(), TestError> {
        let addr = parse_metrics_addr(":9100")?;
        assert_eq!(addr, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100));
        Ok(())
    }

    /// A full `addr:port` pair parses verbatim.
    #[test]
    fn parse_metrics_addr_full() -> Result<(), TestError> {
        let addr = parse_metrics_addr("0.0.0.0:9100")?;
        assert_eq!(
            addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 9100)
        );
        Ok(())
    }

    /// A non-address string is rejected.
    #[test]
    fn parse_metrics_addr_invalid() -> Result<(), TestError> {
        assert!(parse_metrics_addr("not-an-address").is_err());
        Ok(())
    }

    /// Correct base64 credentials pass the Basic auth check.
    #[test]
    fn basic_auth_valid() -> Result<(), TestError> {
        // base64("user:pass") = "dXNlcjpwYXNz"
        assert!(check_basic_auth("Basic dXNlcjpwYXNz", "user:pass"));
        Ok(())
    }

    /// Wrong-password credentials fail the Basic auth check.
    #[test]
    fn basic_auth_invalid() -> Result<(), TestError> {
        assert!(!check_basic_auth("Basic dXNlcjp3cm9uZw==", "user:pass"));
        Ok(())
    }

    /// A non-`Basic` scheme fails the Basic auth check.
    #[test]
    fn basic_auth_missing_prefix() -> Result<(), TestError> {
        assert!(!check_basic_auth("Bearer token", "user:pass"));
        Ok(())
    }

    /// Odd-but-valid RFC 7235 scheme casings and inter-token whitespace are
    /// accepted: the auth-scheme is case-insensitive and one-or-more spaces
    /// (or tabs) may separate it from the credentials.
    #[test]
    fn basic_auth_accepts_odd_scheme_casing_and_spacing() -> Result<(), TestError> {
        // base64("user:pass") = "dXNlcjpwYXNz"
        assert!(check_basic_auth("basic dXNlcjpwYXNz", "user:pass"));
        assert!(check_basic_auth("BASIC dXNlcjpwYXNz", "user:pass"));
        assert!(check_basic_auth("bAsIc dXNlcjpwYXNz", "user:pass"));
        assert!(check_basic_auth("Basic    dXNlcjpwYXNz", "user:pass"));
        assert!(check_basic_auth("Basic\tdXNlcjpwYXNz", "user:pass"));
        Ok(())
    }

    /// A wrong token is still rejected even with an odd-but-valid scheme
    /// casing and extra whitespace — the token comparison is not weakened.
    #[test]
    fn basic_auth_wrong_token_rejected_despite_odd_casing() -> Result<(), TestError> {
        // base64("user:wrong") = "dXNlcjp3cm9uZw=="
        assert!(!check_basic_auth("basic   dXNlcjp3cm9uZw==", "user:pass"));
        Ok(())
    }

    /// The Authorization header field name is matched case-insensitively
    /// and tolerates arbitrary optional whitespace (OWS) after the colon.
    #[test]
    fn authorization_header_name_is_case_insensitive_and_ows_tolerant() -> Result<(), TestError> {
        assert_eq!(
            strip_authorization("Authorization: Basic xyz"),
            Some("Basic xyz")
        );
        assert_eq!(
            strip_authorization("authorization: Basic xyz"),
            Some("Basic xyz")
        );
        assert_eq!(
            strip_authorization("AUTHORIZATION:    Basic xyz"),
            Some("Basic xyz")
        );
        assert_eq!(
            strip_authorization("AuThOrIzAtIoN:\tBasic xyz"),
            Some("Basic xyz")
        );
        assert_eq!(strip_authorization("Content-Type: text/plain"), None);
        Ok(())
    }

    // ── End-to-end server tests ────────────────────────────────────────
    //
    // These exercise the spawned accept loop in `start_metrics_server` by
    // binding it to an ephemeral port and issuing raw HTTP/1.1 requests.

    use crate::capture::parse::ParsedPacket;
    use chrono::Utc;
    use std::io::Read;
    use std::net::TcpStream;

    /// Bind target for every server test: let the OS choose the port and read
    /// the real one back from `start_metrics_server`.
    ///
    /// This replaces a `free_addr()` helper that bound `:0`, took the assigned
    /// address, and then DROPPED the listener so the server could rebind it.
    /// That window was a genuine TOCTOU: under a full-suite run another test
    /// could take the port in between. It was not theoretical -- three
    /// different tests in this module (`unknown_path_returns_404`,
    /// `allows_loopback_bind_without_auth`, `basic_auth_enforced`) were each
    /// observed failing that way, while all of them passed in isolation.
    ///
    /// Never releasing the port makes the race structurally impossible rather
    /// than merely unlikely, which is why this is not a retry loop.
    fn ephemeral() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    /// The access of `--metrics-plain-http`: no certificate, on loopback.
    fn on_loopback() -> MetricsAccess {
        MetricsAccess {
            plain_http: crate::plain_http::PlainHttp {
                on_loopback: true,
                on_network: false,
            },
            ..MetricsAccess::default()
        }
    }

    /// Send a raw HTTP request and return the full response as a string.
    fn http_request(addr: SocketAddr, raw: &str) -> Result<String, TestError> {
        let mut stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        stream.write_all(raw.as_bytes())?;
        let mut resp = String::new();
        // Server sets Connection: close, so read to EOF.
        stream.read_to_string(&mut resp)?;
        Ok(resp)
    }

    /// A dialog store containing one tracked INVITE dialog.
    fn populated_dialog_store() -> Result<Arc<RwLock<DialogStore>>, TestError> {
        let raw = b"INVITE sip:bob@example.com SIP/2.0\r\n\
                    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-x\r\n\
                    From: Alice <sip:alice@example.com>;tag=a1\r\n\
                    To: Bob <sip:bob@example.com>\r\n\
                    Call-ID: metrics-1@example.com\r\n\
                    CSeq: 1 INVITE\r\n\
                    Max-Forwards: 70\r\n\
                    Contact: <sip:alice@10.0.0.1:5060>\r\n\
                    Content-Length: 0\r\n\r\n";
        let data = bytes::Bytes::from_static(raw);
        let msg = crate::sip::parser::parse_sip_bytes(
            &data,
            Utc::now(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            5060,
            5060,
            crate::capture::parse::TransportProto::Udp,
        )?;
        let mut ds = DialogStore::new(100, false);
        ds.process_message(msg);
        Ok(Arc::new(RwLock::new(ds)))
    }

    /// A dialog store holding one answered call and one still ringing.
    ///
    /// Deliberately asymmetric: `sipnab_dialogs_active` must read 2 and
    /// `sipnab_calls_active` must read 1, so a build that computed one gauge
    /// twice cannot pass.
    fn mixed_dialog_store() -> Result<Arc<RwLock<DialogStore>>, TestError> {
        fn parse(
            raw: &str,
            ts: chrono::DateTime<Utc>,
        ) -> Result<crate::sip::SipMessage, TestError> {
            Ok(crate::sip::parser::parse_sip_bytes(
                &bytes::Bytes::copy_from_slice(raw.as_bytes()),
                ts,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                5060,
                5060,
                crate::capture::parse::TransportProto::Udp,
            )
            .map_err(|e| format!("fixture must parse: {e:?}"))?)
        }

        let invite = |call_id: &str| {
            format!(
                "INVITE sip:bob@example.com SIP/2.0\r\n\
                 Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-{call_id}\r\n\
                 From: Alice <sip:alice@example.com>;tag=a1\r\n\
                 To: Bob <sip:bob@example.com>\r\n\
                 Call-ID: {call_id}@example.com\r\n\
                 CSeq: 1 INVITE\r\n\
                 Max-Forwards: 70\r\n\
                 Contact: <sip:alice@10.0.0.1:5060>\r\n\
                 Content-Length: 0\r\n\r\n"
            )
        };

        let now = Utc::now();
        let mut ds = DialogStore::new(100, false);
        ds.process_message(parse(&invite("answered"), now)?);
        ds.process_message(parse(
            "SIP/2.0 200 OK\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-answered\r\n\
             From: Alice <sip:alice@example.com>;tag=a1\r\n\
             To: Bob <sip:bob@example.com>;tag=b1\r\n\
             Call-ID: answered@example.com\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Length: 0\r\n\r\n",
            now,
        )?);
        ds.process_message(parse(&invite("ringing"), now)?);
        Ok(Arc::new(RwLock::new(ds)))
    }

    /// A stream store containing one active RTP stream (last_seen ~= now).
    fn populated_stream_store() -> Arc<RwLock<StreamStore>> {
        use crate::capture::parse::TransportProto;
        use crate::rtp::parser::RtpHeader;
        let parsed = ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: Utc::now(),
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 20000,
            dst_port: 30000,
            transport: TransportProto::Udp,
            payload: bytes::Bytes::from_static(&[0u8; 172]),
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
        let rtp = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0, // PCMU
            sequence: 1,
            timestamp: 160,
            ssrc: 0x1234_5678,
            payload_offset: 12,
        };
        let mut ss = StreamStore::new(100);
        ss.process_rtp(&parsed, &rtp, Utc::now());
        Arc::new(RwLock::new(ss))
    }

    /// `GET /metrics` returns 200 with the Prometheus content type and a
    /// `sipnab_` body.
    #[test]
    fn metrics_endpoint_returns_200_with_body() -> Result<(), TestError> {
        let (addr, _handle) = start_metrics_server(
            ephemeral(),
            populated_dialog_store()?,
            populated_stream_store(),
            on_loopback(),
            None,
            None,
            DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        )
        .map_err(|e| format!("server should bind: {e:?}"))?;

        let resp = http_request(addr, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp:?}");
        assert!(
            resp.contains("version=0.0.4"),
            "should advertise Prometheus content type"
        );
        // Body should carry the exposition text produced by format_metrics.
        assert!(resp.contains("sipnab_"), "metrics body missing: {resp:?}");
        Ok(())
    }

    /// Any path other than `/metrics` returns 404.
    #[test]
    fn unknown_path_returns_404() -> Result<(), TestError> {
        let (addr, _handle) = start_metrics_server(
            ephemeral(),
            Arc::new(RwLock::new(DialogStore::new(10, false))),
            Arc::new(RwLock::new(StreamStore::new(10))),
            on_loopback(),
            None,
            None,
            DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        )
        .map_err(|e| format!("server should bind: {e:?}"))?;

        let resp = http_request(addr, "GET /nope HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "got: {resp:?}");
        Ok(())
    }

    /// A client that sends its request a byte at a time loses its connection
    /// at the deadline, over HTTPS as over HTTP, and the one place it held
    /// goes to the next scrape.
    #[test]
    fn a_client_that_trickles_its_request_is_closed() -> Result<(), TestError> {
        /// Bytes of the trickle, one each 200 ms: it ends by itself after
        /// four deadlines.
        const BYTES: usize = 100;
        let dir = tempfile::tempdir()?;
        let (cert, key) = crate::tls_files::self_signed_pair(dir.path())?;
        let tls = metrics_tls_config(cert.to_str(), key.to_str())?;
        // Over TLS the trickle is the start of a record that never ends.
        let clients = [
            (None, &b"GET /metrics HTTP/1.1\r\nX: "[..]),
            (tls, b"\x16\x03\x01\x02\x00\x01"),
        ]
        .map(|(tls, start)| {
            std::thread::spawn(move || -> Result<(usize, Option<String>), String> {
                let plain = tls.is_none();
                let (addr, _handle) = start_metrics_server(
                    ephemeral(),
                    Arc::new(RwLock::new(DialogStore::new(10, false))),
                    Arc::new(RwLock::new(StreamStore::new(10))),
                    on_loopback(),
                    None,
                    tls,
                    1,
                )
                .map_err(|e| format!("server should bind: {e:?}"))?;
                let mut slow = TcpStream::connect(addr).map_err(|e| e.to_string())?;
                slow.write_all(start).map_err(|e| e.to_string())?;
                let mut sent = 0;
                while sent < BYTES && slow.write_all(b"x").is_ok() {
                    sent += 1;
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                let next = plain
                    .then(|| http_request(addr, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
                    .transpose()
                    .map_err(|e| e.to_string())?;
                Ok((sent, next))
            })
        });
        for client in clients {
            let (sent, next) = client.join().map_err(|_| "the client's thread")??;
            assert!(sent < BYTES, "the server took every byte");
            if let Some(answer) = next {
                assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
                assert!(
                    answer.contains(
                        "sipnab_listener_connections_dropped_total{listener=\"metrics\",\
                         reason=\"slow\"}"
                    ),
                    "it is counted: {answer}"
                );
            }
        }
        Ok(())
    }

    /// With auth configured: no/wrong credentials get 401 (with a
    /// challenge), correct credentials get 200.
    #[test]
    fn basic_auth_enforced() -> Result<(), TestError> {
        let (addr, _handle) = start_metrics_server(
            ephemeral(),
            Arc::new(RwLock::new(DialogStore::new(10, false))),
            Arc::new(RwLock::new(StreamStore::new(10))),
            MetricsAccess {
                basic_auth: Some("user:pass".to_string()),
                ..on_loopback()
            },
            None,
            None,
            DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        )
        .map_err(|e| format!("server should bind: {e:?}"))?;

        // No credentials -> 401 with a challenge.
        let resp = http_request(addr, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
        assert!(
            resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "got: {resp:?}"
        );
        assert!(resp.contains("WWW-Authenticate: Basic"), "got: {resp:?}");

        // Wrong credentials -> still 401.
        let resp = http_request(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic dXNlcjp3cm9uZw==\r\n\r\n",
        )?;
        assert!(
            resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "got: {resp:?}"
        );

        // Correct credentials (base64 "user:pass") -> 200.
        let resp = http_request(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n",
        )?;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp:?}");
        Ok(())
    }

    /// A metrics server on loopback with `access`, for the `Host` tests.
    fn host_test_server(access: MetricsAccess) -> Result<SocketAddr, TestError> {
        let (addr, _handle) = start_metrics_server(
            ephemeral(),
            Arc::new(RwLock::new(DialogStore::new(10, false))),
            Arc::new(RwLock::new(StreamStore::new(10))),
            access,
            None,
            None,
            DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        )
        .map_err(|e| format!("server should bind: {e:?}"))?;
        Ok(addr)
    }

    /// A request head longer than `MAX_REQUEST_HEAD_BYTES` gets `431` and no
    /// counters, whatever it carries, and a head of exactly the bound is
    /// still served.
    #[test]
    fn a_request_head_past_the_bound_is_refused() -> Result<(), TestError> {
        let addr = host_test_server(MetricsAccess {
            basic_auth: None,
            ..on_loopback()
        })?;
        let bound = usize::try_from(MAX_REQUEST_HEAD_BYTES)?;
        let head = |pad: usize| {
            format!(
                "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {}\r\n\r\n",
                "a".repeat(pad)
            )
        };
        let framing = head(0).len();

        let resp = http_request(addr, &head(bound))?;
        assert!(
            resp.starts_with("HTTP/1.1 431 "),
            "a head past the bound is refused: {:?}",
            &resp[..resp.len().min(80)]
        );
        assert!(!resp.contains("sipnab_"), "no counters: {resp:?}");

        let resp = http_request(addr, &head(bound - framing))?;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "a head of exactly the bound is served: {:?}",
            &resp[..resp.len().min(80)]
        );
        Ok(())
    }

    /// DNS rebinding: a page that points its own name at `127.0.0.1` sends
    /// `Host: <its name>`. That name gets `403` naming the flag, even with
    /// the right credential, so the page reads no counters; a request with
    /// no `Host`, or two, gets `400`. A loopback name passes the check and
    /// meets the credential check.
    #[test]
    fn a_host_not_on_the_allowlist_is_refused_before_the_credential() -> Result<(), TestError> {
        let addr = host_test_server(MetricsAccess {
            basic_auth: Some("user:pass".to_string()),
            ..on_loopback()
        })?;
        let port = addr.port();
        let creds = "Authorization: Basic dXNlcjpwYXNz\r\n";

        let resp = http_request(
            addr,
            &format!("GET /metrics HTTP/1.1\r\nHost: rebound.example:{port}\r\n{creds}\r\n"),
        )?;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "a rebound name is refused: {resp:?}"
        );
        assert!(
            resp.contains("--metrics-allowed-host rebound.example"),
            "the refusal names the flag that admits the name: {resp:?}"
        );
        assert!(!resp.contains("sipnab_"), "no counters leak: {resp:?}");

        let resp = http_request(addr, &format!("GET /metrics HTTP/1.0\r\n{creds}\r\n"))?;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "a request with no Host is refused: {resp:?}"
        );

        let resp = http_request(
            addr,
            &format!(
                "GET /metrics HTTP/1.1\r\nHost: localhost\r\nHost: rebound.example\r\n{creds}\r\n"
            ),
        )?;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "two Host headers are refused: {resp:?}"
        );

        let resp = http_request(
            addr,
            &format!("GET /metrics HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"),
        )?;
        assert!(
            resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "a loopback name reaches the credential check: {resp:?}"
        );
        Ok(())
    }

    /// A name on `--metrics-allowed-host` is served, and `*` serves every
    /// name.
    #[test]
    fn an_allowed_host_entry_is_served_and_star_disables_the_check() -> Result<(), TestError> {
        let addr = host_test_server(MetricsAccess {
            basic_auth: None,
            allowed_hosts: vec!["prometheus-target.example".to_string()],
            ..on_loopback()
        })?;
        let resp = http_request(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: prometheus-target.example:9090\r\n\r\n",
        )?;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "a listed name is served: {resp:?}"
        );

        let addr = host_test_server(MetricsAccess {
            basic_auth: None,
            allowed_hosts: vec!["*".to_string()],
            ..on_loopback()
        })?;
        let resp = http_request(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: anything.example\r\n\r\n",
        )?;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "`*` serves any name: {resp:?}"
        );
        Ok(())
    }

    /// The connection gate caps concurrent handlers: acquisitions beyond the
    /// limit are refused (returning `None`) so a burst of slow clients cannot
    /// exhaust threads, and a slot frees when its permit is dropped (SN-02).
    #[test]
    fn conn_gate_caps_and_releases() -> Result<(), TestError> {
        let gate = ConnGate::new(2);
        let p1 = gate.try_acquire().ok_or("first permit")?;
        let _p2 = gate.try_acquire().ok_or("second permit")?;
        assert!(
            gate.try_acquire().is_none(),
            "third over the cap is refused"
        );
        drop(p1);
        assert!(gate.try_acquire().is_some(), "a freed slot is reusable");
        Ok(())
    }

    /// The standalone metrics server must fail closed on a non-loopback
    /// bind when no Basic-auth credential is configured, matching the
    /// REST API and MCP HTTP transports (SN-02). Otherwise operational
    /// telemetry is published to the network unauthenticated.
    #[test]
    fn refuses_non_loopback_bind_without_auth() -> Result<(), TestError> {
        let bind: SocketAddr = "0.0.0.0:0".parse()?;
        let err = start_metrics_server(
            bind,
            Arc::new(RwLock::new(DialogStore::new(10, false))),
            Arc::new(RwLock::new(StreamStore::new(10))),
            MetricsAccess::default(),
            None,
            None,
            DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        )
        .err()
        .ok_or("non-loopback without auth must be refused")?;
        assert!(
            err.to_string().contains("non-loopback"),
            "error should explain the bind policy, got: {err}"
        );
        Ok(())
    }

    /// A credential alone does not open a non-loopback bind: it needs TLS or
    /// the option for plain HTTP as well.
    #[test]
    fn a_non_loopback_bind_with_auth_needs_tls_or_the_option() -> Result<(), TestError> {
        let bind: SocketAddr = "0.0.0.0:0".parse()?;
        for on_network in [false, true] {
            let handle = start_metrics_server(
                bind,
                Arc::new(RwLock::new(DialogStore::new(10, false))),
                Arc::new(RwLock::new(StreamStore::new(10))),
                MetricsAccess {
                    basic_auth: Some("user:pass".to_string()),
                    plain_http: crate::plain_http::PlainHttp {
                        on_network,
                        ..Default::default()
                    },
                    ..MetricsAccess::default()
                },
                None,
                None,
                DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            );
            assert_eq!(handle.is_ok(), on_network, "on_network: {on_network}");
        }
        Ok(())
    }

    /// Loopback binds never require auth (the common local-scrape case).
    #[test]
    fn allows_loopback_bind_without_auth() -> Result<(), TestError> {
        let handle = start_metrics_server(
            ephemeral(),
            Arc::new(RwLock::new(DialogStore::new(10, false))),
            Arc::new(RwLock::new(StreamStore::new(10))),
            on_loopback(),
            None,
            None,
            DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        );
        assert!(handle.is_ok(), "loopback without auth should start");
        Ok(())
    }

    /// Both scrape doors publish byte-identical exposition for one capture.
    ///
    /// The gate that did not exist while the two doors were two assemblers.
    /// `docs/prometheus-metrics.md` carried a table of four KNOWN
    /// disagreements rather than a fix: the dialog-state label's case, what
    /// `rtp_streams_active` counts, whether `rtp_streams_total` exists at all,
    /// and whether the capture-queue counters are real or a flat zero.
    ///
    /// The case one was live damage. The dashboards in `contrib/` query
    /// `state=~"trying|ringing|incall"`, so their "Active Dialogs" panel read
    /// empty against this server — indistinguishable from an idle switch.
    ///
    /// Compares the FORMATTED text, not the struct: the exposition is what a
    /// scrape target actually receives, and a difference that survives
    /// formatting is a difference an operator sees.
    ///
    /// ONE `for_scrape()` snapshot feeds both doors. Reading it twice made this
    /// test race every other test that decodes a frame, because those counters
    /// are process-global -- see `collect_metrics_onto`.
    #[test]
    fn both_scrape_doors_publish_identical_exposition() -> Result<(), TestError> {
        let ds = populated_dialog_store()?;
        let ss = populated_stream_store();
        let base = crate::output::prometheus::PrometheusMetrics::for_scrape();

        // This door.
        let standalone = crate::output::prometheus::format_metrics(&collect_metrics_onto(
            base.clone(),
            &ds,
            &ss,
            None,
        ));

        // The REST door, assembled the way `get_metrics` assembles it.
        let mut via_api = base;
        {
            let d = ds.read();
            let s = ss.read();
            crate::output::prometheus::populate_from_stores(&mut via_api, &d, &s);
        }
        let rest = crate::output::prometheus::format_metrics(&via_api);

        assert_eq!(
            standalone, rest,
            "the two scrape targets must publish the same series for the same \
             capture; a rule tuned on one has to hold on the other"
        );
        assert!(
            standalone.contains("sipnab_dialogs_total{state=\""),
            "and the comparison must actually cover the label that drifted: \
             {standalone}"
        );
        assert!(
            !standalone.contains("state=\"Completed\"") && !standalone.contains("state=\"Trying\""),
            "dialog-state labels are lowercase, which is what the shipped \
             dashboards query: {standalone}"
        );
        Ok(())
    }

    /// The two doors still agree when the capture tally MOVES between them.
    ///
    /// This is the CI failure of 2026-09-09 made deterministic. The counters
    /// `for_scrape()` reads are process-global, `cargo test` runs the library
    /// tests concurrently in one process, and
    /// `for_scrape_reads_the_process_tally` decodes seven frames of an
    /// unsupported link type as its whole point. When that landed between the
    /// two doors' snapshots, they published different
    /// `capture_undecodable_frames` families and the comparison failed with a
    /// ten kilobyte diff -- reading exactly like the drift it exists to catch,
    /// on a run where nothing had drifted.
    ///
    /// Interfering ON PURPOSE is what makes the fix checkable. Against a
    /// version that calls `for_scrape()` once per door this fails every time
    /// rather than once in a hundred runs.
    #[test]
    fn the_two_doors_agree_across_a_moving_capture_tally() -> Result<(), TestError> {
        let ds = populated_dialog_store()?;
        let ss = populated_stream_store();
        let base = crate::output::prometheus::PrometheusMetrics::for_scrape();

        let standalone = crate::output::prometheus::format_metrics(&collect_metrics_onto(
            base.clone(),
            &ds,
            &ss,
            None,
        ));

        // The interference, in the open: seven frames of a link type nothing
        // decodes, exactly as the other test produces them.
        let mut proc = crate::capture::PacketProcessor::new();
        for _ in 0..7 {
            let data = vec![0u8; 64];
            let n = data.len();
            proc.process(&crate::capture::Packet::new(
                chrono::Utc::now(),
                data,
                n,
                n,
                None,
                147,
            ));
        }

        let mut via_api = base;
        {
            let d = ds.read();
            let s = ss.read();
            crate::output::prometheus::populate_from_stores(&mut via_api, &d, &s);
        }
        let rest = crate::output::prometheus::format_metrics(&via_api);

        assert_eq!(
            standalone, rest,
            "the two doors describe one snapshot, so a capture that moves \
             between them must not make them disagree"
        );
        Ok(())
    }

    /// Collected metrics count the seeded dialog and the one active stream.
    #[test]
    fn collect_metrics_counts_dialogs_and_active_streams() -> Result<(), TestError> {
        let metrics = collect_metrics(&populated_dialog_store()?, &populated_stream_store(), None);
        // One INVITE dialog was inserted.
        assert!(metrics.messages_total.values().sum::<u64>() >= 1);
        assert!(!metrics.dialogs_total.is_empty());
        // `active` means ESTABLISHED -- a dialog claims the stream -- which is
        // the definition its sibling `rtp_streams_total{status="established"}`
        // uses. This server used to count `is_active()` instead, a 30-second
        // recency window, so one gauge name carried two populations depending
        // on which port you scraped. The fixture stream has no dialog, so it
        // is orphaned and the gauge is 0.
        assert_eq!(
            metrics.rtp_streams_active, 0,
            "an unclaimed stream is orphaned, not active"
        );
        assert_eq!(
            metrics.rtp_streams_total.get("orphaned").copied(),
            Some(1),
            "and it is counted as such, on this server too -- the family used \
             to be absent here entirely, so a panel built on it stayed blank"
        );
        Ok(())
    }

    /// The two dialog gauges are scraped as different numbers, and the
    /// exposition carries both series.
    ///
    /// One answered call and one ringing: 2 active dialogs, 1 call up. A
    /// fixture where the two coincided would pass against a build that
    /// assigned the same computation to both, which is the obvious way to get
    /// this wrong.
    #[test]
    fn collect_metrics_separates_active_dialogs_from_active_calls() -> Result<(), TestError> {
        let metrics = collect_metrics(&mixed_dialog_store()?, &populated_stream_store(), None);

        assert_eq!(
            metrics.dialogs_active, 2,
            "the answered call and the ringing one are both active dialogs"
        );
        assert_eq!(
            metrics.calls_active, 1,
            "only the answered call is a call that is up"
        );

        let output = crate::output::prometheus::format_metrics(&metrics);
        assert!(
            output.contains("sipnab_dialogs_active 2"),
            "exposition must carry the dialog gauge: {output}"
        );
        assert!(
            output.contains("sipnab_calls_active 1"),
            "exposition must carry the call gauge: {output}"
        );
        assert!(
            output.contains("# TYPE sipnab_dialogs_active gauge")
                && output.contains("# TYPE sipnab_calls_active gauge"),
            "both series must be typed as gauges, not counters: {output}"
        );
        Ok(())
    }

    /// A supplied capture meter reports queue depth; without one the gauge
    /// stays 0.
    #[test]
    fn collect_metrics_reports_capture_queue_depth() -> Result<(), TestError> {
        use crate::capture::channel::packet_channel;
        use crate::capture::packet::Packet;

        let (tx, rx) = packet_channel(8);
        let ts = chrono::DateTime::from_timestamp(0, 0).ok_or("from_timestamp() returned None")?;
        tx.send(Packet::new(ts, vec![0u8; 32], 32, 32, None, 1))
            .map_err(|e| format!("{e:?}"))?;
        tx.send(Packet::new(ts, vec![0u8; 32], 32, 32, None, 1))
            .map_err(|e| format!("{e:?}"))?;

        let m = collect_metrics(
            &populated_dialog_store()?,
            &populated_stream_store(),
            Some(&rx.meter()),
        );
        assert_eq!(m.capture_queue_depth_packets, 2);
        // Without a meter the gauge stays at its default 0.
        let m0 = collect_metrics(&populated_dialog_store()?, &populated_stream_store(), None);
        assert_eq!(m0.capture_queue_depth_packets, 0);
        Ok(())
    }

    /// The standalone server carries the capture-quality block too.
    ///
    /// It builds its own `PrometheusMetrics` rather than sharing the REST
    /// server's, so "the REST scrape has it" proves nothing here — and this
    /// is the server an operator points Prometheus at when running without
    /// `--api`.
    ///
    /// Like `for_scrape_loads_capture_quality`, the state is ESTABLISHED
    /// rather than read: comparing the collector's block against a second live
    /// `CaptureQuality::current()` compares two reads of a counter other tests
    /// move, which fails on interleaving and passes on a collector that had
    /// stopped reading.
    #[test]
    #[serial_test::serial(undecodable_tally)]
    fn collect_metrics_carries_capture_quality() -> Result<(), TestError> {
        crate::capture::reset_undecodable_frames();
        let mut proc = crate::capture::PacketProcessor::new();
        for _ in 0..2 {
            let data = vec![0u8; 64];
            let n = data.len();
            proc.process(&crate::capture::Packet::new(
                chrono::Utc::now(),
                data,
                n,
                n,
                None,
                147,
            ));
        }

        // The tally is process-global and every test that decodes a frame may
        // move it, not only the ones serialized on `undecodable_tally`; an
        // exact `== 2` failed under the full suite with 9. Bracket the read
        // instead: the collector's figure must lie between the counter just
        // before and just after it ran. A default (0) cannot, because the
        // "before" reading already holds the two frames recorded above.
        let before = crate::capture::undecodable_frames();
        let m = collect_metrics(&populated_dialog_store()?, &populated_stream_store(), None);
        let after = crate::capture::undecodable_frames();
        assert!(
            before >= 2,
            "precondition: the two frames were recorded ({before})"
        );
        assert!(
            (before..=after).contains(&m.capture_quality.undecodable_frames),
            "the standalone collector must read the live capture counters, \
             not a default: read {} outside {before}..={after}: {:?}",
            m.capture_quality.undecodable_frames,
            m.capture_quality
        );
        assert_ne!(
            m.capture_quality,
            crate::output::prometheus::CaptureQuality::default(),
            "a default block would publish zero over a lossy run"
        );

        let body = crate::output::prometheus::format_metrics(&m);
        for family in [
            "sipnab_capture_kernel_dropped_packets_total",
            "sipnab_capture_interface_dropped_packets_total",
            "sipnab_capture_invalid_timestamps_total",
            "sipnab_capture_quality_degraded",
        ] {
            assert!(body.contains(family), "{family} missing from the scrape");
        }
        crate::capture::reset_undecodable_frames();
        Ok(())
    }
}
