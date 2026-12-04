// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A client for the early-answer keep-alive checks: one HTTP/1.1 request
//! with a body the server answers before it reads that body, then a second
//! request on the same connection, plain or over TLS.
//!
//! A client such as Python's `requests` writes the head, writes the body,
//! then reads the answer, and keeps the connection for its next request
//! unless the answer says `Connection: close`. A server that answers early,
//! leaves the body unread and then closes the connection without saying so
//! fails that next request: the client reads a reset or, over TLS, an end of
//! stream without `close_notify`. The checks here make the same moves and
//! report what the server did, so a test can hold the one safe rule: an
//! answer either says `Connection: close` and the connection then ends
//! cleanly (a FIN, and `close_notify` over TLS), or it does not, and the
//! second request on that connection is answered.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// How the client reaches the server.
#[derive(Clone)]
pub enum Wire {
    /// Plain HTTP.
    Plain,
    /// HTTPS, trusting only this CA.
    Tls(rustls::pki_types::CertificateDer<'static>),
}

/// How the body of the first request goes on the wire.
#[derive(Clone, Copy, Debug)]
pub enum Body {
    /// No body and no `Content-Length`.
    None,
    /// `Content-Length: n`, the head and the body in two writes.
    Length(usize),
    /// `Content-Length: n`, the head and the body in one write.
    LengthOneWrite(usize),
    /// `Transfer-Encoding: chunked`, `n` bytes in 16 KiB chunks.
    Chunked(usize),
    /// `Content-Length: n` and `Expect: 100-continue`: the body is sent
    /// only after a `100 Continue`; a final answer before it means the body
    /// is never sent, as RFC 9110 section 10.1.1 lets a client do.
    ExpectContinue(usize),
    /// `Content-Length: declared`, of which only `sent` bytes are written
    /// before the client reads: a body too large to send whole.
    Partial {
        /// The length the head declares.
        declared: usize,
        /// The bytes written before reading.
        sent: usize,
    },
}

/// One request: the request line's method and target, and header lines
/// beyond `Host`, `Content-Length` and `Transfer-Encoding`.
#[derive(Clone, Debug)]
pub struct Request {
    /// For example `POST /v1/persistence`.
    pub line: String,
    /// Extra header lines.
    pub headers: Vec<(String, String)>,
    /// The body and how it is sent.
    pub body: Body,
    /// The body's bytes when they are given, rather than filler; set by
    /// [`Request::with_body`].
    pub fixed: Option<Vec<u8>>,
}

impl Request {
    /// A request `line` with `body` and no extra headers.
    pub fn new(line: &str, body: Body) -> Self {
        Self {
            line: line.to_string(),
            headers: Vec::new(),
            body,
            fixed: None,
        }
    }

    /// This request with `bytes` as its body, sent in the head's write.
    pub fn with_body(mut self, bytes: &[u8]) -> Self {
        self.body = Body::LengthOneWrite(bytes.len());
        self.fixed = Some(bytes.to_vec());
        self
    }

    /// The bytes of a body sent in the head's write.
    fn one_write_body(&self) -> Vec<u8> {
        match (&self.fixed, self.body) {
            (Some(bytes), _) => bytes.clone(),
            (None, Body::LengthOneWrite(n)) => filler(n),
            (None, _) => Vec::new(),
        }
    }

    /// This request with one more header line.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

/// One response as the client read it.
#[derive(Debug, Clone)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The header block, status line included.
    pub head: String,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// The value of header `name`, if the head carries it.
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            l.split_once(':').and_then(|(k, v)| {
                k.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| v.trim().to_string())
            })
        })
    }

    /// Whether the answer says the connection ends after it.
    pub fn says_close(&self) -> bool {
        self.header("connection")
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
    }
}

/// What happened on the connection after the first answer.
#[derive(Debug)]
pub enum After {
    /// The answer said `Connection: close` and the server then ended the
    /// connection cleanly: a FIN, after `close_notify` over TLS.
    CleanClose,
    /// The answer said `Connection: close`, and the connection ended in a
    /// way a client reports as an error (a reset, or no `close_notify`).
    DirtyClose(String),
    /// The answer kept the connection, and the second request on it was
    /// answered with this response.
    Answered(Response),
    /// The answer kept the connection, and the second request on it failed.
    ReuseFailed(String),
}

/// What one check saw.
#[derive(Debug)]
pub struct Outcome {
    /// The first answer, or what kept the client from reading one.
    pub first: Result<Response, String>,
    /// What followed it; `None` when there was no first answer.
    pub after: Option<After>,
}

/// A connection, plain or TLS, as one read and write stream.
trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// Connect to `addr` over `wire`, with `timeout` on every read and write.
fn connect(addr: &str, wire: &Wire, timeout: Duration) -> Result<Box<dyn Stream>, String> {
    let port = addr.rsplit_once(':').map(|(_, p)| p).unwrap_or_default();
    let target = format!("127.0.0.1:{port}");
    let sock = TcpStream::connect(&target).map_err(|e| format!("connect {target}: {e}"))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    match wire {
        Wire::Plain => Ok(Box::new(sock)),
        Wire::Tls(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(ca.clone())
                .map_err(|e| format!("trust store: {e}"))?;
            // As tls_pki::provider(), which this file cannot mount: the
            // aws-lc-rs provider every test peer uses.
            let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("protocol versions: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from("127.0.0.1")
                .map_err(|e| format!("server name: {e}"))?;
            let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
                .map_err(|e| format!("client: {e}"))?;
            Ok(Box::new(rustls::StreamOwned::new(conn, sock)))
        }
    }
}

/// The bytes of a body of `n` bytes: printable, so a server that reads it as
/// a request line says so in its answer rather than failing on binary.
fn filler(n: usize) -> Vec<u8> {
    b"0123456789abcdef"
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

/// The head of `req` for `host`, ending in the blank line. A `Host` line in
/// `req.headers` replaces the one naming `host`.
fn head_of(req: &Request, host: &str) -> String {
    let mut out = format!("{} HTTP/1.1\r\n", req.line);
    if !req
        .headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("host"))
    {
        out.push_str(&format!("Host: {host}\r\n"));
    }
    for (name, value) in &req.headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    match req.body {
        Body::None => {}
        Body::Length(n) | Body::LengthOneWrite(n) => {
            out.push_str(&format!("Content-Length: {n}\r\n"));
        }
        Body::Chunked(_) => out.push_str("Transfer-Encoding: chunked\r\n"),
        Body::ExpectContinue(n) => {
            out.push_str(&format!("Content-Length: {n}\r\nExpect: 100-continue\r\n"));
        }
        Body::Partial { declared, .. } => {
            out.push_str(&format!("Content-Length: {declared}\r\n"));
        }
    }
    out.push_str("\r\n");
    out
}

/// Read bytes into `buf` until it holds a full header block; the index just
/// past the blank line.
fn read_head(s: &mut dyn Stream, buf: &mut Vec<u8>) -> Result<usize, String> {
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok(i + 4);
        }
        match s.read(&mut chunk) {
            Ok(0) => {
                return Err(format!(
                    "end of stream before a full answer ({} bytes: {:?})",
                    buf.len(),
                    String::from_utf8_lossy(buf)
                ));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(format!("read: {e} (kind {:?})", e.kind())),
        }
    }
}

/// Read until `buf` holds at least `want` bytes.
fn fill(s: &mut dyn Stream, buf: &mut Vec<u8>, want: usize) -> Result<(), String> {
    let mut chunk = [0u8; 8192];
    while buf.len() < want {
        match s.read(&mut chunk) {
            Ok(0) => return Err("end of stream inside an answer's body".to_string()),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(format!("read inside a body: {e} (kind {:?})", e.kind())),
        }
    }
    Ok(())
}

/// Read one response, skipping `100 Continue` when `skip_continue` is set;
/// bytes read past it stay in `buf`.
fn read_response(
    s: &mut dyn Stream,
    buf: &mut Vec<u8>,
    skip_continue: bool,
) -> Result<Response, String> {
    loop {
        let end = read_head(s, buf)?;
        let head = String::from_utf8_lossy(&buf[..end - 4]).into_owned();
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| format!("no status line: {head:?}"))?;
        buf.drain(..end);
        let mut resp = Response {
            status,
            head,
            body: Vec::new(),
        };
        if status == 100 && skip_continue {
            continue;
        }
        if let Some(len) = resp.header("content-length") {
            let len: usize = len.parse().map_err(|e| format!("Content-Length: {e}"))?;
            fill(s, buf, len)?;
            resp.body = buf.drain(..len).collect();
        } else if resp
            .header("transfer-encoding")
            .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
        {
            loop {
                let line_end = loop {
                    if let Some(i) = buf.windows(2).position(|w| w == b"\r\n") {
                        break i;
                    }
                    let have = buf.len();
                    fill(s, buf, have + 1)?;
                };
                let size_text = String::from_utf8_lossy(&buf[..line_end]).into_owned();
                let size =
                    usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                        .map_err(|e| format!("chunk size {size_text:?}: {e}"))?;
                buf.drain(..line_end + 2);
                fill(s, buf, size + 2)?;
                resp.body.extend(buf.drain(..size));
                buf.drain(..2);
                if size == 0 {
                    break;
                }
            }
        }
        return Ok(resp);
    }
}

/// Write the first request's body as `body` says, after its head.
fn write_body(s: &mut dyn Stream, body: Body) -> Result<(), String> {
    let w = |s: &mut dyn Stream, bytes: &[u8]| {
        s.write_all(bytes)
            .and_then(|()| s.flush())
            .map_err(|e| format!("write the body: {e} (kind {:?})", e.kind()))
    };
    match body {
        Body::None | Body::LengthOneWrite(_) | Body::ExpectContinue(_) => Ok(()),
        Body::Length(n) => w(s, &filler(n)),
        Body::Partial { sent, .. } => w(s, &filler(sent)),
        Body::Chunked(n) => {
            let data = filler(n);
            for part in data.chunks(16 * 1024) {
                w(s, format!("{:x}\r\n", part.len()).as_bytes())?;
                w(s, part)?;
                w(s, b"\r\n")?;
            }
            w(s, b"0\r\n\r\n")
        }
    }
}

/// Send `first`, read its answer, then follow the one safe rule: when the
/// answer says `Connection: close`, read to the end and report how the
/// connection ended; otherwise send `second` on the same connection and
/// report its answer.
///
/// # Arguments
///
/// * `addr` — `host:port` of the listener; the client connects to
///   `127.0.0.1` on that port.
/// * `wire` — plain or TLS.
/// * `first` — the request the server is expected to answer early.
/// * `second` — the request sent on the same connection after it.
/// * `timeout` — the bound on every read and write.
///
/// # Errors
///
/// The connection or TLS setup failed before any request was sent.
pub fn refuse_then_reuse(
    addr: &str,
    wire: &Wire,
    first: &Request,
    second: &Request,
    timeout: Duration,
) -> Result<Outcome, String> {
    let mut s = connect(addr, wire, timeout)?;
    let host = format!(
        "127.0.0.1:{}",
        addr.rsplit_once(':').map(|(_, p)| p).unwrap_or_default()
    );
    let mut wire_out = head_of(first, &host).into_bytes();
    wire_out.extend_from_slice(&first.one_write_body());
    let written = s
        .write_all(&wire_out)
        .and_then(|()| s.flush())
        .map_err(|e| format!("write the head: {e}"))
        .and_then(|()| write_body(s.as_mut(), first.body));
    // A partial body is one the server is expected to refuse before the
    // client is done: like curl, read the answer even when the write failed.
    if let Err(e) = written
        && !matches!(first.body, Body::Partial { .. })
    {
        return Ok(Outcome {
            first: Err(e),
            after: None,
        });
    }
    let mut buf = Vec::new();
    let skip_continue = matches!(first.body, Body::ExpectContinue(_));
    let resp = match read_response(s.as_mut(), &mut buf, false) {
        // The server asked for the body: send it, then read the answer.
        Ok(r) if r.status == 100 && skip_continue => {
            if let Body::ExpectContinue(n) = first.body
                && let Err(e) = s
                    .write_all(&filler(n))
                    .and_then(|()| s.flush())
                    .map_err(|e| format!("write the body after 100: {e}"))
            {
                return Ok(Outcome {
                    first: Err(e),
                    after: None,
                });
            }
            read_response(s.as_mut(), &mut buf, true)
        }
        other => other,
    };
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            return Ok(Outcome {
                first: Err(e),
                after: None,
            });
        }
    };
    let after = if resp.says_close() {
        let mut rest = Vec::new();
        match s.read_to_end(&mut rest) {
            Ok(_) => After::CleanClose,
            Err(e) => After::DirtyClose(format!("{e} (kind {:?})", e.kind())),
        }
    } else {
        let mut out = head_of(second, &host).into_bytes();
        out.extend_from_slice(&second.one_write_body());
        if let Body::Length(n) = second.body {
            out.extend_from_slice(&filler(n));
        }
        match s.write_all(&out).and_then(|()| s.flush()) {
            Err(e) => After::ReuseFailed(format!(
                "write the second request: {e} (kind {:?})",
                e.kind()
            )),
            Ok(()) => match read_response(s.as_mut(), &mut buf, false) {
                Ok(r) => After::Answered(r),
                Err(e) => After::ReuseFailed(format!("the second answer: {e}")),
            },
        }
    };
    Ok(Outcome {
        first: Ok(resp),
        after: Some(after),
    })
}

/// Assert `outcome` keeps the one safe rule: the first answer has status
/// `status`, and either it says `Connection: close` and the connection
/// then ends cleanly, or the second request on the connection is answered
/// with `second_status`.
///
/// # Returns
///
/// The first answer, for further checks.
///
/// # Errors
///
/// The rule does not hold; the message names what the client saw.
pub fn assert_safe(
    what: &str,
    outcome: Outcome,
    status: u16,
    second_status: u16,
) -> Result<Response, String> {
    let first = outcome
        .first
        .map_err(|e| format!("{what}: the client got no first answer: {e}"))?;
    if first.status != status {
        return Err(format!(
            "{what}: the first answer is {}, expected {status}:\n{}",
            first.status, first.head
        ));
    }
    match outcome.after {
        Some(After::CleanClose) => Ok(first),
        Some(After::Answered(r)) if r.status == second_status => Ok(first),
        Some(After::Answered(r)) => Err(format!(
            "{what}: the answer kept the connection, and the second request on it \
             was answered {} rather than {second_status}: the unread body was read \
             as a request\nfirst:\n{}\nsecond:\n{}\n{}",
            r.status,
            first.head,
            r.head,
            String::from_utf8_lossy(&r.body)
        )),
        Some(After::ReuseFailed(e)) => Err(format!(
            "{what}: the answer kept the connection (no Connection: close), and the \
             next request on it failed: {e}\nfirst:\n{}",
            first.head
        )),
        Some(After::DirtyClose(e)) => Err(format!(
            "{what}: the answer said Connection: close, and the connection then \
             ended uncleanly: {e}\nfirst:\n{}",
            first.head
        )),
        None => Err(format!("{what}: no outcome after the first answer")),
    }
}
