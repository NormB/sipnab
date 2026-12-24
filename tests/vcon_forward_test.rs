// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The vCon forwarder (`--vcon-forward`), driven against a fake store.
//!
//! Every test here talks to a store this file runs itself: a
//! `std::net::TcpListener` on `127.0.0.1` that records each request and
//! answers as its script says. No test contacts the internet.
//!
//! Two layers. Most tests drive [`Forwarder`] in-process, one pass at a time,
//! so a test can step the clock and change the spool between passes. The
//! tests at the end run the `sipnab` binary, because exit codes, log lines,
//! SIGTERM and the refusal of a capture flag exist only at that level.
//!
//! The whole file is gated: the forwarder is part of the non-default `vcon`
//! feature.

#![cfg(all(feature = "vcon", unix))]

#[path = "support/secret_file.rs"]
mod secret_file;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sipnab::app::vcon_forward::{
    AuthHeader, BackoffPolicy, Endpoint, ForwardSettings, Forwarder, ReadLimits, StoreKind, UrlUse,
    backoff_delay,
};
use sipnab::config::{FORWARD_BACKOFF_CAP, FORWARD_BACKOFF_FIRST, FORWARD_MAX_ERROR_BODY};

include!("support/timeout.rs");

#[path = "../src/test_prereq.rs"]
mod test_prereq;
#[path = "support/tls_pki.rs"]
mod tls_pki;

#[path = "support/ports.rs"]
mod ports;

/// Any error, boxed, so `?` works on every error type alike.
type TestError = Box<dyn std::error::Error>;

/// The secret every test's auth file carries. Built at run time so no scanner
/// reads a literal credential here.
fn secret() -> String {
    format!("vcs_test_{}", "4f1d9e0c7b3a")
}

/// One request the fake store received.
#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Recorded {
    /// Every value of header `name`, compared case-insensitively.
    fn header(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// What the fake store does with one request.
enum Reply {
    /// Answer this status with this body.
    Status(u16, String),
    /// Read the request and say nothing, for this long.
    Silence(Duration),
    /// Answer with these bytes exactly: status line, headers and body.
    Raw(String),
    /// Read the request and say nothing until the client hangs up, or
    /// [`HOLD_CEILING`] has passed; record which in the watch.
    HoldUntilHangUp(Arc<HangUpWatch>),
}

/// How long a [`Reply::HoldUntilHangUp`] store holds a connection whose
/// client never hangs up: far past any timeout a test sets, so it only ends a
/// test whose client waits for ever.
const HOLD_CEILING: Duration = Duration::from_secs(60);

/// How a held connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HoldEnd {
    /// The client closed its end first.
    HungUp,
    /// The store held to its ceiling with the client still waiting.
    Outlasted,
}

/// Where a store that holds its connections records how each one ended.
#[derive(Default)]
struct HangUpWatch {
    ends: Mutex<Vec<HoldEnd>>,
    ended: parking_lot::Condvar,
}

impl HangUpWatch {
    /// Record how a held connection ended.
    fn record(&self, end: HoldEnd) {
        self.ends.lock().push(end);
        self.ended.notify_all();
    }

    /// The end of the first held connection, waiting up to `ceiling` for it.
    fn first_end(&self, ceiling: Duration) -> Option<HoldEnd> {
        let deadline = Instant::now() + ceiling;
        let mut ends = self.ends.lock();
        while ends.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            let _ = self.ended.wait_for(&mut ends, left);
        }
        ends.first().copied()
    }
}

/// Hold `stream` until its peer hangs up or `ceiling` passes. A read that
/// times out (the socket's read timeout) is not an end; a read of 0 or a
/// reset is the hang-up, and so is any byte, since a client that writes
/// after its request has given up on the answer.
fn hold_until_hang_up(stream: &mut impl Read, ceiling: Duration) -> HoldEnd {
    let until = Instant::now() + ceiling;
    let mut byte = [0u8; 1];
    while Instant::now() < until {
        match stream.read(&mut byte) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            _ => return HoldEnd::HungUp,
        }
    }
    HoldEnd::Outlasted
}

/// The script: the request and its 0-based index in, the reply out.
type Script = dyn Fn(&Recorded, usize) -> Reply + Send + Sync;

/// A store on `127.0.0.1` that records every request and answers by script.
struct FakeStore {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
}

impl FakeStore {
    /// Plain HTTP.
    fn start(
        script: impl Fn(&Recorded, usize) -> Reply + Send + Sync + 'static,
    ) -> Result<Self, TestError> {
        Self::start_with(Arc::new(script), None)
    }

    /// HTTPS with this server configuration when `tls` is set.
    fn start_with(
        script: Arc<Script>,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Result<Self, TestError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log, halt) = (requests.clone(), stop.clone());
        std::thread::spawn(move || {
            while !halt.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = serve_one(sock, tls.clone(), &log, script.as_ref());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Ok(Self {
            addr,
            requests,
            stop,
        })
    }

    /// Everything received so far.
    fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().clone()
    }

    /// `http://127.0.0.1:<port><path>`.
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for FakeStore {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Read one request from `sock`, record it, and answer it.
fn serve_one(
    sock: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    log: &Mutex<Vec<Recorded>>,
    script: &Script,
) -> Result<(), TestError> {
    sock.set_read_timeout(Some(Duration::from_secs(10)))?;
    match tls {
        Some(cfg) => {
            let conn = rustls::ServerConnection::new(cfg)?;
            let mut stream = rustls::StreamOwned::new(conn, sock);
            exchange(&mut stream, log, script)
        }
        None => {
            let mut stream = sock;
            exchange(&mut stream, log, script)
        }
    }
}

/// The HTTP half of [`serve_one`], over either stream.
fn exchange(
    stream: &mut (impl Read + Write),
    log: &Mutex<Vec<Recorded>>,
    script: &Script,
) -> Result<(), TestError> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte)? == 0 {
            return Ok(());
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default().to_string();
    let target = first.next().unwrap_or_default().to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    let len = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    let req = Recorded {
        method,
        target,
        headers,
        body,
    };
    let index = {
        let mut held = log.lock();
        held.push(req.clone());
        held.len() - 1
    };
    match script(&req, index) {
        Reply::Status(code, text) => {
            let answer = format!(
                "HTTP/1.1 {code} Scripted\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
            stream.write_all(answer.as_bytes())?;
            stream.flush()?;
        }
        Reply::Silence(d) => std::thread::sleep(d),
        Reply::HoldUntilHangUp(watch) => watch.record(hold_until_hang_up(stream, HOLD_CEILING)),
        Reply::Raw(text) => {
            stream.write_all(text.as_bytes())?;
            stream.flush()?;
        }
    }
    Ok(())
}

/// A synthetic container in sipnab's shape: two parties, an observer, and
/// the given dialog objects. Not a capture of anyone's call.
///
/// A `uuid` that is not one is the end of one, so a test can name its
/// container in a few characters and the forwarder's own check passes it.
fn container(uuid: &str, dialog: &str) -> String {
    let uuid = if uuid.len() == 36 {
        uuid.to_owned()
    } else {
        let end: String = uuid.chars().filter(char::is_ascii_hexdigit).collect();
        format!("018bcfe5-6800-8a6b-a667-{end:0>12}")
    };
    format!(
        r#"{{"vcon":"0.4.0","uuid":"{uuid}","created_at":"2026-10-07T12:00:00+00:00","extensions":["sip-signaling","CC"],"parties":[{{"tel":"+15550100001","validation":"none"}},{{"tel":"+15550100002","validation":"none"}},{{"validation":"none","role":"observer"}}],"dialog":[{dialog}],"attachments":[],"analysis":[]}}"#
    )
}

/// The end of the uuid of a container a scripted store refuses.
const REFUSE_ME: &str = "deadbeefdead";

/// A recording Dialog Object, the kind `--retain-audio` makes sipnab write.
const RECORDING: &str = r#"{"type":"recording","parties":[0,1],"start":"2026-10-07T12:00:00+00:00","mediatype":"audio/x-wav","encoding":"base64url","body":"UklGRg"}"#;

/// The Dialog Object sipnab writes when the run kept no audio.
const NO_CONTENT: &str =
    r#"{"type":"recording","parties":[0,1],"start":"2026-10-07T12:00:00+00:00"}"#;

/// A spool with an auth file beside it, and the settings that forward it.
struct Rig {
    dir: tempfile::TempDir,
    settings: ForwardSettings,
}

impl Rig {
    /// A rig whose auth file holds `header_name: <secret>`.
    fn new(url: &str, header_name: &str) -> Result<Self, TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool)?;
        let auth_file = dir.path().join("auth");
        std::fs::write(&auth_file, format!("{header_name}: {}\n", secret()))?;
        std::fs::set_permissions(&auth_file, std::fs::Permissions::from_mode(0o600))?;
        let settings = ForwardSettings {
            done_dir: spool.join("delivered"),
            failed_dir: spool.join("failed"),
            spool,
            url: Endpoint::parse(url, UrlUse::FORWARDER, true)?,
            allow_http: true,
            replace_url: None,
            auth: AuthHeader::read_file(&auth_file)?,
            timeout: Duration::from_secs(5),
            ca: None,
            extra_ca: None,
            client_cert: None,
            client_key: None,
            kind: StoreKind::Generic,
            backoff: BackoffPolicy::default(),
            limits: ReadLimits::default(),
            scitt: None,
            content_type: "application/json".into(),
        };
        Ok(Self { dir, settings })
    }

    fn spool(&self) -> &Path {
        &self.settings.spool
    }

    fn auth_file(&self) -> PathBuf {
        self.dir.path().join("auth")
    }

    /// Put a container in the spool the way sipnab does: stage, rename.
    fn drop_in(&self, name: &str, bytes: &str) -> Result<(), TestError> {
        let staged = self.spool().join(format!(".{name}.partial"));
        std::fs::write(&staged, bytes)?;
        std::fs::rename(&staged, self.spool().join(name))?;
        Ok(())
    }

    /// [`Self::drop_in`] for bytes that are not text: a gzip format vCon.
    fn drop_in_bytes(&self, name: &str, bytes: &[u8]) -> Result<(), TestError> {
        let staged = self.spool().join(format!(".{name}.partial"));
        std::fs::write(&staged, bytes)?;
        std::fs::rename(&staged, self.spool().join(name))?;
        Ok(())
    }

    fn forwarder(&self) -> Result<Forwarder, TestError> {
        Ok(Forwarder::new(self.settings.clone())?)
    }
}

/// A stop check that never asks the forwarder to stop.
fn never() -> bool {
    false
}

// ── Delivery ────────────────────────────────────────────────────────────

/// A 201 delivers: the body is the file's bytes exactly, typed as JSON,
/// carrying sipnab's User-Agent and the one auth header from the file, and the
/// container moves to the delivered directory under its own name.
#[test]
fn a_container_is_posted_byte_for_byte_with_one_auth_header() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, "{}".into()))?;
    let rig = Rig::new(
        &store.url("/vcon/external-ingress?ingress_list=sipnab"),
        "x-conserver-api-token",
    )?;
    let bytes = container("018bcfe5-6800-8a6b-a667-78f1c5213800", RECORDING);
    rig.drop_in("call-1-0123456789abcdef.vcon.json", &bytes)?;

    let report = rig.forwarder()?.pass(Instant::now(), &never);

    let seen = store.requests();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let req = &seen[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.target, "/vcon/external-ingress?ingress_list=sipnab");
    assert_eq!(req.body, bytes.as_bytes(), "the container was rewritten");
    assert_eq!(req.header("content-type"), ["application/json"]);
    assert_eq!(
        req.header("user-agent"),
        [format!("sipnab/{}", env!("CARGO_PKG_VERSION")).as_str()]
    );
    assert_eq!(req.header("x-conserver-api-token"), [secret().as_str()]);
    assert!(req.header("authorization").is_empty());
    assert_eq!(report.delivered, ["call-1-0123456789abcdef.vcon.json"]);
    let moved = rig
        .settings
        .done_dir
        .join("call-1-0123456789abcdef.vcon.json");
    assert_eq!(std::fs::read_to_string(moved)?, bytes);
    assert!(
        !rig.spool()
            .join("call-1-0123456789abcdef.vcon.json")
            .exists()
    );
    Ok(())
}

/// A 204 delivers too, and an `Authorization: Bearer` file is sent as that
/// header.
#[test]
fn a_204_delivers_and_a_bearer_header_is_sent_as_written() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(204, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    let bytes = container("018bcfe5-6800-8a6b-a667-78f1c5213801", RECORDING);
    rig.drop_in("b.vcon.json", &bytes)?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    let seen = store.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].header("authorization"), [secret().as_str()]);
    assert_eq!(report.delivered, ["b.vcon.json"]);
    Ok(())
}

/// A dot-prefixed staging file and a name that does not end in `.json` are
/// never sent, and stay where they are.
#[test]
fn staging_files_and_other_names_are_never_sent() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    let bytes = container("018bcfe5-6800-8a6b-a667-78f1c5213802", RECORDING);
    std::fs::write(rig.spool().join(".x.vcon.json.partial"), &bytes)?;
    std::fs::write(rig.spool().join(".hidden.vcon.json"), &bytes)?;
    std::fs::write(rig.spool().join("notes.txt"), "not a container")?;
    std::fs::write(rig.spool().join("SHA256SUMS"), "")?;
    rig.drop_in("c.vcon.json", &bytes)?;

    let report = rig.forwarder()?.pass(Instant::now(), &never);

    assert_eq!(store.requests().len(), 1);
    assert_eq!(report.delivered, ["c.vcon.json"]);
    for left in [
        ".x.vcon.json.partial",
        ".hidden.vcon.json",
        "notes.txt",
        "SHA256SUMS",
    ] {
        assert!(rig.spool().join(left).exists(), "{left} was moved");
    }
    Ok(())
}

// ── Retry ───────────────────────────────────────────────────────────────

/// A 5xx keeps the container in the spool and backs it off, and the next
/// container is still delivered in the same pass. The retry waits for its
/// delay, and then goes out again.
#[test]
fn a_5xx_keeps_the_file_backs_off_and_does_not_wedge_the_next() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| {
        if String::from_utf8_lossy(&req.body).contains("5555") {
            Reply::Status(503, "busy".into())
        } else {
            Reply::Status(201, String::new())
        }
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("a.vcon.json", &container("5555", RECORDING))?;
    rig.drop_in("b.vcon.json", &container("018bcfe5-1", RECORDING))?;
    let mut fwd = rig.forwarder()?;
    let t0 = Instant::now();

    let first = fwd.pass(t0, &never);
    assert_eq!(first.delivered, ["b.vcon.json"]);
    assert_eq!(first.waiting, ["a.vcon.json"]);
    assert!(rig.spool().join("a.vcon.json").exists());
    assert_eq!(store.requests().len(), 2);

    let delay = backoff_delay(
        1,
        FORWARD_BACKOFF_FIRST.default,
        FORWARD_BACKOFF_CAP.default,
    );
    let early = fwd.pass(t0 + delay / 2, &never);
    assert_eq!(store.requests().len(), 2, "retried before its delay");
    assert_eq!(early.waiting, ["a.vcon.json"]);

    fwd.pass(t0 + delay + Duration::from_millis(1), &never);
    assert_eq!(store.requests().len(), 3, "not retried after its delay");
    Ok(())
}

/// A store nobody listens on keeps the container for a later pass.
#[test]
fn an_unreachable_store_keeps_the_file() -> Result<(), TestError> {
    let closed = ports::refused_tcp_port()?;
    let rig = Rig::new(
        &format!("http://{}/v1/vcons", closed.addr()),
        "Authorization",
    )?;
    rig.drop_in("d.vcon.json", &container("018bcfe5-2", RECORDING))?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    assert_eq!(report.waiting, ["d.vcon.json"]);
    assert!(report.delivered.is_empty() && report.refused.is_empty());
    assert!(rig.spool().join("d.vcon.json").exists());
    Ok(())
}

/// A store that accepts the request and never answers is given up on after
/// the timeout, and the container stays for a later pass.
///
/// The store holds the connection until the client hangs up, so that the
/// client gave up is an event the store records, not a reading of the clock:
/// a client that waits for ever is held to [`HOLD_CEILING`] and the store
/// records `Outlasted`. Which timeout the client used (the 500 ms set here,
/// not the rig's 5 s) can only be told by time, so that one bound stays,
/// scaled by `SIPNAB_TEST_TIMEOUT_SCALE` and eight times the timeout (it was
/// a fixed 4 s against a store that slept 8 s).
#[test]
fn a_store_that_never_answers_times_out_and_keeps_the_file() -> Result<(), TestError> {
    let watch = Arc::new(HangUpWatch::default());
    let held = watch.clone();
    let store = FakeStore::start(move |_, _| Reply::HoldUntilHangUp(held.clone()))?;
    let mut rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.settings.timeout = Duration::from_millis(500);
    rig.drop_in("e.vcon.json", &container("018bcfe5-3", RECORDING))?;
    let started = Instant::now();
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    let took = started.elapsed();
    assert_eq!(
        watch.first_end(HOLD_CEILING),
        Some(HoldEnd::HungUp),
        "the client did not give up on a store that never answers"
    );
    assert!(
        took < test_timeout(4),
        "the 500 ms timeout was not the one used: the pass took {took:?}"
    );
    assert_eq!(report.waiting, ["e.vcon.json"], "the container waits");
    assert!(
        rig.spool().join("e.vcon.json").exists(),
        "the container stays in the spool"
    );
    Ok(())
}

/// A held connection whose client closes is recorded as hung up.
#[test]
fn a_held_connection_records_the_clients_hang_up() -> Result<(), TestError> {
    let watch = Arc::new(HangUpWatch::default());
    let held = watch.clone();
    let store = FakeStore::start(move |_, _| Reply::HoldUntilHangUp(held.clone()))?;
    let mut client = TcpStream::connect(store.addr)?;
    client.write_all(b"POST /v1/vcons HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
    // The request is recorded before the hold begins; then the client goes.
    let recorded_by = Instant::now() + HOLD_CEILING;
    while store.requests().is_empty() && Instant::now() < recorded_by {
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(client);
    assert_eq!(
        watch.first_end(HOLD_CEILING),
        Some(HoldEnd::HungUp),
        "a client that closed is a hang-up"
    );
    Ok(())
}

/// A client that keeps waiting is outlasted at the ceiling, which is what
/// a test reads as "the client never gave up".
#[test]
fn a_held_connection_outlasts_a_client_that_keeps_waiting() -> Result<(), TestError> {
    let (server, client) = {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        (listener.accept()?.0, client)
    };
    server.set_read_timeout(Some(Duration::from_millis(20)))?;
    let mut server = server;
    let began = Instant::now();
    let end = hold_until_hang_up(&mut server, Duration::from_millis(100));
    assert_eq!(
        end,
        HoldEnd::Outlasted,
        "an open, silent client is outlasted"
    );
    assert!(
        began.elapsed() >= Duration::from_millis(100),
        "the hold lasted its ceiling"
    );
    drop(client);
    Ok(())
}

/// A client that writes after its request has given up on the answer: a
/// hang-up too.
#[test]
fn a_client_that_writes_during_the_hold_has_given_up() -> Result<(), TestError> {
    let mut stream: &[u8] = b"x";
    assert_eq!(
        hold_until_hang_up(&mut stream, HOLD_CEILING),
        HoldEnd::HungUp,
        "a byte ends the hold"
    );
    Ok(())
}

/// A watch with nothing recorded answers `None` at its ceiling.
#[test]
fn a_watch_with_no_end_answers_none() {
    let watch = HangUpWatch::default();
    assert_eq!(
        watch.first_end(Duration::from_millis(20)),
        None,
        "nothing was held, so nothing ended"
    );
}

// ── Refusal ─────────────────────────────────────────────────────────────

/// A 4xx moves the container to the failed directory beside a record of the
/// status and the store's answer. The answer is bounded, and the auth value
/// is removed from it even when the store echoes the request's headers.
#[test]
fn a_4xx_moves_to_failed_with_a_bounded_record_and_no_secret() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| {
        let echoed: String = req
            .headers
            .iter()
            .map(|(n, v)| format!("{n}: {v}\n"))
            .collect();
        Reply::Status(400, format!("bad vCon\n{echoed}{}", "x".repeat(20_000)))
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("f.vcon.json", &container("018bcfe5-4", RECORDING))?;

    let report = rig.forwarder()?.pass(Instant::now(), &never);

    assert_eq!(report.refused, ["f.vcon.json"]);
    assert!(rig.settings.failed_dir.join("f.vcon.json").exists());
    assert!(!rig.spool().join("f.vcon.json").exists());
    let record_text =
        std::fs::read_to_string(rig.settings.failed_dir.join("f.vcon.json.error.json"))?;
    assert!(!record_text.contains(&secret()), "{record_text}");
    let record: serde_json::Value = serde_json::from_str(&record_text)?;
    assert_eq!(record["status"], 400);
    let body = record["body"].as_str().ok_or("no body")?;
    assert!(body.starts_with("bad vCon"), "{body}");
    let most = usize::try_from(FORWARD_MAX_ERROR_BODY.default)?;
    assert!(body.len() <= most, "{} bytes", body.len());
    assert_eq!(record["body_truncated"], true);
    Ok(())
}

/// Files in a directory, by name, sorted; empty when it does not exist.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|it| {
            it.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// A 401 says the credentials are refused, for every container alike. The
/// pass stops at the first one: nothing more is sent, nothing moves to the
/// failed directory, every container stays in the spool, and the report says
/// why, naming the status.
#[test]
fn a_401_stops_the_pass_and_leaves_every_file() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(401, "bad token".into()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    for name in ["a.vcon.json", "b.vcon.json", "c.vcon.json"] {
        rig.drop_in(name, &container("018bcfe5-40", RECORDING))?;
    }
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    assert_eq!(store.requests().len(), 1, "sent after a 401");
    let why = report.halted.clone().ok_or("the pass did not stop")?;
    assert!(why.contains("401") && why.contains("bad token"), "{why}");
    assert!(
        report.refused.is_empty() && report.delivered.is_empty(),
        "{report:?}"
    );
    assert_eq!(
        report.waiting,
        ["a.vcon.json", "b.vcon.json", "c.vcon.json"]
    );
    assert_eq!(
        names_in(rig.spool()),
        [
            "a.vcon.json",
            "b.vcon.json",
            "c.vcon.json",
            "delivered",
            "failed"
        ]
    );
    assert!(names_in(&rig.settings.failed_dir).is_empty());
    Ok(())
}

/// A CDN front's 403 (`error code: 1010`, a client it refuses) stops the pass
/// the same way, and its body is in the reason, so the case is recognizable.
#[test]
fn a_403_from_a_cdn_front_stops_and_names_its_body() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(403, "error code: 1010".into()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("g.vcon.json", &container("018bcfe5-5", RECORDING))?;
    rig.drop_in("h.vcon.json", &container("018bcfe5-6", RECORDING))?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    let why = report.halted.clone().ok_or("the pass did not stop")?;
    assert!(
        why.contains("403") && why.contains("error code: 1010"),
        "{why}"
    );
    assert_eq!(store.requests().len(), 1);
    assert!(names_in(&rig.settings.failed_dir).is_empty());
    assert!(rig.spool().join("g.vcon.json").exists() && rig.spool().join("h.vcon.json").exists());
    Ok(())
}

/// A 403 to the replace PUT stops the pass too: the credential is refused
/// whichever request drew it.
#[test]
fn a_403_to_the_replace_put_stops_the_pass() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| {
        if req.method == "POST" {
            Reply::Status(409, "exists".into())
        } else {
            Reply::Status(403, "forbidden".into())
        }
    })?;
    let mut rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.settings.replace_url = Some(store.url("/v1/vcons/{uuid}"));
    rig.drop_in("p.vcon.json", &container("018bcfe5-41", RECORDING))?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    let why = report.halted.clone().ok_or("the pass did not stop")?;
    assert!(why.contains("PUT") && why.contains("403"), "{why}");
    assert!(rig.spool().join("p.vcon.json").exists());
    assert!(names_in(&rig.settings.failed_dir).is_empty());
    Ok(())
}

/// The reason a pass stopped never carries the auth value, even when the
/// store echoes the request back in its 401.
#[test]
fn the_stop_reason_never_carries_the_secret() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| {
        Reply::Status(
            401,
            format!("rejected: {}", req.header("authorization").join(",")),
        )
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("s.vcon.json", &container("018bcfe5-42", RECORDING))?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    let why = report.halted.clone().ok_or("the pass did not stop")?;
    assert!(!why.contains(&secret()), "{why}");
    assert!(why.contains("[auth value removed]"), "{why}");
    Ok(())
}

// ── Rewritten containers ────────────────────────────────────────────────

/// sipnab rewrites a container under the same name when the call changes.
/// One rewritten after delivery is sent again, and the delivered copy becomes
/// the new one.
#[test]
fn a_container_rewritten_after_delivery_is_sent_again() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    let mut fwd = rig.forwarder()?;
    let first = container("018bcfe5-6", NO_CONTENT);
    let second = container("018bcfe5-6", RECORDING);
    rig.drop_in("h.vcon.json", &first)?;
    fwd.pass(Instant::now(), &never);
    rig.drop_in("h.vcon.json", &second)?;
    let report = fwd.pass(Instant::now(), &never);

    let seen = store.requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].body, second.as_bytes());
    assert_eq!(report.delivered, ["h.vcon.json"]);
    assert_eq!(
        std::fs::read_to_string(rig.settings.done_dir.join("h.vcon.json"))?,
        second
    );
    Ok(())
}

/// A container rewritten while its send is in flight stays in the spool,
/// because the store has the old one, and the next pass sends the new one.
#[test]
fn a_container_rewritten_during_its_send_stays_and_goes_again() -> Result<(), TestError> {
    let rig_cell: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
    let spool_for_store = rig_cell.clone();
    let newer = container("018bcfe5-7", RECORDING);
    let newer_for_store = newer.clone();
    let store = FakeStore::start(move |_, n| {
        if n == 0
            && let Some(spool) = spool_for_store.lock().clone()
        {
            let staged = spool.join(".i.vcon.json.partial");
            let _ = std::fs::write(&staged, &newer_for_store);
            let _ = std::fs::rename(&staged, spool.join("i.vcon.json"));
        }
        Reply::Status(201, String::new())
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    *rig_cell.lock() = Some(rig.spool().to_path_buf());
    rig.drop_in("i.vcon.json", &container("018bcfe5-7", NO_CONTENT))?;
    let mut fwd = rig.forwarder()?;

    let first = fwd.pass(Instant::now(), &never);
    assert!(first.delivered.is_empty(), "{first:?}");
    assert_eq!(first.waiting, ["i.vcon.json"]);
    assert_eq!(
        std::fs::read_to_string(rig.spool().join("i.vcon.json"))?,
        newer
    );

    let second = fwd.pass(Instant::now(), &never);
    assert_eq!(second.delivered, ["i.vcon.json"]);
    assert_eq!(store.requests()[1].body, newer.as_bytes());
    Ok(())
}

/// A 409 says the store already holds the uuid. With a replace URL the
/// forwarder PUTs the container to it, uuid filled in from the container.
#[test]
fn a_409_with_a_replace_url_is_put_to_the_uuid() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| match req.method.as_str() {
        "POST" => Reply::Status(409, "exists".into()),
        "GET" => Reply::Status(403, "no read scope".into()),
        _ => Reply::Status(200, "{}".into()),
    })?;
    let mut rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.settings.replace_url = Some(store.url("/v1/vcons/{uuid}"));
    let bytes = container("018bcfe5-6800-8a6b-a667-78f1c5213809", RECORDING);
    rig.drop_in("j.vcon.json", &bytes)?;

    let report = rig.forwarder()?.pass(Instant::now(), &never);

    // The GET that asks what the store holds was refused, and the operator
    // named the replace URL.
    assert_eq!(
        methods(&store),
        ["POST", "GET", "PUT"],
        "asked what the store holds, then replaced"
    );
    let seen = store.requests().split_off(1);
    assert_eq!(
        seen[1].target,
        "/v1/vcons/018bcfe5-6800-8a6b-a667-78f1c5213809"
    );
    assert_eq!(seen[1].body, bytes.as_bytes());
    assert_eq!(seen[1].header("authorization"), [secret().as_str()]);
    assert_eq!(report.delivered, ["j.vcon.json"]);
    Ok(())
}

/// Without a replace URL, a 409 is a refusal like any other 4xx.
#[test]
fn a_409_without_a_replace_url_is_a_refusal() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(409, "exists".into()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("k.vcon.json", &container("018bcfe5-8", RECORDING))?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    assert_eq!(methods(&store), ["POST", "GET"], "asked what it holds");
    assert_eq!(report.refused, ["k.vcon.json"]);
    Ok(())
}

/// A container sipnab's own check refuses is not sent: it goes to the failed
/// directory, and its record names the rule, in words.
#[test]
fn a_container_the_own_check_refuses_is_not_sent() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    let stereo = stereo_recording();
    let without = container("10", &stereo.replace(r#""parties":[0,1],"#, ""));
    rig.drop_in("n.vcon.json", &without)?;
    rig.drop_in("o.vcon.json", &container("11", &stereo))?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    assert_eq!(
        report.refused,
        ["n.vcon.json"],
        "the check refuses the one without parties"
    );
    assert_eq!(report.delivered, ["o.vcon.json"], "and passes the other");
    let sent = store.requests();
    assert_eq!(sent.len(), 1, "only the one with parties: {sent:?}");
    let record = failure_record(&rig, "n.vcon.json")?;
    assert!(record["status"].is_null(), "{record}");
    let reason = record["reason"].as_str().ok_or("a reason")?;
    assert!(
        reason.contains("4.3.4-channels at /dialog/0/parties"),
        "{reason}"
    );
    Ok(())
}

/// A recording of two channels, silence in a WAV, with a party for each.
fn stereo_recording() -> String {
    use base64::Engine as _;
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&52u32.to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&[1, 0, 2, 0]);
    wav.extend_from_slice(&8000u32.to_le_bytes());
    wav.extend_from_slice(&32000u32.to_le_bytes());
    wav.extend_from_slice(&[4, 0, 16, 0]);
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&[0; 16]);
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wav);
    format!(
        r#"{{"type":"recording","parties":[0,1],"start":"2026-10-07T12:00:00+00:00","mediatype":"audio/x-wav","encoding":"base64url","body":"{body}"}}"#
    )
}

/// The record beside a refused container.
fn failure_record(rig: &Rig, name: &str) -> Result<serde_json::Value, TestError> {
    let path = rig.settings.failed_dir.join(format!("{name}.error.json"));
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

// ── A uuid the store holds ──────────────────────────────────────────────

/// The version of a call: `messages` SIP messages, `seconds` of audio, and
/// whether the call had ended.
fn version(messages: u32, seconds: f64, ended: bool) -> Result<String, TestError> {
    let mut doc: serde_json::Value = serde_json::from_str(&container("77", NO_CONTENT))?;
    if seconds > 0.0 {
        doc["dialog"][0] = serde_json::from_str(RECORDING)?;
        doc["dialog"][0]["duration"] = serde_json::json!(seconds);
    }
    let trace: Vec<serde_json::Value> = (0..messages)
        .map(|n| serde_json::json!({"timestamp": format!("2026-10-07T12:00:{n:02}Z")}))
        .collect();
    let start = "2026-10-07T12:00:00+00:00";
    for (purpose, body) in [
        ("sip-message-trace", serde_json::json!({"messages": trace})),
        (
            "sipnab-capture-completeness",
            serde_json::json!({"call_ended": ended}),
        ),
    ] {
        let attachment = serde_json::json!({
            "purpose": purpose, "party": 2, "dialog": 0, "start": start,
            "mediatype": "application/json", "encoding": "json", "body": body,
        });
        doc["attachments"]
            .as_array_mut()
            .ok_or("attachments")?
            .push(attachment);
    }
    Ok(doc.to_string())
}

/// The uuid [`version`] gives.
const VERSION_UUID: &str = "018bcfe5-6800-8a6b-a667-000000000077";

/// What a [`versioned_store`] holds: the bytes and a version number.
type Versions = Arc<Mutex<Vec<(Vec<u8>, u32)>>>;

/// A store that answers as vcon-server 0.6 does: `POST /vcons` gives `201`
/// with `Location` and `ETag`, `200` for the same bytes again and `409` for
/// others under a held uuid; `PUT /vcons/{uuid}` needs `If-Match` with the
/// current version (`428` without it, `412` for another); `GET` answers
/// `403` unless `readable`.
fn versioned_store(readable: bool) -> Result<(FakeStore, Versions), TestError> {
    let held: Versions = Arc::new(Mutex::new(Vec::new()));
    let kept = held.clone();
    let store = FakeStore::start(move |req, _| {
        let mut held = kept.lock();
        let answer = |status: u16, version: u32, body: &str| {
            Reply::Raw(format!(
                "HTTP/1.1 {status} Scripted\r\nLocation: /vcons/{VERSION_UUID}\r\n\
                 ETag: \"v{version}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ))
        };
        let conflict = r#"{"status":409,"title":"Another vCon holds the uuid"}"#;
        let current = held.first().cloned();
        match (req.method.as_str(), current) {
            ("POST", None) => {
                held.push((req.body.clone(), 1));
                answer(201, 1, "")
            }
            ("POST", Some((bytes, n))) if bytes == req.body => answer(200, n, ""),
            ("POST", Some(_)) => Reply::Status(409, conflict.into()),
            ("GET", Some((bytes, n))) if readable => {
                answer(200, n, &String::from_utf8_lossy(&bytes))
            }
            ("GET", Some(_)) => Reply::Status(403, "no read scope".into()),
            ("PUT", Some((_, n))) => match req.header("if-match").as_slice() {
                [] => Reply::Status(428, "If-Match is needed".into()),
                [tag] if *tag == format!("\"v{n}\"") => {
                    held[0] = (req.body.clone(), n + 1);
                    answer(200, n + 1, "")
                }
                _ => Reply::Status(412, "not the current version".into()),
            },
            _ => Reply::Status(404, "not found".into()),
        }
    })?;
    Ok((store, held))
}

/// The methods a store saw, in order.
fn methods(store: &FakeStore) -> Vec<String> {
    store.requests().iter().map(|r| r.method.clone()).collect()
}

/// A later version with more in it replaces the first with `If-Match`, on
/// the word of the first answer alone: the key may only write. That holds
/// after a restart of the forwarder too, and again for a third version.
#[test]
fn a_later_version_replaces_the_one_the_forwarder_delivered() -> Result<(), TestError> {
    let (store, held) = versioned_store(false)?;
    let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
    for (n, messages) in [(1u32, 4u32), (2, 6), (3, 8)] {
        let bytes = version(messages, 9.58, n > 1)?;
        rig.drop_in("v.vcon.json", &bytes)?;
        let report = rig.forwarder()?.pass(Instant::now(), &never);
        assert_eq!(report.delivered, ["v.vcon.json"], "version {n}");
        assert_eq!(
            held.lock().first(),
            Some(&(bytes.into_bytes(), n)),
            "the store holds version {n}"
        );
    }
    assert_eq!(
        methods(&store),
        ["POST", "PUT", "PUT"],
        "the first answer is enough: no GET"
    );
    assert!(
        names_in(&rig.settings.failed_dir).is_empty(),
        "nothing was refused"
    );
    Ok(())
}

/// A later version with less in it is not sent, and the store keeps the
/// first; one that has more messages and less audio is refused, and the
/// record says what each holds.
#[test]
fn a_later_version_with_less_never_replaces_the_first() -> Result<(), TestError> {
    let (store, held) = versioned_store(true)?;
    let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
    let mut fwd = rig.forwarder()?;
    let first = version(4, 9.58, false)?;
    rig.drop_in("v.vcon.json", &first)?;
    fwd.pass(Instant::now(), &never);

    rig.drop_in("v.vcon.json", &version(3, 9.58, false)?)?;
    let report = fwd.pass(Instant::now(), &never);
    assert_eq!(report.delivered, ["v.vcon.json"], "the store holds it all");
    assert_eq!(methods(&store), ["POST"], "nothing was sent");
    let delivered = rig.settings.done_dir.join("v.vcon.json");
    assert_eq!(
        std::fs::read_to_string(delivered)?,
        first,
        "the copy of what the store holds stays"
    );

    rig.drop_in("v.vcon.json", &version(6, 0.0, true)?)?;
    let report = fwd.pass(Instant::now(), &never);
    assert_eq!(
        report.refused,
        ["v.vcon.json"],
        "neither version holds the other"
    );
    let reason = failure_record(&rig, "v.vcon.json")?["reason"].clone();
    let reason = reason.as_str().ok_or("a reason")?;
    assert!(
        reason.contains("stored: 4 SIP message(s), 9.6 s of audio")
            && reason.contains("this one: 6 SIP message(s), 0.0 s of audio"),
        "{reason}"
    );
    assert_eq!(
        held.lock().first(),
        Some(&(first.into_bytes(), 1)),
        "the store keeps the first"
    );
    Ok(())
}

/// A version a `live = true` rule wrote of a call in progress gives way to the
/// next one, which can have fewer of a long call's messages: the final version
/// always reaches the store. An older version in progress does not replace it.
#[test]
fn a_version_in_progress_gives_way_to_the_final_one() -> Result<(), TestError> {
    let of_call = |messages, seconds, ended, at: &str| -> Result<String, TestError> {
        let mut doc: serde_json::Value = serde_json::from_str(&version(messages, seconds, ended)?)?;
        doc["updated_at"] = at.into();
        let last = doc["attachments"].as_array_mut().and_then(|a| a.last_mut());
        if !ended {
            last.ok_or("a completeness attachment")?["body"]["in_progress"] = true.into();
        }
        Ok(doc.to_string())
    };
    let running = of_call(42, 0.0, false, "2026-10-07T12:00:50Z")?;
    let last = of_call(20, 9.58, true, "2026-10-07T12:30:00Z")?;
    // The store's first answer is enough, and without it the stored vCon is.
    for forget in [false, true] {
        let (store, held) = versioned_store(true)?;
        let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
        let mut fwd = rig.forwarder()?;
        rig.drop_in("v.vcon.json", &running)?;
        fwd.pass(Instant::now(), &never);
        if forget {
            std::fs::remove_file(rig.settings.done_dir.join(format!("{VERSION_UUID}.etag")))?;
        }
        rig.drop_in("v.vcon.json", &last)?;
        let report = fwd.pass(Instant::now(), &never);
        assert_eq!(report.delivered, ["v.vcon.json"], "forget {forget}");
        assert_eq!(
            held.lock().first(),
            Some(&(last.clone().into_bytes(), 2)),
            "the store holds the final version"
        );
        rig.drop_in("v.vcon.json", &running)?;
        let report = fwd.pass(Instant::now(), &never);
        assert_eq!(report.refused, ["v.vcon.json"], "it is the older one");
        assert_eq!(
            held.lock().first(),
            Some(&(last.clone().into_bytes(), 2)),
            "the store keeps the final version"
        );
    }
    Ok(())
}

/// Two encrypted versions under one uuid cannot be compared without the key.
/// The operator's replace URL lets the later one replace the first; without it
/// the later one is refused.
#[test]
fn an_encrypted_version_replaces_with_a_replace_url_only() -> Result<(), TestError> {
    let sealed = |text: &str| {
        serde_json::json!({
            "unprotected": {"uuid": VERSION_UUID, "enc": "A256GCM"},
            "recipients": [{"header": {"alg": "RSA-OAEP"}, "encrypted_key": "AAAA"}],
            "iv": "AAAA", "ciphertext": text, "tag": "AAAA",
        })
        .to_string()
    };
    for replace in [false, true] {
        let (store, held) = versioned_store(true)?;
        let mut rig = Rig::new(&store.url("/vcons"), "Authorization")?;
        if replace {
            rig.settings.replace_url = Some(store.url("/vcons/{uuid}"));
        }
        let mut fwd = rig.forwarder()?;
        rig.drop_in("v.vcon.json", &sealed("AAAA"))?;
        fwd.pass(Instant::now(), &never);
        rig.drop_in("v.vcon.json", &sealed("BBBB"))?;
        let report = fwd.pass(Instant::now(), &never);
        let (sent, version) = held.lock().first().cloned().ok_or("a stored vCon")?;
        if replace {
            assert_eq!(report.delivered, ["v.vcon.json"], "it replaces the first");
            assert_eq!(sent, sealed("BBBB").into_bytes(), "the later one is stored");
            assert_eq!(version, 2, "by one replacement");
        } else {
            assert_eq!(report.refused, ["v.vcon.json"], "no word to replace unread");
            assert_eq!(sent, sealed("AAAA").into_bytes(), "the first one stays");
        }
    }
    Ok(())
}

/// Without the first answer (an earlier release delivered it) the stored
/// vCon is read and compared; a key that may not read it gets a refusal that
/// says so, and never counts the `409` as delivered.
#[test]
fn a_409_is_judged_by_the_stored_vcon() -> Result<(), TestError> {
    for readable in [true, false] {
        let (store, held) = versioned_store(readable)?;
        held.lock().push((version(4, 9.58, false)?.into_bytes(), 1));
        let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
        let later = version(6, 9.58, true)?;
        rig.drop_in("v.vcon.json", &later)?;
        let report = rig.forwarder()?.pass(Instant::now(), &never);
        if readable {
            assert_eq!(
                report.delivered,
                ["v.vcon.json"],
                "a version with more is delivered"
            );
            assert_eq!(
                methods(&store),
                ["POST", "GET", "PUT"],
                "compared, then replaced"
            );
            assert_eq!(
                held.lock().first(),
                Some(&(later.into_bytes(), 2)),
                "the store holds the later version"
            );
        } else {
            assert_eq!(report.refused, ["v.vcon.json"], "unread, so not replaced");
            let record = failure_record(&rig, "v.vcon.json")?;
            assert_eq!(record["status"], 409, "the record keeps the store's status");
            let reason = record["reason"].as_str().ok_or("a reason")?;
            assert!(
                reason.contains("Give the key the scope to read"),
                "{reason}"
            );
        }
    }
    Ok(())
}

/// With a replace URL, only a key that may not read replaces a vCon unread. A
/// store that fails to answer the read is asked again, a bounded number of
/// times, and an answer that is not that vCon is a refusal: in neither case
/// is anything replaced.
#[test]
fn a_failed_read_never_replaces_the_stored_vcon() -> Result<(), TestError> {
    for (status, tries) in [(500u16, 13usize), (404, 1), (200, 1)] {
        let store = FakeStore::start(move |req, _| match req.method.as_str() {
            "POST" => Reply::Status(409, "exists".into()),
            _ => Reply::Status(status, "{}".into()),
        })?;
        let mut rig = Rig::new(&store.url("/vcons"), "Authorization")?;
        rig.settings.replace_url = Some(store.url("/vcons/{uuid}"));
        rig.drop_in("v.vcon.json", &version(6, 9.58, true)?)?;
        let mut fwd = rig.forwarder()?;
        let start = Instant::now();
        let mut passes = 0usize;
        loop {
            let at = start + Duration::from_secs(400 * u64::try_from(passes)?);
            let report = fwd.pass(at, &never);
            passes += 1;
            if !report.refused.is_empty() {
                break;
            }
            assert_eq!(report.waiting, ["v.vcon.json"], "{status}");
            assert!(passes < 50, "{status}: retried without end");
        }
        assert_eq!(passes, tries, "{status}");
        assert!(!methods(&store).contains(&"PUT".to_owned()), "{status}");
        assert_eq!(
            failure_record(&rig, "v.vcon.json")?["status"],
            409,
            "{status}: the record keeps the 409"
        );
    }
    Ok(())
}

/// A store that lets no vCon be read there, whatever the key, is treated as
/// one that refuses the key: with a replace URL the stored vCon is replaced
/// unread, as the operator asked.
#[test]
fn a_store_without_a_read_route_is_replaced_by_the_replace_url() -> Result<(), TestError> {
    for status in [401u16, 403, 405, 501] {
        let store = FakeStore::start(move |req, _| match req.method.as_str() {
            "POST" => Reply::Status(409, "exists".into()),
            "GET" => Reply::Status(status, "no".into()),
            _ => Reply::Status(200, "{}".into()),
        })?;
        let mut rig = Rig::new(&store.url("/vcons"), "Authorization")?;
        rig.settings.replace_url = Some(store.url("/vcons/{uuid}"));
        rig.drop_in("v.vcon.json", &version(6, 9.58, true)?)?;
        let report = rig.forwarder()?.pass(Instant::now(), &never);
        assert_eq!(report.delivered, ["v.vcon.json"], "{status}");
        assert_eq!(methods(&store), ["POST", "GET", "PUT"], "{status}");
    }
    Ok(())
}

/// An outage in which the container was not sent does not count as a look at
/// the stored one: the first failed read after it is tried again.
#[test]
fn an_outage_before_the_409_does_not_use_up_the_looks() -> Result<(), TestError> {
    let store = FakeStore::start(|req, n| match req.method.as_str() {
        "POST" if n < 15 => Reply::Status(503, "down".into()),
        "POST" => Reply::Status(409, "exists".into()),
        _ => Reply::Status(503, "down".into()),
    })?;
    let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
    rig.drop_in("v.vcon.json", &version(6, 9.58, true)?)?;
    let mut fwd = rig.forwarder()?;
    let start = Instant::now();
    for pass in 0..16u64 {
        let report = fwd.pass(start + Duration::from_secs(400 * pass), &never);
        assert_eq!(report.waiting, ["v.vcon.json"], "pass {pass}");
    }
    assert_eq!(
        methods(&store).last().map(String::as_str),
        Some("GET"),
        "the stored vCon was asked for once"
    );
    Ok(())
}

/// A store that refuses each conditional replacement of the version it named
/// itself is not asked without end.
#[test]
fn a_store_that_refuses_every_replacement_gets_a_refusal() -> Result<(), TestError> {
    let first = version(4, 9.58, false)?;
    let store = FakeStore::start(move |req, _| match req.method.as_str() {
        "POST" => Reply::Status(409, "exists".into()),
        "GET" => Reply::Raw(format!(
            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\n\r\n{first}",
            first.len()
        )),
        _ => Reply::Status(412, "not the current version".into()),
    })?;
    let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
    rig.drop_in("v.vcon.json", &version(6, 9.58, true)?)?;
    let mut fwd = rig.forwarder()?;
    let start = Instant::now();
    let refused = (0..50u64).find(|n| {
        !fwd.pass(start + Duration::from_secs(400 * n), &never)
            .refused
            .is_empty()
    });
    assert_eq!(
        refused,
        Some(12),
        "refused after the bounded number of tries"
    );
    let reason = failure_record(&rig, "v.vcon.json")?["reason"].clone();
    assert!(
        reason.as_str().is_some_and(|r| r.contains("404 or 412")),
        "{reason}"
    );
    Ok(())
}

/// A vCon another program added a transcript to is not replaced: the later
/// version would take it away.
#[test]
fn what_another_program_added_to_the_stored_vcon_is_not_replaced() -> Result<(), TestError> {
    let (store, held) = versioned_store(true)?;
    let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
    let mut fwd = rig.forwarder()?;
    rig.drop_in("v.vcon.json", &version(4, 9.58, false)?)?;
    fwd.pass(Instant::now(), &never);
    let enriched = {
        let mut held = held.lock();
        let (bytes, n) = held.first_mut().ok_or("the first version")?;
        let mut doc: serde_json::Value = serde_json::from_slice(bytes)?;
        doc["analysis"] = serde_json::json!([{"type": "transcript", "vendor": "example"}]);
        *bytes = doc.to_string().into_bytes();
        *n = 2;
        bytes.clone()
    };
    rig.drop_in("v.vcon.json", &version(6, 9.58, true)?)?;
    let report = fwd.pass(Instant::now(), &never);
    assert_eq!(
        report.refused,
        ["v.vcon.json"],
        "the transcript would be lost"
    );
    assert_eq!(
        held.lock().first(),
        Some(&(enriched, 2)),
        "the store keeps the transcript"
    );
    Ok(())
}

/// A second refusal under a name the failed directory holds gets a name of
/// its own: neither container is lost.
#[test]
fn a_second_refusal_does_not_take_the_place_of_the_first() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(422, r#"{"title":"no"}"#.into()))?;
    let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
    let mut fwd = rig.forwarder()?;
    let (one, two) = (version(4, 0.0, true)?, version(5, 0.0, true)?);
    for bytes in [&one, &two] {
        rig.drop_in("v.vcon.json", bytes)?;
        fwd.pass(Instant::now(), &never);
    }
    let failed = &rig.settings.failed_dir;
    assert_eq!(
        std::fs::read_to_string(failed.join("v.vcon.json"))?,
        one,
        "the first refused container stays"
    );
    assert_eq!(
        std::fs::read_to_string(failed.join("v.2.vcon.json"))?,
        two,
        "the second is beside it"
    );
    let record = failure_record(&rig, "v.2.vcon.json")?;
    assert_eq!(
        record["file"], "v.2.vcon.json",
        "the record names the file it is about"
    );
    assert_eq!(record["reason"], "no", "the reason is the store's own");
    Ok(())
}

/// The binary says why a container was refused, counts at the end of the
/// run, and names what waits in the failed directory at the next start.
#[test]
fn the_binary_says_why_and_how_many_were_refused() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| {
        let problem = r#"{"status":422,"title":"A dialog is not well formed","rule":"4.5.4-channels","pointer":"/dialog/0/parties"}"#;
        Reply::Status(422, problem.into())
    })?;
    let rig = Rig::new(&store.url("/vcons"), "Authorization")?;
    rig.drop_in("v.vcon.json", &version(4, 0.0, true)?)?;
    let args = forward_args(&rig, &store.url("/vcons"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab(&args)?;
    assert_eq!(code, Some(1), "{err}");
    for said in [
        "Why: A dialog is not well formed: rule 4.5.4-channels at /dialog/0/parties",
        "0 delivered, 1 refused, 0 still waiting",
        "1 refused container(s) are in",
        "sipnab --vcon-spool-status",
    ] {
        assert!(err.contains(said), "{said:?} is not in: {err}");
    }
    let (_, err, code) = sipnab(&args)?;
    assert_eq!(code, Some(0), "nothing to send: {err}");
    assert!(err.contains("1 refused container(s) are in"), "{err}");
    Ok(())
}

// ── Stopping, HTTPS, the auth file ──────────────────────────────────────

/// Asked to stop, a pass sends nothing more and leaves the spool alone.
#[test]
fn a_stop_request_sends_nothing() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("o.vcon.json", &container("018bcfe5-11", RECORDING))?;
    let report = rig.forwarder()?.pass(Instant::now(), &|| true);
    assert!(store.requests().is_empty());
    assert!(report.stopped);
    assert!(rig.spool().join("o.vcon.json").exists());
    Ok(())
}

/// An HTTPS store whose certificate chains to `--vcon-forward-ca` is
/// delivered to; the same store with no CA named is not trusted, and the
/// container waits.
#[test]
fn https_delivers_to_a_store_the_named_ca_vouches_for() -> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject;
    let pki = tls_pki::test_pki("vcon-forward")?;
    let chain = rustls::pki_types::CertificateDer::pem_file_iter(&pki.cert)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key)?;
    let server = rustls::ServerConfig::builder_with_provider(crate::tls_pki::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    let store = FakeStore::start_with(
        Arc::new(|_: &Recorded, _| Reply::Status(201, String::new())),
        Some(Arc::new(server)),
    )?;
    let url = format!("https://{}/v1/vcons", store.addr);

    let mut untrusted = Rig::new(&url, "Authorization")?;
    untrusted.settings.ca = None;
    untrusted.drop_in("p.vcon.json", &container("018bcfe5-12", RECORDING))?;
    let report = match untrusted.forwarder() {
        Ok(mut fwd) => fwd.pass(Instant::now(), &never),
        // A host with no CA bundle refuses at startup, which is also "not
        // trusted".
        Err(_) => Default::default(),
    };
    assert!(report.delivered.is_empty(), "{report:?}");

    let mut rig = Rig::new(&url, "Authorization")?;
    rig.settings.ca = Some(PathBuf::from(&pki.ca_file));
    let bytes = container("018bcfe5-13", RECORDING);
    rig.drop_in("q.vcon.json", &bytes)?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    assert_eq!(report.delivered, ["q.vcon.json"]);
    let seen = store.requests();
    assert_eq!(
        seen.last().map(|r| r.body.clone()),
        Some(bytes.into_bytes())
    );
    Ok(())
}

/// The configuration of a store that serves with `pki` and requires a client
/// certificate `ca` issued.
fn mutual_tls(
    pki: &tls_pki::TestPki,
    ca: &tls_pki::ClientCa,
) -> Result<Arc<rustls::ServerConfig>, TestError> {
    use rustls::pki_types::pem::PemObject;
    let chain = rustls::pki_types::CertificateDer::pem_file_iter(&pki.cert)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key)?;
    let mut roots = rustls::RootCertStore::empty();
    for issuer in rustls::pki_types::CertificateDer::pem_file_iter(&ca.ca_file)? {
        roots.add(issuer?)?;
    }
    let clients = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        tls_pki::provider(),
    )
    .build()?;
    Ok(Arc::new(
        rustls::ServerConfig::builder_with_provider(tls_pki::provider())
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(clients)
            .with_single_cert(chain, key)?,
    ))
}

/// A store that requires a client certificate takes a container from a
/// forwarder that presents one, named by the flags or the config keys.
/// Without one the container waits, and the log says which settings name it.
#[test]
fn a_store_that_requires_a_client_certificate_is_delivered_to() -> Result<(), TestError> {
    let pki = tls_pki::test_pki("vcon-forward-mtls")?;
    let ca = tls_pki::client_ca("vcon-forward-mtls")?;
    let own = ca.issue("forwarder", tls_pki::Validity::Current)?;
    let store = FakeStore::start_with(
        Arc::new(|_: &Recorded, _| Reply::Status(201, String::new())),
        Some(mutual_tls(&pki, &ca)?),
    )?;
    let url = format!("https://{}/v1/vcons", store.addr);
    let run = |extra: &[String]| -> Result<(Option<i32>, String), TestError> {
        let rig = Rig::new(&url, "Authorization")?;
        rig.drop_in("m.vcon.json", &container("018bcfe5-14", RECORDING))?;
        let mut args = forward_args(&rig, &url);
        if extra.iter().any(|a| a == "--config") {
            args.retain(|a| a != "--no-config");
        }
        args.extend(["--vcon-forward-ca".into(), pki.ca_file.clone()]);
        args.extend_from_slice(extra);
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let (_, err, code) = sipnab(&argv)?;
        Ok((code, err))
    };

    let (code, err) = run(&[])?;
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains("name one with --vcon-forward-client-cert and its key with"),
        "{err}"
    );
    assert!(store.requests().is_empty(), "nothing was delivered");

    let flags = [
        "--vcon-forward-client-cert".into(),
        own.cert_file.clone(),
        "--vcon-forward-client-key".into(),
        own.key_file.clone(),
    ];
    let (code, err) = run(&flags)?;
    assert_eq!(code, Some(0), "by the flags: {err}");
    let config = pki.dir.path().join("sipnab.toml");
    std::fs::write(
        &config,
        format!(
            "[vcon_forward]\nclient_cert = {:?}\nclient_key = {:?}\n",
            own.cert_file, own.key_file
        ),
    )?;
    let (code, err) = run(&["--config".into(), config.display().to_string()])?;
    assert_eq!(code, Some(0), "by the keys: {err}");
    assert_eq!(store.requests().len(), 2, "one delivery each");
    Ok(())
}

/// The auth file is refused when other users can read it, by the rule every
/// sipnab secret file follows, and the refusal never quotes the value.
#[test]
fn a_group_readable_auth_file_is_refused_without_quoting_it() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new("http://127.0.0.1:9/v1/vcons", "Authorization")?;
    std::fs::set_permissions(rig.auth_file(), std::fs::Permissions::from_mode(0o640))?;
    match AuthHeader::read_file(&rig.auth_file()) {
        Ok(h) => Err(format!("accepted: {}", h.name()).into()),
        Err(e) => {
            assert!(e.contains("mode 0640") && e.contains("chmod 600"), "{e}");
            assert!(!e.contains(&secret()), "{e}");
            Ok(())
        }
    }
}

/// A delivered or failed directory that is the spool itself is refused: a
/// container moved "out" would stay in the queue and go again forever.
#[test]
fn a_destination_that_is_the_spool_is_refused() -> Result<(), TestError> {
    let mut rig = Rig::new("http://127.0.0.1:9/v1/vcons", "Authorization")?;
    rig.settings.done_dir = rig.spool().to_path_buf();
    match Forwarder::new(rig.settings.clone()) {
        Ok(_) => Err("the spool was accepted as the delivered directory".into()),
        Err(e) => {
            assert!(
                e.contains("--vcon-forward-done") && e.contains("spool itself"),
                "{e}"
            );
            Ok(())
        }
    }
}

/// A destination on another filesystem is refused, because moving a
/// container there is a copy, not a rename. Checked where this host has a
/// second filesystem (`/dev/shm`) to put one on.
#[test]
fn a_destination_on_another_filesystem_is_refused() -> Result<(), TestError> {
    use std::os::unix::fs::MetadataExt;
    let mut rig = Rig::new("http://127.0.0.1:9/v1/vcons", "Authorization")?;
    let shm = Path::new("/dev/shm");
    let probe = if !shm.is_dir() {
        Err("/dev/shm is not a directory".to_owned())
    } else if std::fs::metadata(shm)?.dev() == std::fs::metadata(rig.spool())?.dev() {
        Err("/dev/shm is on the spool's filesystem".to_owned())
    } else {
        Ok(())
    };
    if !test_prereq::present(
        "separate-shm",
        test_prereq::Need::Optional(
            "the case needs /dev/shm on a filesystem of its own, which Linux hosts have \
             and macOS does not.",
        ),
        probe,
    ) {
        return Ok(());
    }
    let elsewhere = tempfile::tempdir_in(shm)?;
    rig.settings.failed_dir = elsewhere.path().join("failed");
    match Forwarder::new(rig.settings.clone()) {
        Ok(_) => Err("a failed directory on another filesystem was accepted".into()),
        Err(e) => {
            assert!(e.contains("another filesystem"), "{e}");
            Ok(())
        }
    }
}

/// A replace URL with no `{uuid}` would PUT every container to one place,
/// so it is refused at startup.
#[test]
fn a_replace_url_without_a_uuid_is_refused() -> Result<(), TestError> {
    let mut rig = Rig::new("http://127.0.0.1:9/v1/vcons", "Authorization")?;
    rig.settings.replace_url = Some("http://127.0.0.1:9/v1/vcons/fixed".into());
    match Forwarder::new(rig.settings.clone()) {
        Ok(_) => Err("a replace URL with no {uuid} was accepted".into()),
        Err(e) => {
            assert!(e.contains("{uuid}"), "{e}");
            Ok(())
        }
    }
}

// ── The binary ──────────────────────────────────────────────────────────

/// Run `sipnab` with `args` at trace level, returning (stdout, stderr, code).
fn sipnab(args: &[&str]) -> Result<(String, String, Option<i32>), TestError> {
    sipnab_env(args, &[])
}

/// [`sipnab`], with `env` added to the environment.
fn sipnab_env(
    args: &[&str],
    env: &[(&str, &str)],
) -> Result<(String, String, Option<i32>), TestError> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(args)
        .env("SIPNAB_LOG", "trace")
        .env("NO_COLOR", "1")
        .env_remove(CREDENTIAL_ENV)
        .envs(env.iter().copied())
        .output()?;
    Ok((
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    ))
}

/// The forwarder flags for `rig` and `url`, as owned strings.
fn forward_args(rig: &Rig, url: &str) -> Vec<String> {
    vec![
        "--vcon-forward".into(),
        rig.spool().display().to_string(),
        "--allow-http".into(),
        "--vcon-forward-url".into(),
        url.into(),
        "--vcon-forward-auth-file".into(),
        rig.auth_file().display().to_string(),
        "--vcon-forward-once".into(),
        // No config file on the host running the tests is read.
        "--no-config".into(),
    ]
}

/// The environment variable that carries the credential in place of a file.
const CREDENTIAL_ENV: &str = "SIPNAB_VCON_FORWARD_AUTH";

/// `--vcon-forward-once` exits 0 when everything was delivered and 1 when a
/// container was refused, logs one line naming the refused file and its
/// status, and the auth value appears nowhere: not in stdout, not in stderr at
/// trace level, not in the failure record.
#[test]
fn once_exits_by_outcome_and_never_prints_the_secret() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| {
        if String::from_utf8_lossy(&req.body).contains(REFUSE_ME) {
            Reply::Status(
                422,
                format!("no: {}", req.header("authorization").join(",")),
            )
        } else {
            Reply::Status(201, String::new())
        }
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("good.vcon.json", &container("018bcfe5-20", RECORDING))?;
    let args = forward_args(&rig, &store.url("/v1/vcons"));
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();

    let (out, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(0), "stdout: {out}\nstderr: {err}");

    rig.drop_in("bad.vcon.json", &container(REFUSE_ME, RECORDING))?;
    let (out2, err2, code2) = sipnab(&argv)?;
    assert_eq!(code2, Some(1), "stdout: {out2}\nstderr: {err2}");
    assert!(
        err2.lines()
            .any(|l| l.contains("bad.vcon.json") && l.contains("422")),
        "{err2}"
    );
    let record = std::fs::read_to_string(rig.settings.failed_dir.join("bad.vcon.json.error.json"))?;
    for text in [&out, &err, &out2, &err2, &record] {
        assert!(!text.contains(&secret()), "the secret leaked: {text}");
    }
    Ok(())
}

/// `--once` against a store that refuses the client (a CDN's 403
/// `error code: 1010`) exits 3, moves nothing, sends one request, and logs one
/// error line naming the status and the start of the body.
#[test]
fn once_exits_3_when_the_store_refuses_the_client() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(403, "error code: 1010".into()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("u.vcon.json", &container("018bcfe5-43", RECORDING))?;
    rig.drop_in("v.vcon.json", &container("018bcfe5-44", RECORDING))?;
    let args = forward_args(&rig, &store.url("/v1/vcons"));
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (out, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(3), "{err}");
    let lines: Vec<&str> = err
        .lines()
        .filter(|l| l.contains("403") && l.contains("error code: 1010"))
        .collect();
    assert_eq!(lines.len(), 1, "{err}");
    assert!(lines[0].contains("ERROR"), "{err}");
    assert_eq!(store.requests().len(), 1);
    assert!(rig.spool().join("u.vcon.json").exists() && rig.spool().join("v.vcon.json").exists());
    assert!(names_in(&rig.settings.failed_dir).is_empty());
    assert!(!out.contains(&secret()) && !err.contains(&secret()));
    Ok(())
}

/// A polling forwarder whose credentials draw a 401 exits 3 on its own, with
/// no signal, rather than retrying a refused credential forever.
#[test]
fn polling_exits_3_when_the_store_refuses_the_credentials() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(401, "bad token".into()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("w.vcon.json", &container("018bcfe5-45", RECORDING))?;
    let mut args = forward_args(&rig, &store.url("/v1/vcons"));
    args.retain(|a| a != "--vcon-forward-once");
    args.extend(["--vcon-forward-interval".into(), "1".into()]);
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(&args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .tied_to_test()
        .spawn()?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > Duration::from_secs(15) {
            child.kill()?;
            return Err("the forwarder kept polling after a 401".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(3));
    assert_eq!(store.requests().len(), 1);
    assert!(rig.spool().join("w.vcon.json").exists());
    Ok(())
}

/// A container still waiting (the store answered 500) makes `--once` exit 1.
#[test]
fn once_exits_1_while_a_container_waits() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(500, "down".into()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("w.vcon.json", &container("018bcfe5-21", RECORDING))?;
    let args = forward_args(&rig, &store.url("/v1/vcons"));
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(1), "{err}");
    assert!(rig.spool().join("w.vcon.json").exists());
    Ok(())
}

/// A real spool: sipnab exports the committed synthetic capture, and the
/// forwarder delivers what it wrote, byte for byte.
#[test]
fn a_spool_sipnab_wrote_is_delivered_byte_for_byte() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    let spool = rig.spool().display().to_string();
    let fixture = format!(
        "{}/tests/fixtures/sip_call.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    let (_, err, code) = sipnab(&[
        "-N",
        "-q",
        "-I",
        &fixture,
        "--export-vcon-when",
        "state == 'Completed'",
        "--export-vcon-dir",
        &spool,
    ])?;
    assert_eq!(code, Some(0), "{err}");
    let names = sipnab::app::vcon_forward::pending(rig.spool())?;
    assert_eq!(names.len(), 1, "{names:?}");
    let bytes = std::fs::read(rig.spool().join(&names[0]))?;

    let report = rig.forwarder()?.pass(Instant::now(), &never);
    assert_eq!(report.delivered, names);
    assert_eq!(store.requests()[0].body, bytes);
    Ok(())
}

/// The binary honors `--vcon-forward-done`, `--vcon-forward-failed`,
/// `--vcon-forward-ca` and `--vcon-forward-timeout`: over HTTPS to a store the
/// named CA vouches for, the delivered container lands in the named done
/// directory and the refused one in the named failed directory.
#[test]
fn the_binary_honors_the_directory_ca_and_timeout_flags() -> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject;
    let pki = tls_pki::test_pki("vcon-forward-bin")?;
    let chain = rustls::pki_types::CertificateDer::pem_file_iter(&pki.cert)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key)?;
    let server = rustls::ServerConfig::builder_with_provider(crate::tls_pki::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    let store = FakeStore::start_with(
        Arc::new(|req: &Recorded, _| {
            if String::from_utf8_lossy(&req.body).contains(REFUSE_ME) {
                Reply::Status(400, "no".into())
            } else {
                Reply::Status(201, String::new())
            }
        }),
        Some(Arc::new(server)),
    )?;
    let url = format!("https://{}/v1/vcons", store.addr);
    let rig = Rig::new(&url, "Authorization")?;
    rig.drop_in("ok.vcon.json", &container("018bcfe5-30", RECORDING))?;
    rig.drop_in("no.vcon.json", &container(REFUSE_ME, RECORDING))?;
    let sent = rig.dir.path().join("sent");
    let held = rig.dir.path().join("held");
    let mut args = forward_args(&rig, &url);
    args.extend([
        "--vcon-forward-done".into(),
        sent.display().to_string(),
        "--vcon-forward-failed".into(),
        held.display().to_string(),
        "--vcon-forward-ca".into(),
        pki.ca_file.clone(),
        "--vcon-forward-timeout".into(),
        "5".into(),
    ]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(1), "{err}");
    assert!(sent.join("ok.vcon.json").exists(), "{err}");
    assert!(held.join("no.vcon.json").exists(), "{err}");
    assert!(held.join("no.vcon.json.error.json").exists(), "{err}");
    assert!(
        !rig.settings.done_dir.exists(),
        "the default delivered directory was used"
    );
    Ok(())
}

/// `--vcon-forward-timeout` bounds the wait on a store that accepts the
/// connection and never answers: with 1 s the run ends in a few seconds, not
/// the default 30, and the container waits for the next run.
#[test]
fn the_binary_gives_up_on_a_silent_store_after_its_timeout() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Silence(Duration::from_secs(40)))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("x.vcon.json", &container("018bcfe5-31", RECORDING))?;
    let mut args = forward_args(&rig, &store.url("/v1/vcons"));
    args.extend(["--vcon-forward-timeout".into(), "1".into()]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let started = Instant::now();
    let (_, err, code) = sipnab(&argv)?;
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "took {:?}: {err}",
        started.elapsed()
    );
    assert_eq!(code, Some(1), "{err}");
    assert!(rig.spool().join("x.vcon.json").exists());
    Ok(())
}

/// SIGTERM stops a polling forwarder promptly, with exit 0, even in the middle
/// of a 60-second wait between passes, and nothing put in the spool
/// afterwards is sent.
#[test]
fn sigterm_stops_the_forwarder_without_sending_more() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    let mut args = forward_args(&rig, &store.url("/v1/vcons"));
    args.retain(|a| a != "--vcon-forward-once");
    // A long interval, so the forwarder is asleep between passes when the
    // signal lands: stopping promptly means waking for it, not finishing the
    // nap.
    args.extend(["--vcon-forward-interval".into(), "60".into()]);
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(&args)
        .env("SIPNAB_LOG", "info")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .tied_to_test()
        .spawn()?;
    let mut stderr = child.stderr.take().ok_or("no stderr")?;
    // Wait for the forwarder to say it is watching the spool.
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    let deadline = Instant::now() + Duration::from_secs(20);
    while !String::from_utf8_lossy(&seen).contains("watching") && Instant::now() < deadline {
        if stderr.read(&mut byte)? == 0 {
            break;
        }
        seen.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&seen).contains("watching"),
        "{}",
        String::from_utf8_lossy(&seen)
    );
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()?;
    assert!(sent.success(), "kill -TERM failed: {sent}");
    let stopped_at = Instant::now();
    rig.drop_in("t.vcon.json", &container("018bcfe5-24", RECORDING))?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if stopped_at.elapsed() > Duration::from_secs(5) {
            child.kill()?;
            return Err("the forwarder did not stop within 5 s of SIGTERM".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut rest = String::new();
    stderr.read_to_string(&mut rest)?;
    assert_eq!(status.code(), Some(0), "{rest}");
    std::thread::sleep(Duration::from_millis(1500));
    assert!(store.requests().is_empty(), "sent after SIGTERM");
    assert!(rig.spool().join("t.vcon.json").exists());
    Ok(())
}

/// At startup the binary refuses a group-readable auth file with exit 2, and
/// never prints the value.
#[test]
fn the_binary_refuses_a_group_readable_auth_file() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new("http://127.0.0.1:9/v1/vcons", "Authorization")?;
    std::fs::set_permissions(rig.auth_file(), std::fs::Permissions::from_mode(0o644))?;
    let args = forward_args(&rig, "http://127.0.0.1:9/v1/vcons");
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (out, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("chmod 600"), "{err}");
    assert!(!out.contains(&secret()) && !err.contains(&secret()));
    Ok(())
}

/// The binary refuses a forwarder that names a capture source, before it
/// opens anything.
#[test]
fn the_binary_refuses_a_forwarder_with_a_capture_flag() -> Result<(), TestError> {
    let rig = Rig::new("http://127.0.0.1:9/v1/vcons", "Authorization")?;
    let mut args = forward_args(&rig, "http://127.0.0.1:9/v1/vcons");
    args.extend(["-I".into(), "tests/fixtures/sip_call.pcap".into()]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("cannot be used with"), "{err}");
    Ok(())
}

// ── The credential from the environment ─────────────────────────────────

/// The forwarder flags for `rig` and `url` with no credential flag: the
/// credential comes from the environment.
fn env_forward_args(rig: &Rig, url: &str) -> Vec<String> {
    let mut args = forward_args(rig, url);
    let at = args
        .iter()
        .position(|a| a == "--vcon-forward-auth-file")
        .unwrap_or(args.len());
    args.drain(at..(at + 2).min(args.len()));
    args
}

/// `SIPNAB_VCON_FORWARD_AUTH` holds what the auth file holds, one
/// `Header-Name: value` line, and the forwarder sends it as that header. The
/// value appears in no output and no failure record, even when the store
/// echoes the request back in a refusal.
#[test]
fn the_credential_can_come_from_the_environment() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| {
        if String::from_utf8_lossy(&req.body).contains(REFUSE_ME) {
            Reply::Status(
                422,
                format!("no: {}", req.header("authorization").join(",")),
            )
        } else {
            Reply::Status(201, String::new())
        }
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("good.vcon.json", &container("018bcfe5-50", RECORDING))?;
    rig.drop_in("bad.vcon.json", &container(REFUSE_ME, RECORDING))?;
    let args = env_forward_args(&rig, &store.url("/v1/vcons"));
    assert!(!args.iter().any(|a| a.contains("auth")), "{args:?}");
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let credential = format!("Authorization: {}", secret());

    let (out, err, code) = sipnab_env(&argv, &[(CREDENTIAL_ENV, &credential)])?;

    assert_eq!(code, Some(1), "stdout: {out}\nstderr: {err}");
    let seen = store.requests();
    assert_eq!(seen.len(), 2, "{seen:?}");
    for req in &seen {
        assert_eq!(req.header("authorization"), [secret().as_str()]);
    }
    assert!(rig.settings.done_dir.join("good.vcon.json").exists());
    let record = std::fs::read_to_string(rig.settings.failed_dir.join("bad.vcon.json.error.json"))?;
    assert!(record.contains("[auth value removed]"), "{record}");
    for text in [&out, &err, &record] {
        assert!(!text.contains(&secret()), "the secret leaked: {text}");
    }
    Ok(())
}

/// A credential from the environment that the store refuses with a 401 echoing
/// it back stops the forwarder with exit 3, and the stop reason it logs carries
/// the removal marker, not the value.
#[test]
fn the_environment_credential_stays_out_of_the_stop_reason() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| {
        Reply::Status(
            401,
            format!("rejected: {}", req.header("authorization").join(",")),
        )
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("s.vcon.json", &container("018bcfe5-51", RECORDING))?;
    let args = env_forward_args(&rig, &store.url("/v1/vcons"));
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let credential = format!("Authorization: Bearer {}", secret());
    let (out, err, code) = sipnab_env(&argv, &[(CREDENTIAL_ENV, &credential)])?;
    assert_eq!(code, Some(3), "{err}");
    assert!(
        err.lines()
            .any(|l| l.contains("401") && l.contains("[auth value removed]")),
        "{err}"
    );
    assert!(
        !out.contains(&secret()) && !err.contains(&secret()),
        "{err}"
    );
    Ok(())
}

/// The credential has one source. The environment variable and
/// `--vcon-forward-auth-file` together are refused before anything is sent,
/// naming both flags and quoting neither value.
#[test]
fn the_environment_credential_conflicts_with_the_auth_file() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("c.vcon.json", &container("018bcfe5-52", RECORDING))?;
    let args = forward_args(&rig, &store.url("/v1/vcons"));
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let credential = format!("Authorization: {}", secret());
    let (out, err, code) = sipnab_env(&argv, &[(CREDENTIAL_ENV, &credential)])?;
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("--vcon-forward-auth ") || err.contains("--vcon-forward-auth <"),
        "{err}"
    );
    assert!(err.contains("--vcon-forward-auth-file"), "{err}");
    assert!(
        !out.contains(&secret()) && !err.contains(&secret()),
        "{err}"
    );
    assert!(store.requests().is_empty());
    assert!(rig.spool().join("c.vcon.json").exists());
    Ok(())
}

/// An empty or blank credential in the environment is refused with exit 2,
/// and so is one that is not a `Header-Name: value` line, without quoting it.
#[test]
fn an_unusable_environment_credential_is_refused() -> Result<(), TestError> {
    let rig = Rig::new("http://127.0.0.1:9/v1/vcons", "Authorization")?;
    let args = env_forward_args(&rig, "http://127.0.0.1:9/v1/vcons");
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let token_only = secret();
    for value in ["", "   ", token_only.as_str()] {
        let (out, err, code) = sipnab_env(&argv, &[(CREDENTIAL_ENV, value)])?;
        assert_eq!(code, Some(2), "{value:?}: {err}");
        assert!(
            err.contains(CREDENTIAL_ENV) || err.contains("--vcon-forward-auth <"),
            "{value:?}: {err}"
        );
        assert!(!err.contains("required arguments"), "{value:?}: {err}");
        assert!(
            !out.contains(&secret()) && !err.contains(&secret()),
            "{err}"
        );
    }
    Ok(())
}

/// `--help` names the environment variable but never shows its value.
#[test]
fn help_never_shows_the_environment_credential() -> Result<(), TestError> {
    let credential = format!("Authorization: {}", secret());
    let (out, err, code) = sipnab_env(&["--help"], &[(CREDENTIAL_ENV, &credential)])?;
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains(CREDENTIAL_ENV),
        "--help does not name the variable"
    );
    assert!(!out.contains(&secret()) && !err.contains(&secret()));
    Ok(())
}

/// A capture run is unaffected by a credential exported for the forwarder:
/// the variable is read only by `--vcon-forward`.
#[test]
fn a_capture_run_ignores_an_exported_credential() -> Result<(), TestError> {
    let credential = format!("Authorization: {}", secret());
    let (out, err, code) = sipnab_env(
        &["-N", "--no-config", "-I", "tests/fixtures/sip_call.pcap"],
        &[(CREDENTIAL_ENV, &credential)],
    )?;
    assert_eq!(code, Some(0), "{err}");
    assert!(!out.contains(&secret()) && !err.contains(&secret()));
    Ok(())
}

// ── Settings from sipnab.toml ───────────────────────────────────────────

/// A `sipnab.toml` holding `[vcon_forward]` with `body`, in `rig`'s directory.
fn write_forward_config(rig: &Rig, body: &str) -> Result<PathBuf, TestError> {
    let path = rig.dir.path().join("sipnab.toml");
    std::fs::write(
        &path,
        format!("[vcon_forward]\nallow_http = true\n{body}\n"),
    )?;
    Ok(path)
}

/// TOML's spelling of `path` as a string.
fn toml_path(path: &Path) -> String {
    format!("{:?}", path.display().to_string())
}

/// Every `[vcon_forward]` setting can come from `sipnab.toml`: with only the
/// spool and `--vcon-forward-once` on the command line, the forwarder posts to
/// the file's URL with the file's credential and moves each container to the
/// file's directories.
#[test]
fn the_forwarder_reads_its_settings_from_sipnab_toml() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| {
        if String::from_utf8_lossy(&req.body).contains(REFUSE_ME) {
            Reply::Status(400, "no".into())
        } else {
            Reply::Status(201, String::new())
        }
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("ok.vcon.json", &container("018bcfe5-53", RECORDING))?;
    rig.drop_in("no.vcon.json", &container(REFUSE_ME, RECORDING))?;
    let sent = rig.dir.path().join("sent");
    let held = rig.dir.path().join("held");
    let config = write_forward_config(
        &rig,
        &format!(
            "url = {:?}\nauth_file = {}\ndone = {}\nfailed = {}\ninterval = 2\ntimeout = 5\n\
             backoff_first = 3\nbackoff_cap = 60\n\
             max_response_head = 32768\nmax_error_body = 4096",
            store.url("/v1/vcons"),
            toml_path(&rig.auth_file()),
            toml_path(&sent),
            toml_path(&held),
        ),
    )?;
    let spool = rig.spool().display().to_string();
    let config = config.display().to_string();
    let (out, err, code) = sipnab(&[
        "--vcon-forward",
        &spool,
        "--config",
        &config,
        "--vcon-forward-once",
    ])?;
    assert_eq!(code, Some(1), "stdout: {out}\nstderr: {err}");
    assert_eq!(store.requests().len(), 2, "{err}");
    assert!(sent.join("ok.vcon.json").exists(), "{err}");
    assert!(held.join("no.vcon.json.error.json").exists(), "{err}");
    assert!(
        !rig.settings.done_dir.exists(),
        "the default directory was used"
    );
    Ok(())
}

/// A flag overrides its `[vcon_forward]` key: the file names a store on the
/// discard port and a delivered directory, the flags name the live store and
/// another directory, and the flags win.
#[test]
fn a_flag_overrides_its_sipnab_toml_key() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("ok.vcon.json", &container("018bcfe5-54", RECORDING))?;
    let from_file = rig.dir.path().join("from-file");
    let from_flag = rig.dir.path().join("from-flag");
    let config = write_forward_config(
        &rig,
        &format!(
            "url = \"http://127.0.0.1:9/v1/vcons\"\nauth_file = \"/nonexistent/auth\"\n\
             done = {}",
            toml_path(&from_file),
        ),
    )?;
    let (spool, config, auth, done, url) = (
        rig.spool().display().to_string(),
        config.display().to_string(),
        rig.auth_file().display().to_string(),
        from_flag.display().to_string(),
        store.url("/v1/vcons"),
    );
    let (out, err, code) = sipnab(&[
        "--vcon-forward",
        &spool,
        "--config",
        &config,
        "--allow-http",
        "--vcon-forward-url",
        &url,
        "--vcon-forward-auth-file",
        &auth,
        "--vcon-forward-done",
        &done,
        "--vcon-forward-once",
    ])?;
    assert_eq!(code, Some(0), "stdout: {out}\nstderr: {err}");
    assert_eq!(store.requests().len(), 1);
    assert!(from_flag.join("ok.vcon.json").exists(), "{err}");
    assert!(!from_file.exists(), "the key's directory was used");
    Ok(())
}

// ── Configured limits and back-off ──────────────────────────────────────

/// The failure record keeps at most the configured number of bytes of the
/// store's answer, and says when it cut it; a limit above the answer's size
/// keeps all of it.
#[test]
fn a_configured_error_body_limit_bounds_the_failure_record() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(400, format!("bad: {}", "x".repeat(5000))))?;
    for (limit, cut) in [(100usize, true), (10_000, false)] {
        let mut rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
        rig.settings.limits.error_body = limit;
        rig.drop_in("f.vcon.json", &container("018bcfe5-60", RECORDING))?;
        let report = rig.forwarder()?.pass(Instant::now(), &never);
        assert_eq!(report.refused, ["f.vcon.json"]);
        let text = std::fs::read_to_string(rig.settings.failed_dir.join("f.vcon.json.error.json"))?;
        let record: serde_json::Value = serde_json::from_str(&text)?;
        let body = record["body"].as_str().ok_or("no body")?;
        assert!(body.len() <= limit, "{limit}: {} bytes", body.len());
        assert_eq!(record["body_truncated"], cut, "{limit}");
        if !cut {
            assert_eq!(body.len(), 5005, "{limit}");
        }
    }
    Ok(())
}

/// An answer whose status line and headers exceed the configured head limit
/// is no answer: the container waits for a retry. The same answer under the
/// default limit delivers.
#[test]
fn a_configured_response_head_limit_is_honored() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| {
        Reply::Raw(format!(
            "HTTP/1.1 201 Created\r\nX-Padding: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "a".repeat(2000)
        ))
    })?;
    let mut rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.settings.limits.response_head = 512;
    rig.drop_in("h.vcon.json", &container("018bcfe5-61", RECORDING))?;
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    assert_eq!(report.waiting, ["h.vcon.json"], "{report:?}");
    assert!(rig.spool().join("h.vcon.json").exists());

    rig.settings.limits = ReadLimits::default();
    let report = rig.forwarder()?.pass(Instant::now(), &never);
    assert_eq!(report.delivered, ["h.vcon.json"], "{report:?}");
    Ok(())
}

/// A container that draws a 5xx waits the configured first delay, not the
/// default one, before its next try.
#[test]
fn a_configured_backoff_spaces_the_retries() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(503, "busy".into()))?;
    let mut rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.settings.backoff = BackoffPolicy {
        first_secs: 10,
        cap_secs: 10,
    };
    rig.drop_in("r.vcon.json", &container("018bcfe5-62", RECORDING))?;
    let mut fwd = rig.forwarder()?;
    let t0 = Instant::now();
    fwd.pass(t0, &never);
    assert_eq!(store.requests().len(), 1);
    // Past the default first delay of 2 s, inside the configured 10 s.
    fwd.pass(t0 + Duration::from_secs(5), &never);
    assert_eq!(
        store.requests().len(),
        1,
        "retried before the configured delay"
    );
    fwd.pass(
        t0 + Duration::from_secs(10) + Duration::from_millis(1),
        &never,
    );
    assert_eq!(
        store.requests().len(),
        2,
        "not retried after the configured delay"
    );
    Ok(())
}

// ── Store kinds ─────────────────────────────────────────────────────────

/// A stand-in for vcon.store as the maintainer measured it on 2026-10-07,
/// before the store accepted the forms the drafts define: `POST /v1/vcons`
/// with `Authorization: Bearer <key>`; `400` for `extensions` as an array and
/// for a Dialog Object without `type` and `parties`; `409` for a uuid it
/// holds; `201` otherwise. The store answers this way no longer.
fn vcon_store_stand_in(key: String) -> Result<FakeStore, TestError> {
    let held = Arc::new(Mutex::new(Vec::<String>::new()));
    FakeStore::start(move |req, _| {
        if req.method != "POST" || req.target != "/v1/vcons" {
            return Reply::Status(404, "not found".into());
        }
        if req.header("authorization") != [format!("Bearer {key}").as_str()] {
            return Reply::Status(401, "unauthorized".into());
        }
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
            return Reply::Status(400, "invalid JSON".into());
        };
        if doc["extensions"].is_array() {
            return Reply::Status(400, "extensions: Expected object, received array".into());
        }
        let dialogs = doc["dialog"].as_array().cloned().unwrap_or_default();
        if dialogs
            .iter()
            .any(|d| d.get("type").is_none() || d.get("parties").is_none())
        {
            return Reply::Status(400, "dialog: type and parties required".into());
        }
        let uuid = doc["uuid"].as_str().unwrap_or_default().to_string();
        let mut stored = held.lock();
        if stored.contains(&uuid) {
            return Reply::Status(409, "exists".into());
        }
        stored.push(uuid);
        Reply::Status(201, "{}".into())
    })
}

/// The bodies a stand-in stored, in the order it accepted them.
type Held = Arc<Mutex<Vec<Vec<u8>>>>;

/// The `recording` Dialog Object sipnab writes for a call without audio:
/// typed, with no `parties` and no content.
const PLACEHOLDER: &str = r#"{"type":"recording","start":"2026-10-07T12:00:00+00:00"}"#;

/// `--vcon-forward-kind vcon-store` with the store's base URL and the bare key
/// in the environment posts to `/v1/vcons` with `Authorization: Bearer <key>`
/// and sends each container byte for byte, the array `extensions` and a
/// parties-less `recording` placeholder included; the 2026-10-11 stand-in
/// stores both as sent. The key appears in no output.
#[test]
fn the_vcon_store_kind_sends_the_container_unchanged_by_default() -> Result<(), TestError> {
    let key = secret();
    let (store, held) = vcon_store_2026_10_11_stand_in(key.clone())?;
    let rig = Rig::new(&store.url("/"), "Authorization")?;
    let with_audio = container("018bcfe5-6800-8a6b-a667-78f1c5213871", RECORDING);
    let without = container("018bcfe5-6800-8a6b-a667-78f1c5213872", PLACEHOLDER);
    rig.drop_in("a.vcon.json", &with_audio)?;
    rig.drop_in("b.vcon.json", &without)?;
    let spool = rig.spool().display().to_string();
    let base = format!("http://{}", store.addr);
    let (out, err, code) = sipnab_env(
        &[
            "--vcon-forward",
            &spool,
            "--no-config",
            "--vcon-forward-kind",
            "vcon-store",
            "--allow-http",
            "--vcon-forward-url",
            &base,
            "--vcon-forward-once",
        ],
        &[(CREDENTIAL_ENV, &key)],
    )?;
    assert_eq!(code, Some(0), "stdout: {out}\nstderr: {err}");
    let seen = store.requests();
    assert_eq!(seen.len(), 2, "{err}");
    let mut sent: Vec<Vec<u8>> = seen.iter().map(|r| r.body.clone()).collect();
    sent.sort();
    let mut expected = vec![with_audio.into_bytes(), without.into_bytes()];
    expected.sort();
    assert_eq!(sent, expected, "the copy sent was changed");
    let mut stored = held.lock().clone();
    stored.sort();
    assert_eq!(stored, expected);
    for text in [&out, &err] {
        assert!(!text.contains(&key), "the key leaked: {text}");
    }
    for name in ["a.vcon.json", "b.vcon.json"] {
        assert!(rig.settings.done_dir.join(name).exists(), "{name}: {err}");
    }
    Ok(())
}

/// Against the 2026-10-07 stand-in, the `vcon-store` kind sends the array
/// form and draws `400`, and the container goes to the failed directory with
/// the store's answer in its record: sipnab no longer rewrites the copy it
/// sends for a store that refuses the drafts' forms.
#[test]
fn the_2026_10_07_stand_in_refuses_the_default_copy() -> Result<(), TestError> {
    let key = secret();
    let store = vcon_store_stand_in(key.clone())?;
    let rig = Rig::new(&store.url("/"), "Authorization")?;
    rig.drop_in("a.vcon.json", &container("018bcfe5-74", RECORDING))?;
    let spool = rig.spool().display().to_string();
    let base = format!("http://{}", store.addr);
    let (out, err, code) = sipnab_env(
        &[
            "--vcon-forward",
            &spool,
            "--no-config",
            "--vcon-forward-kind",
            "vcon-store",
            "--allow-http",
            "--vcon-forward-url",
            &base,
            "--vcon-forward-once",
        ],
        &[(CREDENTIAL_ENV, &key)],
    )?;
    assert_eq!(code, Some(1), "stdout: {out}\nstderr: {err}");
    let record = std::fs::read_to_string(rig.settings.failed_dir.join("a.vcon.json.error.json"))?;
    assert!(
        record.contains("400") && record.contains("Expected object"),
        "{record}"
    );
    Ok(())
}

/// A stand-in for vcon.store as measured against `https://api.vcon.store` on
/// 2026-10-11, after its maintainer fixed the duplicate case: `POST /v1/vcons`
/// answers `201` for a new uuid and `409` with this body for one it holds;
/// `PUT /v1/vcons/{uuid}` with a body of the same uuid answers `200` and
/// replaces the held container. `GET /v1/vcons/{uuid}` answers with the held
/// container and a `_meta` member of the store's own. Every container it holds
/// is kept, by uuid, as the bytes sent.
fn vcon_store_2026_10_11_stand_in(key: String) -> Result<(FakeStore, Held), TestError> {
    let held: Held = Arc::new(Mutex::new(Vec::new()));
    let kept = held.clone();
    let store = FakeStore::start(move |req, _| {
        if req.header("authorization") != [format!("Bearer {key}").as_str()] {
            return Reply::Status(401, "unauthorized".into());
        }
        let mut stored = kept.lock();
        if req.method == "GET" {
            let uuid = req.target.trim_start_matches("/v1/vcons/");
            return stored
                .iter()
                .map(|bytes| String::from_utf8_lossy(bytes))
                .find(|text| text.contains(uuid))
                .map_or(Reply::Status(404, "not found".into()), |text| {
                    Reply::Status(200, text.replacen('{', r#"{"_meta":{},"#, 1))
                });
        }
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
            return Reply::Status(400, "invalid JSON".into());
        };
        let uuid = doc["uuid"].as_str().unwrap_or_default().to_owned();
        let position = stored.iter().position(|b| {
            serde_json::from_slice::<serde_json::Value>(b).is_ok_and(|d| d["uuid"] == uuid.as_str())
        });
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/v1/vcons") => {
                if position.is_some() {
                    return Reply::Status(
                        409,
                        format!(
                            r#"{{"error":"vCon already exists","details":[{{"path":["uuid"],"message":"a vCon with uuid {uuid} already exists; use PUT to replace it"}}]}}"#
                        ),
                    );
                }
                stored.push(req.body.clone());
                Reply::Status(201, "{}".into())
            }
            ("PUT", target) if target == format!("/v1/vcons/{uuid}") => {
                match position {
                    Some(i) => stored[i] = req.body.clone(),
                    None => stored.push(req.body.clone()),
                }
                Reply::Status(200, "{}".into())
            }
            _ => Reply::Status(404, "not found".into()),
        }
    })?;
    Ok((store, held))
}

/// The arguments of one pass over `rig`'s spool to the vcon.store stand-in
/// at `base`, with `more` after them.
fn vcon_store_args<'a>(spool: &'a str, base: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "--vcon-forward",
        spool,
        "--no-config",
        "--vcon-forward-kind",
        "vcon-store",
        "--allow-http",
        "--vcon-forward-url",
        base,
        "--vcon-forward-once",
    ];
    args.extend(more);
    args
}

/// The 2026-10-11 stand-in answers `409` to the container it holds, sent
/// again. That one is read back, is the same, and counts as delivered. A later
/// version with more in it needs a replace URL: without one it is refused, the
/// record says why, and it is not sent again.
#[test]
fn a_vcon_store_409_is_judged_by_what_it_holds() -> Result<(), TestError> {
    let key = secret();
    let (store, held) = vcon_store_2026_10_11_stand_in(key.clone())?;
    let rig = Rig::new(&store.url("/"), "Authorization")?;
    let (first, later) = (version(4, 9.58, false)?, version(6, 9.58, true)?);
    let spool = rig.spool().display().to_string();
    let base = format!("http://{}", store.addr);
    let args = vcon_store_args(&spool, &base, &[]);
    for name in ["a.vcon.json", "again.vcon.json"] {
        rig.drop_in(name, &first)?;
        let (_, err, code) = sipnab_env(&args, &[(CREDENTIAL_ENV, &key)])?;
        assert_eq!(code, Some(0), "{err}");
        assert!(rig.settings.done_dir.join(name).exists(), "{err}");
    }
    rig.drop_in("later.vcon.json", &later)?;
    let (out, err, code) = sipnab_env(&args, &[(CREDENTIAL_ENV, &key)])?;
    assert_eq!(code, Some(1), "stdout: {out}\nstderr: {err}");
    let record = failure_record(&rig, "later.vcon.json")?;
    assert_eq!(record["status"], 409, "the record keeps the store's status");
    let reason = record["reason"].as_str().ok_or("a reason")?;
    assert!(
        reason.contains("an earlier version with less in it"),
        "{reason}"
    );
    assert_eq!(
        methods(&store),
        ["POST", "POST", "GET", "POST", "GET"],
        "the refusal was retried: {err}"
    );
    assert_eq!(
        held.lock().clone(),
        vec![first.into_bytes()],
        "the store keeps what it held"
    );
    Ok(())
}

/// With `--vcon-forward-replace-url` naming `PUT /v1/vcons/{uuid}`, a later
/// version with more in it replaces the held copy, and one with less does not.
#[test]
fn a_vcon_store_replace_url_replaces_with_more_and_never_with_less() -> Result<(), TestError> {
    let key = secret();
    let (store, held) = vcon_store_2026_10_11_stand_in(key.clone())?;
    let rig = Rig::new(&store.url("/"), "Authorization")?;
    let (first, later) = (version(4, 9.58, false)?, version(6, 9.58, true)?);
    let spool = rig.spool().display().to_string();
    let base = format!("http://{}", store.addr);
    let replace = format!("{base}/v1/vcons/{{uuid}}");
    let args = vcon_store_args(&spool, &base, &["--vcon-forward-replace-url", &replace]);
    for (name, bytes) in [
        ("a.vcon.json", &first),
        ("b.vcon.json", &later),
        ("c.vcon.json", &first),
    ] {
        rig.drop_in(name, bytes)?;
        let (out, err, code) = sipnab_env(&args, &[(CREDENTIAL_ENV, &key)])?;
        assert_eq!(code, Some(0), "stdout: {out}\nstderr: {err}");
        assert!(rig.settings.done_dir.join(name).exists(), "{err}");
    }
    assert_eq!(
        methods(&store),
        ["POST", "POST", "GET", "PUT", "POST", "GET"],
        "replaced with more, then left alone"
    );
    assert_eq!(
        held.lock().clone(),
        vec![later.into_bytes()],
        "the store holds the later version"
    );
    Ok(())
}

/// A stand-in for a self-hosted conserver, answering as the one in the development lab
/// was measured to answer on 2026-10-07:
/// `POST /vcon/external-ingress?ingress_list=sipnab` with
/// `x-conserver-api-token: <key>`; `403` without the right key; `422` for a
/// body that is not JSON or has no `uuid`; `204` otherwise, a repeated uuid
/// included.
fn conserver_stand_in(key: String) -> Result<FakeStore, TestError> {
    FakeStore::start(move |req, _| {
        if req.method != "POST" || req.target != "/vcon/external-ingress?ingress_list=sipnab" {
            return Reply::Status(404, "{\"detail\":\"Not Found\"}".into());
        }
        if req.header("x-conserver-api-token") != [key.as_str()] {
            return Reply::Status(403, "{\"detail\":\"Invalid API Key\"}".into());
        }
        match serde_json::from_slice::<serde_json::Value>(&req.body) {
            Ok(doc) if doc["uuid"].is_string() => Reply::Status(204, String::new()),
            _ => Reply::Status(422, "{\"detail\":\"invalid\"}".into()),
        }
    })
}

/// `[vcon_forward] kind = "conserver"` with the server's base URL and an
/// auth file holding the bare key: the forwarder posts to the `sipnab`
/// external ingress list with `x-conserver-api-token: <key>`, sends the
/// container unchanged, and delivers on `204`.
#[test]
fn the_conserver_kind_delivers_to_a_conserver_stand_in() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let key = secret();
    let store = conserver_stand_in(key.clone())?;
    let rig = Rig::new(&store.url("/"), "Authorization")?;
    let bytes = container("018bcfe5-71", NO_CONTENT);
    rig.drop_in("a.vcon.json", &bytes)?;
    let bare = rig.dir.path().join("bare.key");
    std::fs::write(&bare, format!("{key}\n"))?;
    std::fs::set_permissions(&bare, std::fs::Permissions::from_mode(0o600))?;
    let config = write_forward_config(
        &rig,
        &format!(
            "kind = \"conserver\"\nurl = \"http://{}\"\nauth_file = {}",
            store.addr,
            toml_path(&bare)
        ),
    )?;
    let (spool, config) = (
        rig.spool().display().to_string(),
        config.display().to_string(),
    );
    let (out, err, code) = sipnab(&[
        "--vcon-forward",
        &spool,
        "--config",
        &config,
        "--vcon-forward-once",
    ])?;
    assert_eq!(code, Some(0), "stdout: {out}\nstderr: {err}");
    let seen = store.requests();
    assert_eq!(seen.len(), 1, "{err}");
    assert_eq!(seen[0].header("x-conserver-api-token"), [key.as_str()]);
    assert_eq!(seen[0].body, bytes.as_bytes(), "the container was changed");
    assert!(rig.settings.done_dir.join("a.vcon.json").exists(), "{err}");
    assert!(!out.contains(&key) && !err.contains(&key));
    Ok(())
}

/// The generic kind is the default and keeps today's rule: an auth file
/// holding a bare key, with no header name, is refused at startup with exit
/// 2, and the refusal does not quote it.
#[test]
fn the_generic_kind_refuses_a_bare_key() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new("http://127.0.0.1:9/v1/vcons", "Authorization")?;
    std::fs::write(rig.auth_file(), format!("{}\n", secret()))?;
    std::fs::set_permissions(rig.auth_file(), std::fs::Permissions::from_mode(0o600))?;
    let args = forward_args(&rig, "http://127.0.0.1:9/v1/vcons");
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (out, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("--vcon-forward-auth-file"), "{err}");
    assert!(!out.contains(&secret()) && !err.contains(&secret()));
    Ok(())
}

/// Two stores, as `docs/vcon.md` chains them: the second forwarder's spool
/// is the first one's delivered directory. A container the first store
/// accepts reaches the second; one the first refuses does not.
#[test]
fn two_chained_forwarders_deliver_to_two_stores() -> Result<(), TestError> {
    let first = FakeStore::start(|req, _| {
        if String::from_utf8_lossy(&req.body).contains(REFUSE_ME) {
            Reply::Status(400, "no".into())
        } else {
            Reply::Status(201, String::new())
        }
    })?;
    let second = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&first.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("ok.vcon.json", &container("018bcfe5-80", RECORDING))?;
    rig.drop_in("no.vcon.json", &container(REFUSE_ME, RECORDING))?;
    let spool = rig.spool().display().to_string();
    let delivered = rig.spool().join("delivered");
    let (first_url, second_url, auth, delivered_text, second_done) = (
        first.url("/v1/vcons"),
        second.url("/v1/vcons"),
        rig.auth_file().display().to_string(),
        delivered.display().to_string(),
        delivered.join("second").display().to_string(),
    );
    let (_, err, code) = sipnab(&[
        "--vcon-forward",
        &spool,
        "--no-config",
        "--allow-http",
        "--vcon-forward-url",
        &first_url,
        "--vcon-forward-auth-file",
        &auth,
        "--vcon-forward-done",
        &delivered_text,
        "--vcon-forward-once",
    ])?;
    assert_eq!(code, Some(1), "{err}");
    let (_, err, code) = sipnab(&[
        "--vcon-forward",
        &delivered_text,
        "--no-config",
        "--allow-http",
        "--vcon-forward-url",
        &second_url,
        "--vcon-forward-auth-file",
        &auth,
        "--vcon-forward-done",
        &second_done,
        "--vcon-forward-once",
    ])?;
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(first.requests().len(), 2);
    let reached = second.requests();
    assert_eq!(reached.len(), 1, "{reached:?}");
    assert!(
        String::from_utf8_lossy(&reached[0].body).contains("00018bcfe580"),
        "the container the first store accepted"
    );
    assert!(delivered.join("second").join("ok.vcon.json").exists());
    assert!(rig.settings.failed_dir.join("no.vcon.json").exists());
    Ok(())
}

/// A forwarder whose config file sipnab refuses exits 1, as any run with a
/// refused config file does, naming the key, and sends nothing.
#[test]
fn a_refused_config_file_stops_the_forwarder_with_exit_1() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in("a.vcon.json", &container("018bcfe5-81", RECORDING))?;
    let config = write_forward_config(&rig, "interval = 0")?;
    let args = forward_args(&rig, &store.url("/v1/vcons"));
    let mut argv: Vec<String> = args.into_iter().filter(|a| a != "--no-config").collect();
    argv.extend(["--config".to_string(), config.display().to_string()]);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("[vcon_forward] interval"), "{err}");
    assert!(store.requests().is_empty());
    Ok(())
}

// ── A redacted spool ────────────────────────────────────────────────────

/// The capture both redacted-spool tests export: one call between
/// `sipp@10.0.2.20` and `test@10.0.2.15`, Call-ID `1-1966@10.0.2.20`.
const REDACT_FIXTURE: &str = "tests/pcap-samples/sip-rtp-g711.pcap";

/// What the capture says about the call that a redacted export must not.
///
/// The Call-ID in its raw and its filename-sanitized spellings, both host
/// addresses in both spellings, and the user part of the caller's URI.
const RAW_IDENTITIES: &[&str] = &[
    "1-1966",
    "10.0.2.20",
    "10_0_2_20",
    "10.0.2.15",
    "10_0_2_15",
    "sipp",
];

/// Export [`REDACT_FIXTURE`] into `spool`, redacted under `key` when one is
/// given, with `--vcon-digest`. Returns (stdout, stderr).
fn export_fixture(spool: &Path, key: Option<&Path>) -> Result<(String, String), TestError> {
    let fixture = format!("{}/{REDACT_FIXTURE}", env!("CARGO_MANIFEST_DIR"));
    let spool = spool.display().to_string();
    let mut args = vec![
        "-N",
        "-q",
        "--no-config",
        "-I",
        &fixture,
        "--export-vcon-when",
        "state == 'Completed'",
        "--export-vcon-dir",
        &spool,
        "--vcon-digest",
        // The console rendering of the capture is the operator's own view of
        // the raw input, which `--redact` does not claim to rewrite; without
        // this the `--vcon-digest` lines share stdout with it.
        "--no-cli-print",
    ];
    let key_text = key.map(|k| k.display().to_string());
    if let Some(k) = key_text.as_deref() {
        args.extend(["--redact", "--redact-key-file", k]);
    }
    let (out, err, code) = sipnab(&args)?;
    assert_eq!(code, Some(0), "the export failed: {err}");
    Ok((out, err))
}

/// The raw identities [`RAW_IDENTITIES`] finds in `text`.
fn leaked_identities(text: &str) -> Vec<&'static str> {
    RAW_IDENTITIES
        .iter()
        .copied()
        .filter(|raw| text.contains(raw))
        .collect()
}

/// A `--redact` export names its spool files after the PSEUDONYMIZED Call-ID,
/// and the forwarder carries that name everywhere it goes.
///
/// The container hid the Call-ID, the host addresses and the user part, and
/// the file name it was written under carried the raw Call-ID — host address
/// and all — into the spool, the `--vcon-digest` line, `delivered/`,
/// `failed/`, the `error.json` record and every forwarder log line. Whoever
/// receives a redacted spool reads the names before any container.
///
/// A 0.5.0 container holds references, which every container numbers from
/// 1, so the name is the keyed pseudonym of the Call-ID: two calls never
/// share a name, and the same key names a re-export the same.
#[test]
fn a_redacted_spool_names_no_raw_identity_anywhere_the_name_travels() -> Result<(), TestError> {
    // The first container is accepted, the second refused, so the name passes
    // through both destinations and both kinds of log line.
    let store = FakeStore::start(|_, index| {
        if index == 0 {
            Reply::Status(201, String::new())
        } else {
            Reply::Status(422, "refused".to_string())
        }
    })?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    // A fixed key, so both exports produce one name and a failure is readable.
    let key = rig.dir.path().join("redact.key");
    secret_file::write(&key, [0x5a_u8; 32])?;

    let (digest_out, export_err) = export_fixture(rig.spool(), Some(&key))?;
    let names = sipnab::app::vcon_forward::pending(rig.spool())?;
    assert_eq!(names.len(), 1, "{names:?}");
    let name = names[0].clone();
    assert!(
        leaked_identities(&name).is_empty() && !name.contains("test"),
        "the redacted container was written as '{name}', which carries {:?}",
        leaked_identities(&name)
    );

    // The container's Call-ID is references; the name is not.
    let container: serde_json::Value =
        serde_json::from_slice(&std::fs::read(rig.spool().join(&name))?)?;
    let call_id = container["dialog"][0]["sip_call_id"]
        .as_str()
        .ok_or("the container has no sip_call_id")?;
    assert!(call_id.contains("__REDACTED_REF_"), "{call_id}");
    assert!(!name.contains("__REDACTED_REF_"), "{name}");

    let args = forward_args(&rig, &store.url("/v1/vcons"));
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (out1, err1, code1) = sipnab(&argv)?;
    assert_eq!(code1, Some(0), "stdout: {out1}\nstderr: {err1}");
    assert!(rig.settings.done_dir.join(&name).exists(), "{err1}");

    // Re-exporting under the same key reuses the name; the store refuses it.
    let (digest_out2, export_err2) = export_fixture(rig.spool(), Some(&key))?;
    assert_eq!(
        sipnab::app::vcon_forward::pending(rig.spool())?,
        std::slice::from_ref(&name)
    );
    let (out2, err2, code2) = sipnab(&argv)?;
    assert_eq!(code2, Some(1), "stdout: {out2}\nstderr: {err2}");

    let mut moved = names_in(&rig.settings.done_dir);
    moved.extend(names_in(&rig.settings.failed_dir));
    assert!(
        moved.iter().any(|n| n == &format!("{name}.error.json")),
        "{moved:?}"
    );
    let record =
        std::fs::read_to_string(rig.settings.failed_dir.join(format!("{name}.error.json")))?;

    // Directory paths are the test's own and not under examination.
    let spool_path = rig.spool().display().to_string();
    let texts = [
        ("moved file names", moved.join("\n")),
        (
            "the --vcon-digest lines",
            format!("{digest_out}{digest_out2}"),
        ),
        ("the export's stderr", format!("{export_err}{export_err2}")),
        ("the error.json record", record),
        ("the forwarder's stdout", format!("{out1}{out2}")),
        ("the forwarder's stderr", format!("{err1}{err2}")),
    ];
    for (what, text) in texts {
        let text = text.replace(&spool_path, "<spool>");
        assert!(
            leaked_identities(&text).is_empty(),
            "{what} carry {:?} from the redacted call:\n{text}",
            leaked_identities(&text)
        );
    }
    Ok(())
}

/// Without `--redact` the spool name is the Call-ID's, exactly as before: the
/// fix for the redacted name must not rename every operator's existing spool.
#[test]
fn an_unredacted_spool_keeps_its_call_id_name() -> Result<(), TestError> {
    let spool = tempfile::tempdir()?;
    let (digest_out, _) = export_fixture(spool.path(), None)?;
    let names = sipnab::app::vcon_forward::pending(spool.path())?;
    assert_eq!(names, ["1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json"]);
    assert!(
        digest_out.contains("  1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json"),
        "{digest_out}"
    );
    Ok(())
}

/// An HTTPS store whose certificate `pki`'s CA issued, accepting every
/// container.
fn tls_store(pki: &tls_pki::TestPki) -> Result<FakeStore, TestError> {
    tls_store_answering(pki, |_, _| Reply::Status(201, String::new()))
}

/// A redirect from an HTTPS store to `http://` is not followed: the
/// credential and the container reach the store that was named and no other,
/// although `--allow-http` is set and the redirect stays on this machine.
#[test]
fn a_redirect_to_plain_http_is_not_followed() -> Result<(), TestError> {
    let pki = tls_pki::test_pki("vcon-forward-redirect")?;
    let plain = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    for status in [301, 302, 307, 308] {
        let to = plain.url("/v1/vcons");
        let store = tls_store_answering(&pki, move |_, _| {
            Reply::Raw(format!(
                "HTTP/1.1 {status} Moved\r\nLocation: {to}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            ))
        })?;
        let mut rig = Rig::new(&format!("https://{}/v1/vcons", store.addr), "Authorization")?;
        rig.settings.ca = Some(PathBuf::from(&pki.ca_file));
        rig.drop_in("r.vcon.json", &container("018bcfe5-99", RECORDING))?;
        let report = rig.forwarder()?.pass(Instant::now(), &never);
        assert!(report.delivered.is_empty(), "{status}: {report:?}");
        assert_eq!(store.requests().len(), 1, "{status}: the store was asked");
        assert!(plain.requests().is_empty(), "{status} was followed");
    }
    Ok(())
}

/// The binary takes `http://` with `--allow-http` alone, and then to this
/// machine only: another address, by number or by a name that resolves to it,
/// is refused at the start.
#[test]
fn the_binary_sends_plain_http_to_this_machine_only() -> Result<(), TestError> {
    for (url, allow, says) in [
        ("http://127.0.0.1:9/v1/vcons", false, "--allow-http"),
        (
            "http://10.0.0.1:9/v1/vcons",
            true,
            "10.0.0.1, which is not loopback",
        ),
        // A resolver reads `10.1` as 10.0.0.1, so it stands for a name that
        // resolves to another machine.
        (
            "http://10.1:9/v1/vcons",
            true,
            "10.0.0.1, which is not loopback",
        ),
        ("http://120.0.0.1:9/v1/vcons", true, "not loopback"),
    ] {
        let rig = Rig::new("https://127.0.0.1:9/v1/vcons", "Authorization")?;
        let mut args = forward_args(&rig, url);
        if !allow {
            args.retain(|a| a != "--allow-http");
        }
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(&args)
            .output()?;
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{url}: {err}");
        assert!(err.contains(says), "{url}: {err}");
    }
    Ok(())
}

/// An HTTPS store whose certificate `pki`'s CA issued, answering by
/// `script`.
fn tls_store_answering(
    pki: &tls_pki::TestPki,
    script: impl Fn(&Recorded, usize) -> Reply + Send + Sync + 'static,
) -> Result<FakeStore, TestError> {
    use rustls::pki_types::pem::PemObject;
    let chain = rustls::pki_types::CertificateDer::pem_file_iter(&pki.cert)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key)?;
    let server = rustls::ServerConfig::builder_with_provider(crate::tls_pki::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    FakeStore::start_with(Arc::new(script), Some(Arc::new(server)))
}

/// `--vcon-forward-extra-ca` adds its CA to the host's bundle: a store its
/// CA issued is reached, though the host's bundle (`SSL_CERT_FILE`, here
/// another test CA) does not hold that CA, and without the flag the same
/// store is refused. The flag replaces both `[vcon_forward] ca` and
/// `[vcon_forward] extra_ca`: a config file naming a CA that did not issue
/// the store's certificate does not stop it.
#[test]
fn the_binary_trusts_an_extra_ca_beside_the_host_bundle() -> Result<(), TestError> {
    let pki = tls_pki::test_pki("vcon-forward-extra")?;
    let host = tls_pki::test_pki("vcon-forward-host")?;
    let store = tls_store(&pki)?;
    let url = format!("https://{}/v1/vcons", store.addr);
    let env = [("SSL_CERT_FILE", host.ca_file.as_str())];

    let rig = Rig::new(&url, "Authorization")?;
    rig.drop_in("a.vcon.json", &container("018bcfe5-31", RECORDING))?;
    let argv: Vec<String> = forward_args(&rig, &url);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab_env(&argv, &env)?;
    assert_eq!(
        code,
        Some(1),
        "the host bundle alone trusted a test CA: {err}"
    );

    let mut args = forward_args(&rig, &url);
    args.extend(["--vcon-forward-extra-ca".into(), pki.ca_file.clone()]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab_env(&argv, &env)?;
    assert_eq!(code, Some(0), "{err}");
    assert!(rig.settings.done_dir.join("a.vcon.json").exists(), "{err}");

    let rig = Rig::new(&url, "Authorization")?;
    rig.drop_in("b.vcon.json", &container("018bcfe5-32", RECORDING))?;
    let config = rig.dir.path().join("forward.toml");
    std::fs::write(
        &config,
        format!("[vcon_forward]\nca = \"{}\"\n", host.ca_file),
    )?;
    let mut args = forward_args(&rig, &url);
    args.retain(|a| a != "--no-config");
    args.extend([
        "--config".into(),
        config.display().to_string(),
        "--vcon-forward-extra-ca".into(),
        pki.ca_file.clone(),
    ]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab_env(&argv, &env)?;
    assert_eq!(
        code,
        Some(0),
        "the flag did not replace [vcon_forward] ca: {err}"
    );
    Ok(())
}

/// The replacing CA and the adding one together are refused: from flags
/// with exit 2, from the config file with exit 1, each naming both.
#[test]
fn the_binary_refuses_ca_and_extra_ca_together() -> Result<(), TestError> {
    let rig = Rig::new("https://127.0.0.1:9/v1/vcons", "Authorization")?;
    let mut args = forward_args(&rig, "https://127.0.0.1:9/v1/vcons");
    args.extend([
        "--vcon-forward-ca".into(),
        "a.pem".into(),
        "--vcon-forward-extra-ca".into(),
        "b.pem".into(),
    ]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("--vcon-forward-ca") && err.contains("--vcon-forward-extra-ca"),
        "{err}"
    );
    let config = rig.dir.path().join("forward.toml");
    std::fs::write(
        &config,
        "[vcon_forward]\nca = \"a.pem\"\nextra_ca = \"b.pem\"\n",
    )?;
    let mut args = forward_args(&rig, "https://127.0.0.1:9/v1/vcons");
    args.retain(|a| a != "--no-config");
    args.extend(["--config".into(), config.display().to_string()]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("[vcon_forward] ca") && err.contains("[vcon_forward] extra_ca"),
        "{err}"
    );
    Ok(())
}

// ── Content-Type ─────────────────────────────────────────────────────────

/// The gzip of `text` (RFC 1952): a gzip format vCon, draft-ietf-vcon-vcon-core-05
/// section 7.2.
fn gzip(text: &str) -> Result<Vec<u8>, TestError> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text.as_bytes())?;
    Ok(encoder.finish()?)
}

/// core-05 section 6.4: a gzip format vCon "SHOULD be identified by the media
/// type application/vcon+gzip when a media type is available, such as in the
/// [HTTPS] Content-Type header". The forwarder sends the file as it is, with
/// that type, whatever `content_type` says for a JSON body.
#[test]
fn a_gzip_format_container_is_posted_as_application_vcon_gzip() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let mut rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    let packed = gzip(&container(
        "018bcfe5-6800-8a6b-a667-78f1c5213a01",
        RECORDING,
    ))?;
    rig.drop_in_bytes("g.vcon.json", &packed)?;
    rig.drop_in(
        "j.vcon.json",
        &container("018bcfe5-6800-8a6b-a667-78f1c5213a02", RECORDING),
    )?;

    let report = rig.forwarder()?.pass(Instant::now(), &never);
    let seen = store.requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].body, packed, "the gzip file was rewritten");
    assert_eq!(seen[0].header("content-type"), ["application/vcon+gzip"]);
    assert_eq!(seen[1].header("content-type"), ["application/json"]);
    assert_eq!(report.delivered, ["g.vcon.json", "j.vcon.json"]);

    rig.settings.content_type = "application/vcon+json".into();
    let packed = gzip(&container(
        "018bcfe5-6800-8a6b-a667-78f1c5213a03",
        RECORDING,
    ))?;
    rig.drop_in_bytes("h.vcon.json", &packed)?;
    rig.drop_in(
        "k.vcon.json",
        &container("018bcfe5-6800-8a6b-a667-78f1c5213a04", RECORDING),
    )?;
    rig.forwarder()?.pass(Instant::now(), &never);
    let seen = store.requests();
    assert_eq!(seen[2].header("content-type"), ["application/vcon+gzip"]);
    assert_eq!(seen[3].header("content-type"), ["application/vcon+json"]);
    Ok(())
}

/// A gzip format container the store already holds is PUT to its uuid,
/// read from inside the gzip, with the gzip media type.
#[test]
fn a_gzip_format_container_is_replaced_by_the_uuid_inside() -> Result<(), TestError> {
    let store = FakeStore::start(|req, _| match req.method.as_str() {
        "POST" => Reply::Status(409, "exists".into()),
        "GET" => Reply::Status(403, "no read scope".into()),
        _ => Reply::Status(200, "{}".into()),
    })?;
    let mut rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.settings.replace_url = Some(store.url("/v1/vcons/{uuid}"));
    let packed = gzip(&container(
        "018bcfe5-6800-8a6b-a667-78f1c5213a05",
        RECORDING,
    ))?;
    rig.drop_in_bytes("g.vcon.json", &packed)?;

    let report = rig.forwarder()?.pass(Instant::now(), &never);
    // The GET that asks what the store holds was refused, and the operator
    // named the replace URL.
    assert_eq!(
        methods(&store),
        ["POST", "GET", "PUT"],
        "asked what the store holds, then replaced"
    );
    let seen = store.requests().split_off(1);
    assert_eq!(
        seen[1].target,
        "/v1/vcons/018bcfe5-6800-8a6b-a667-78f1c5213a05"
    );
    assert_eq!(seen[1].body, packed);
    assert_eq!(seen[1].header("content-type"), ["application/vcon+gzip"]);
    assert_eq!(report.delivered, ["g.vcon.json"]);
    Ok(())
}

/// `--vcon-forward-content-type` reaches the wire from the binary, and a
/// value outside the list is refused with exit 2, naming the flag.
#[test]
fn the_binary_sends_the_content_type_flag_and_refuses_others() -> Result<(), TestError> {
    let store = FakeStore::start(|_, _| Reply::Status(201, String::new()))?;
    let rig = Rig::new(&store.url("/v1/vcons"), "Authorization")?;
    rig.drop_in(
        "j.vcon.json",
        &container("018bcfe5-6800-8a6b-a667-78f1c5213a06", RECORDING),
    )?;
    let mut args = forward_args(&rig, &store.url("/v1/vcons"));
    args.extend([
        "--vcon-forward-content-type".into(),
        "application/vcon".into(),
    ]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (out, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(0), "stdout: {out}\nstderr: {err}");
    assert_eq!(
        store.requests()[0].header("content-type"),
        ["application/vcon"]
    );

    let mut args = forward_args(&rig, &store.url("/v1/vcons"));
    args.extend(["--vcon-forward-content-type".into(), "text/plain".into()]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, err, code) = sipnab(&argv)?;
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("--vcon-forward-content-type"), "{err}");
    Ok(())
}

include!("support/child_lifetime.rs");
