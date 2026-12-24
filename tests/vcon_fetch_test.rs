// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The vCon fetcher (`--vcon-fetch`), driven against a fake store.
//!
//! Every test here talks to a store this file runs itself: a
//! `std::net::TcpListener` on `127.0.0.1` that records each request and
//! answers as its script says, the pattern `vcon_forward_test.rs` uses. No
//! test contacts the internet.
//!
//! Two layers. Most tests drive [`Fetcher`] in-process, one uuid at a time.
//! The tests at the end run the `sipnab` binary, because exit codes,
//! standard input and the refusal of a capture flag exist only at that level.
//!
//! The whole file is gated: the fetcher is part of the non-default `vcon`
//! feature.

#![cfg(all(feature = "vcon", unix))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use sipnab::app::vcon_fetch::{FetchLimits, FetchSettings, Fetched, Fetcher, read_url};
use sipnab::app::vcon_forward::{AuthHeader, Endpoint, StoreKind, UrlUse};

#[path = "support/tls_pki.rs"]
mod tls_pki;

/// Any error, boxed, so `?` works on every error type alike.
type TestError = Box<dyn std::error::Error>;

/// The secret every test's auth file carries. Built at run time so no scanner
/// reads a literal credential here.
fn secret() -> String {
    format!("vcf_test_{}", "7c2e91d04a5b")
}

/// The uuid most tests fetch. Synthetic.
const UUID: &str = "018bcfe5-6800-8a6b-a667-78f1c5213800";

/// One request the fake store received.
#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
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
    /// Answer this status with this JSON body and a `Content-Length`.
    Json(u16, String),
    /// Answer with these bytes exactly: status line, headers and body.
    Raw(Vec<u8>),
    /// Read the request and say nothing, for this long.
    Silence(Duration),
}

/// The script: the request in, the reply out.
type Script = dyn Fn(&Recorded) -> Reply + Send + Sync;

/// A store on `127.0.0.1` that records every request and answers by script.
struct FakeStore {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
}

impl FakeStore {
    /// Plain HTTP.
    fn start(
        script: impl Fn(&Recorded) -> Reply + Send + Sync + 'static,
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
    let req = Recorded {
        method: first.next().unwrap_or_default().to_string(),
        target: first.next().unwrap_or_default().to_string(),
        headers: lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
            .collect(),
    };
    log.lock().push(req.clone());
    let bytes = match script(&req) {
        Reply::Json(code, body) => format!(
            "HTTP/1.1 {code} Scripted\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
        Reply::Raw(bytes) => bytes,
        Reply::Silence(d) => {
            std::thread::sleep(d);
            return Ok(());
        }
    };
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

/// A synthetic container in sipnab's shape: two parties and one recording.
/// Not a capture of anyone's call.
fn container(uuid: &str) -> String {
    format!(
        r#"{{"vcon":"0.4.0","uuid":"{uuid}","created_at":"2026-10-07T12:00:00+00:00","parties":[{{"tel":"+15550100001"}},{{"tel":"+15550100002"}}],"dialog":[{{"type":"recording","parties":[0,1],"start":"2026-10-07T12:00:00+00:00","mediatype":"audio/x-wav","encoding":"base64url","body":"UklGRg"}}],"attachments":[],"analysis":[]}}"#
    )
}

/// What a store of `kind` answers for `container`: the container inside
/// the kind's envelope.
fn enveloped(kind: StoreKind, container: &str) -> String {
    match kind {
        StoreKind::VconStore => {
            // Exactly one closing brace: a container whose last member is
            // an object ends in `}}`.
            let body = container.strip_suffix('}').unwrap_or(container);
            format!(r#"{body},"_meta":{{"owner":"synthetic","stored_at":"2026-10-09"}}}}"#)
        }
        StoreKind::VconMcp => format!(r#"{{"success":true,"vcon":{container}}}"#),
        StoreKind::Generic | StoreKind::Conserver => container.to_string(),
    }
}

/// An output directory and an auth file, and the settings that fetch into it.
struct Rig {
    dir: tempfile::TempDir,
    settings: FetchSettings,
}

impl Rig {
    /// A rig reading `base` as a store of `kind`. The auth file holds the
    /// bare key, or for the generic kind `x-test-auth: <secret>`.
    fn new(base: &str, kind: StoreKind) -> Result<Self, TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let auth_file = dir.path().join("auth");
        let line = match kind {
            StoreKind::Generic => format!("x-test-auth: {}\n", secret()),
            _ => format!("{}\n", secret()),
        };
        std::fs::write(&auth_file, line)?;
        std::fs::set_permissions(&auth_file, std::fs::Permissions::from_mode(0o600))?;
        let settings = FetchSettings {
            url: read_url(&Endpoint::parse(base, UrlUse::FETCHER, true)?, kind)?,
            kind,
            auth: AuthHeader::read_file_for(&auth_file, "--vcon-fetch-auth-file", kind)?,
            ca: None,
            extra_ca: None,
            client_cert: None,
            client_key: None,
            timeout: Duration::from_secs(5),
            limits: FetchLimits {
                response_head: 64 * 1024,
                max_size: 1024 * 1024,
            },
            out_dir: dir.path().join("out"),
            overwrite: false,
            decrypt: None,
        };
        Ok(Self { dir, settings })
    }

    fn auth_file(&self) -> PathBuf {
        self.dir.path().join("auth")
    }

    fn out(&self, uuid: &str) -> PathBuf {
        self.settings.out_dir.join(format!("{uuid}.vcon.json"))
    }

    fn fetch(&self, uuid: &str) -> Result<Fetched, TestError> {
        Ok(Fetcher::new(self.settings.clone())?.fetch_one(uuid))
    }
}

// ── Each kind ───────────────────────────────────────────────────────────

/// Each kind GETs its read path with its auth header, the key from the auth
/// file in it and no other auth header, carrying sipnab's User-Agent; the
/// file written is the container without the kind's envelope.
#[test]
fn each_kind_reads_its_path_with_its_header_and_strips_its_envelope() -> Result<(), TestError> {
    let cases = [
        (
            StoreKind::Generic,
            "/store/{uuid}/raw",
            format!("/store/{UUID}/raw"),
            "x-test-auth",
            secret(),
        ),
        (
            StoreKind::VconStore,
            "",
            format!("/v1/vcons/{UUID}"),
            "authorization",
            format!("Bearer {}", secret()),
        ),
        (
            StoreKind::Conserver,
            "",
            format!("/vcon/{UUID}"),
            "x-conserver-api-token",
            secret(),
        ),
        (
            StoreKind::VconMcp,
            "",
            format!("/api/v1/vcons/{UUID}"),
            "authorization",
            format!("Bearer {}", secret()),
        ),
    ];
    for (kind, base_path, want_target, header, value) in cases {
        let bytes = container(UUID);
        let answer = enveloped(kind, &bytes);
        let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
        let rig = Rig::new(&store.url(base_path), kind)?;

        let got = rig.fetch(UUID)?;

        let seen = store.requests();
        assert_eq!(seen.len(), 1, "{kind:?}: {seen:?}");
        let req = &seen[0];
        assert_eq!(req.method, "GET", "{kind:?}");
        assert_eq!(req.target, want_target, "{kind:?}");
        assert_eq!(req.header(header), [value.as_str()], "{kind:?}");
        for other in ["authorization", "x-conserver-api-token", "x-test-auth"] {
            if other != header {
                assert!(req.header(other).is_empty(), "{kind:?} also sent {other}");
            }
        }
        assert_eq!(
            req.header("user-agent"),
            [format!("sipnab/{}", env!("CARGO_PKG_VERSION")).as_str()],
            "{kind:?}"
        );
        assert_eq!(
            got,
            Fetched::Saved {
                path: rig.out(UUID),
                findings: Vec::new()
            },
            "{kind:?}"
        );
        assert_eq!(std::fs::read_to_string(rig.out(UUID))?, bytes, "{kind:?}");
    }
    Ok(())
}

/// A vcon.store answer without `_meta` is written as it came.
#[test]
fn a_vcon_store_answer_without_its_envelope_is_written_as_it_came() -> Result<(), TestError> {
    let bytes = container(UUID);
    let answer = bytes.clone();
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::VconStore)?;
    assert!(matches!(rig.fetch(UUID)?, Fetched::Saved { .. }));
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, bytes);
    Ok(())
}

/// A vcon-mcp answer that is not its envelope is refused, and nothing is
/// written.
#[test]
fn a_vcon_mcp_answer_without_its_envelope_is_refused() -> Result<(), TestError> {
    let answer = container(UUID);
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::VconMcp)?;
    let got = rig.fetch(UUID)?;
    assert!(
        matches!(&got, Fetched::Failed(why) if why.contains("vcon")),
        "{got:?}"
    );
    assert!(!rig.out(UUID).exists());
    Ok(())
}

// ── What the store answers ──────────────────────────────────────────────

/// 401 and 403 halt the run, naming the status, and write nothing; the
/// credential appears in no message.
#[test]
fn a_refused_credential_halts() -> Result<(), TestError> {
    for status in [401, 403] {
        let store = FakeStore::start(move |_| {
            Reply::Json(status, format!(r#"{{"error":"bad key {}"}}"#, secret()))
        })?;
        let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
        let got = rig.fetch(UUID)?;
        match &got {
            Fetched::Halt(why) => {
                assert!(why.contains(&status.to_string()), "{why}");
                assert!(!why.contains(&secret()), "the credential leaked: {why}");
            }
            other => return Err(format!("{status}: {other:?}").into()),
        }
        assert!(!rig.out(UUID).exists());
    }
    Ok(())
}

/// 404 is "not found", and writes nothing.
#[test]
fn a_missing_container_is_not_found() -> Result<(), TestError> {
    let store = FakeStore::start(|_| Reply::Json(404, r#"{"error":"Not found"}"#.into()))?;
    let rig = Rig::new(&store.url(""), StoreKind::VconStore)?;
    assert_eq!(rig.fetch(UUID)?, Fetched::NotFound);
    assert!(!rig.out(UUID).exists());
    Ok(())
}

/// Another status fails that uuid, naming the status, and writes nothing.
#[test]
fn another_status_fails_the_uuid() -> Result<(), TestError> {
    let store = FakeStore::start(|_| Reply::Json(500, r#"{"error":"down"}"#.into()))?;
    let rig = Rig::new(&store.url(""), StoreKind::VconStore)?;
    let got = rig.fetch(UUID)?;
    assert!(
        matches!(&got, Fetched::Failed(why) if why.contains("500")),
        "{got:?}"
    );
    assert!(!rig.out(UUID).exists());
    Ok(())
}

/// An answer larger than the size limit is refused naming the setting,
/// whether its length is declared or not, and nothing is written.
#[test]
fn an_oversized_answer_is_refused() -> Result<(), TestError> {
    let big = container(UUID).replace("UklGRg", &"A".repeat(4096));
    let declared = big.clone();
    let undeclared = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{big}"
    )
    .into_bytes();
    for reply in [
        Arc::new(move |_: &Recorded| Reply::Json(200, declared.clone())) as Arc<Script>,
        Arc::new(move |_: &Recorded| Reply::Raw(undeclared.clone())),
    ] {
        let store = FakeStore::start_with(reply, None)?;
        let mut rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
        rig.settings.limits.max_size = 1024;
        let got = rig.fetch(UUID)?;
        assert!(
            matches!(&got, Fetched::Failed(why) if why.contains("--vcon-fetch-max-size")),
            "{got:?}"
        );
        assert!(!rig.out(UUID).exists());
    }
    Ok(())
}

/// A chunked answer within the limit is read whole.
#[test]
fn a_chunked_answer_is_read_whole() -> Result<(), TestError> {
    let bytes = container(UUID);
    let (a, b) = bytes.split_at(40);
    let raw = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
        a.len(),
        b.len()
    )
    .into_bytes();
    let store = FakeStore::start(move |_| Reply::Raw(raw.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    assert!(matches!(rig.fetch(UUID)?, Fetched::Saved { .. }));
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, bytes);
    Ok(())
}

/// An answer that is not JSON, or ends before its declared length, is
/// refused and nothing is written.
#[test]
fn an_answer_that_is_not_json_is_refused() -> Result<(), TestError> {
    let short = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: 9999\r\nConnection: close\r\n\r\n{}",
        container(UUID)
    )
    .into_bytes();
    for reply in [
        Arc::new(|_: &Recorded| Reply::Json(200, "<html>proxy error</html>".into())) as Arc<Script>,
        Arc::new(move |_: &Recorded| Reply::Raw(short.clone())),
    ] {
        let store = FakeStore::start_with(reply, None)?;
        let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
        let got = rig.fetch(UUID)?;
        assert!(matches!(&got, Fetched::Failed(_)), "{got:?}");
        assert!(!rig.out(UUID).exists());
    }
    Ok(())
}

/// A container the store holds under another uuid is refused.
#[test]
fn a_container_with_another_uuid_is_refused() -> Result<(), TestError> {
    let answer = container("11111111-2222-3333-4444-555555555555");
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let got = rig.fetch(UUID)?;
    assert!(
        matches!(&got, Fetched::Failed(why) if why.contains("uuid")),
        "{got:?}"
    );
    assert!(!rig.out(UUID).exists());
    Ok(())
}

/// A container the schema refuses is still written, as the store holds it,
/// and the findings are reported.
#[test]
fn an_invalid_container_is_written_and_reported() -> Result<(), TestError> {
    let bytes = container(UUID).replace(r#""parties":[{"tel""#, r#""parties":[{"tel":5,"x""#);
    let answer = bytes.clone();
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    match rig.fetch(UUID)? {
        Fetched::Saved { path, findings } => {
            assert_eq!(path, rig.out(UUID));
            assert!(!findings.is_empty());
            assert!(
                findings.iter().any(|f| f.contains("/parties/0")),
                "{findings:?}"
            );
        }
        other => return Err(format!("{other:?}").into()),
    }
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, bytes);
    Ok(())
}

// ── The file ────────────────────────────────────────────────────────────

/// The file is mode 0600 and the directory created for it 0700.
#[test]
fn the_file_is_private() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let answer = container(UUID);
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    assert!(matches!(rig.fetch(UUID)?, Fetched::Saved { .. }));
    let file = std::fs::metadata(rig.out(UUID))?.permissions().mode() & 0o777;
    assert_eq!(file, 0o600, "file mode {file:o}");
    let dir = std::fs::metadata(&rig.settings.out_dir)?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir, 0o700, "directory mode {dir:o}");
    Ok(())
}

/// A file that exists is not replaced, and the store is not asked; with
/// overwrite it is replaced.
#[test]
fn an_existing_file_is_kept_unless_overwrite() -> Result<(), TestError> {
    let answer = container(UUID);
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let mut rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    std::fs::create_dir_all(&rig.settings.out_dir)?;
    std::fs::write(rig.out(UUID), "kept")?;

    assert_eq!(rig.fetch(UUID)?, Fetched::Exists(rig.out(UUID)));
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, "kept");
    assert!(store.requests().is_empty());

    rig.settings.overwrite = true;
    assert!(matches!(rig.fetch(UUID)?, Fetched::Saved { .. }));
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, container(UUID));
    Ok(())
}

/// A symbolic link in the file's place is not followed, with or without
/// overwrite.
#[test]
fn a_symbolic_link_in_the_file_s_place_is_not_followed() -> Result<(), TestError> {
    let answer = container(UUID);
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let mut rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    std::fs::create_dir_all(&rig.settings.out_dir)?;
    let target = rig.dir.path().join("elsewhere");
    std::fs::write(&target, "untouched")?;
    std::os::unix::fs::symlink(&target, rig.out(UUID))?;
    rig.settings.overwrite = true;
    let _ = rig.fetch(UUID)?;
    assert_eq!(std::fs::read_to_string(&target)?, "untouched");
    Ok(())
}

// ── HTTPS ───────────────────────────────────────────────────────────────

/// An `https://` store is read with the CA named, and refused without it.
#[test]
fn an_https_store_is_read_with_the_named_ca() -> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject;
    let pki = tls_pki::test_pki("vcon-fetch")?;
    let chain = rustls::pki_types::CertificateDer::pem_file_iter(&pki.cert)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key)?;
    let server = rustls::ServerConfig::builder_with_provider(crate::tls_pki::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    let answer = container(UUID);
    let store = FakeStore::start_with(
        Arc::new(move |_: &Recorded| Reply::Json(200, answer.clone())),
        Some(Arc::new(server)),
    )?;
    let mut rig = Rig::new(&format!("https://{}", store.addr), StoreKind::Conserver)?;
    rig.settings.ca = Some(PathBuf::from(&pki.ca_file));
    assert!(matches!(rig.fetch(UUID)?, Fetched::Saved { .. }));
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

/// A store that requires a client certificate is read by a fetcher that
/// presents one; without one the refusal says which settings name it, and a
/// certificate without its key is refused before anything is asked.
#[test]
fn a_store_that_requires_a_client_certificate_is_read() -> Result<(), TestError> {
    let pki = tls_pki::test_pki("vcon-fetch-mtls")?;
    let ca = tls_pki::client_ca("vcon-fetch-mtls")?;
    let own = ca.issue("fetcher", tls_pki::Validity::Current)?;
    let answer = container(UUID);
    let store = FakeStore::start_with(
        Arc::new(move |_: &Recorded| Reply::Json(200, answer.clone())),
        Some(mutual_tls(&pki, &ca)?),
    )?;
    let mut rig = Rig::new(&format!("https://{}", store.addr), StoreKind::Conserver)?;
    rig.settings.ca = Some(PathBuf::from(&pki.ca_file));
    let refused = format!("{:?}", rig.fetch(UUID)?);
    assert!(
        refused.contains("name one with --vcon-fetch-client-cert and its key with"),
        "{refused}"
    );
    rig.settings.client_cert = Some(PathBuf::from(&own.cert_file));
    let half = rig
        .fetch(UUID)
        .err()
        .ok_or("a certificate without its key")?;
    assert!(
        half.to_string()
            .contains("--vcon-fetch-client-cert needs --vcon-fetch-client-key"),
        "{half}"
    );
    rig.settings.client_key = Some(PathBuf::from(&own.key_file));
    let read = rig.fetch(UUID)?;
    assert!(matches!(read, Fetched::Saved { .. }), "{read:?}");
    Ok(())
}

// ── Encrypted containers ────────────────────────────────────────────────

const JOSE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vcon-jose");

/// `name` from the encryption fixtures, copied to `dir` with mode 0600: the
/// fetcher refuses a private key other users can read, and git checks the
/// fixtures out 0644.
fn private_key_copy(dir: &Path, name: &str) -> Result<PathBuf, TestError> {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::copy(format!("{JOSE}/{name}"), &path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(path)
}

/// `container(uuid)`, signed and encrypted to the fixture certificate, as
/// an encrypting `[[vcon.rule]]` writes it.
fn sealed(uuid: &str) -> Result<String, TestError> {
    use sipnab::output::vcon_jose::{Recipient, Signer, seal};
    let key = std::fs::read_to_string(format!("{JOSE}/fake_grp.key"))?;
    let cert = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let bytes = seal(
        container(uuid).as_bytes(),
        uuid,
        &Signer::from_pem(&key, &cert)?,
        &Recipient::from_cert_pem(&cert)?,
    )?;
    Ok(String::from_utf8(bytes)?)
}

/// The SHA-256 fingerprint of the fixture certificate, as openssl prints it.
fn fixture_fingerprint() -> Result<String, TestError> {
    use base64::Engine as _;
    use sha2::Digest as _;
    let pem = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64)?;
    Ok(sha2::Sha256::digest(&der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

impl Rig {
    /// This rig, opening encrypted containers with the fixture key `name`.
    fn decrypting(mut self, name: &str) -> Result<Self, TestError> {
        let key = private_key_copy(self.dir.path(), name)?;
        self.settings.decrypt = Some(Arc::new(sipnab::output::vcon_jose::Opener::load(&key)?));
        Ok(self)
    }
}

/// With the recipient's key, an encrypted container is decrypted, its
/// signature verified, and the unsigned container written: byte for byte
/// what was sealed. The outcome names the signer's certificate.
#[test]
fn an_encrypted_container_is_decrypted_with_the_key() -> Result<(), TestError> {
    let answer = sealed(UUID)?;
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?.decrypting("fake_grp.key")?;
    match rig.fetch(UUID)? {
        Fetched::Decrypted {
            path,
            findings,
            signer,
        } => {
            assert_eq!(path, rig.out(UUID));
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(signer, fixture_fingerprint()?);
        }
        other => return Err(format!("{other:?}").into()),
    }
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, container(UUID));
    Ok(())
}

/// Through vcon.store's `_meta` envelope as well: the envelope is stripped
/// before the container is opened.
#[test]
fn an_encrypted_container_in_an_envelope_is_decrypted() -> Result<(), TestError> {
    let answer = enveloped(StoreKind::VconStore, &sealed(UUID)?);
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::VconStore)?.decrypting("fake_grp.key")?;
    let outcome = rig.fetch(UUID)?;
    assert!(
        matches!(outcome, Fetched::Decrypted { .. }),
        "decrypted through the envelope: {outcome:?}"
    );
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, container(UUID));
    Ok(())
}

/// Without a key, an encrypted container is written as the store holds it,
/// and the outcome says it is encrypted.
#[test]
fn an_encrypted_container_without_a_key_is_written_as_stored() -> Result<(), TestError> {
    let bytes = sealed(UUID)?;
    let answer = bytes.clone();
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    assert_eq!(rig.fetch(UUID)?, Fetched::Encrypted(rig.out(UUID)));
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, bytes);
    Ok(())
}

/// A key the container was not encrypted to opens nothing, and nothing is
/// written: a file under the uuid's name must be the vCon or nothing.
#[test]
fn a_key_the_container_was_not_encrypted_to_writes_nothing() -> Result<(), TestError> {
    let answer = sealed(UUID)?;
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?.decrypting("other.key")?;
    match rig.fetch(UUID)? {
        Fetched::Failed(why) => assert!(why.contains("decrypt"), "{why}"),
        other => return Err(format!("{other:?}").into()),
    }
    assert!(!rig.out(UUID).exists());
    Ok(())
}

/// A container whose signature does not verify is not written, though the
/// key decrypts it: the signed form is what vouches for the vCon inside.
#[test]
fn an_encrypted_container_whose_signature_fails_writes_nothing() -> Result<(), TestError> {
    use sipnab::output::vcon_jose::{Recipient, Signer, encrypt, sign};
    let key = std::fs::read_to_string(format!("{JOSE}/fake_grp.key"))?;
    let cert = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let signed = sign(
        container(UUID).as_bytes(),
        UUID,
        &Signer::from_pem(&key, &cert)?,
    )?;
    let mut jws: serde_json::Value = serde_json::from_slice(&signed)?;
    let sig = jws["signatures"][0]["signature"]
        .as_str()
        .ok_or("signature")?
        .to_string();
    let flipped = if sig.starts_with('A') { "B" } else { "A" };
    jws["signatures"][0]["signature"] = format!("{flipped}{}", &sig[1..]).into();
    let sealed = encrypt(
        jws.to_string().as_bytes(),
        UUID,
        &Recipient::from_cert_pem(&cert)?,
    )?;
    let answer = String::from_utf8(sealed)?;
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?.decrypting("fake_grp.key")?;
    match rig.fetch(UUID)? {
        Fetched::Failed(why) => assert!(why.contains("signature"), "{why}"),
        other => return Err(format!("{other:?}").into()),
    }
    assert!(!rig.out(UUID).exists());
    Ok(())
}

/// An encrypted container filed under the uuid asked for, holding a vCon
/// with another uuid, is not written.
#[test]
fn an_encrypted_container_holding_another_vcon_writes_nothing() -> Result<(), TestError> {
    use sipnab::output::vcon_jose::{Recipient, Signer, encrypt, sign};
    let key = std::fs::read_to_string(format!("{JOSE}/fake_grp.key"))?;
    let cert = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let other = "018bcfe5-6800-8a6b-a667-78f1c52138ff";
    // The signature names no uuid, which the header is free to do, and the
    // encrypted form names the uuid asked for, so the outer checks agree;
    // only the vCon inside holds another.
    let mut signed: serde_json::Value = serde_json::from_slice(&sign(
        container(other).as_bytes(),
        other,
        &Signer::from_pem(&key, &cert)?,
    )?)?;
    signed["signatures"][0]["header"]
        .as_object_mut()
        .ok_or("no header")?
        .remove("uuid");
    let sealed = encrypt(
        signed.to_string().as_bytes(),
        UUID,
        &Recipient::from_cert_pem(&cert)?,
    )?;
    let answer = String::from_utf8(sealed)?;
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?.decrypting("fake_grp.key")?;
    match rig.fetch(UUID)? {
        Fetched::Failed(why) => assert!(why.contains("not the one asked for"), "{why}"),
        other => return Err(format!("{other:?}").into()),
    }
    assert!(!rig.out(UUID).exists());
    Ok(())
}

/// A container whose signature names the uuid asked for over a vCon with
/// another uuid is not written, signed or encrypted: the signature layer
/// refuses it (core-05 section 6.2.2), and the reason names both uuids.
#[test]
fn a_signature_naming_another_uuid_than_its_vcon_writes_nothing() -> Result<(), TestError> {
    use sipnab::output::vcon_jose::{Recipient, Signer, encrypt, sign};
    let key = std::fs::read_to_string(format!("{JOSE}/fake_grp.key"))?;
    let cert = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let other = "018bcfe5-6800-8a6b-a667-78f1c52138ff";
    let signed = sign(
        container(other).as_bytes(),
        UUID,
        &Signer::from_pem(&key, &cert)?,
    )?;
    let sealed = encrypt(&signed, UUID, &Recipient::from_cert_pem(&cert)?)?;
    for stored in [signed, sealed] {
        let answer = String::from_utf8(stored)?;
        let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
        let rig = Rig::new(&store.url(""), StoreKind::Conserver)?.decrypting("fake_grp.key")?;
        match rig.fetch(UUID)? {
            Fetched::Failed(why) => assert!(
                why.contains("header names uuid") && why.contains(UUID) && why.contains(other),
                "{why}"
            ),
            other => return Err(format!("{other:?}").into()),
        }
        assert!(!rig.out(UUID).exists(), "a refused container was written");
    }
    Ok(())
}

/// A decryption key other users can read is refused before anything is
/// fetched.
#[test]
fn a_decryption_key_others_can_read_is_refused() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let key = private_key_copy(dir.path(), "fake_grp.key")?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640))?;
    let err = sipnab::output::vcon_jose::Opener::load(&key)
        .err()
        .ok_or("refused")?;
    assert!(err.contains("chmod 600"), "{err}");
    Ok(())
}

// ── The binary ──────────────────────────────────────────────────────────

/// Run `sipnab` with `args` and `stdin`, returning (stderr, code).
fn sipnab(args: &[String], stdin: &str) -> Result<(String, Option<i32>), TestError> {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(args)
        .env("SIPNAB_LOG", "info")
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .tied_to_test()
        .spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(stdin.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    Ok((
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    ))
}

/// The fetcher flags for `rig` reading `url` as a conserver, then `uuids`.
fn fetch_args(rig: &Rig, url: &str, uuids: &[&str]) -> Vec<String> {
    let mut args = vec![
        "--no-config".to_string(),
        "--vcon-fetch-kind".into(),
        "conserver".into(),
        "--allow-http".into(),
        "--vcon-fetch-url".into(),
        url.into(),
        "--vcon-fetch-auth-file".into(),
        rig.auth_file().display().to_string(),
        "--vcon-fetch-out".into(),
        rig.settings.out_dir.display().to_string(),
        "--vcon-fetch".into(),
    ];
    args.extend(uuids.iter().map(|u| (*u).to_string()));
    args
}

/// Two uuids [`holding_store`] holds, and one it does not. Synthetic.
const H1: &str = "018bcfe5-6800-8a6b-a667-78f1c52138a1";
const H2: &str = "018bcfe5-6800-8a6b-a667-78f1c52138a2";
const G1: &str = "ffffffff-6800-8a6b-a667-78f1c52138a3";

/// A store holding the containers whose uuids start with `018bcfe5-`.
fn holding_store() -> Result<FakeStore, TestError> {
    FakeStore::start(|req| {
        let uuid = req
            .target
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string();
        if uuid.starts_with("018bcfe5-") {
            Reply::Json(200, container(&uuid))
        } else {
            Reply::Json(404, r#"{"detail":"vCon not found"}"#.into())
        }
    })
}

/// Every uuid saved and valid: exit 0, one file each.
#[test]
fn the_binary_exits_0_when_every_container_is_saved() -> Result<(), TestError> {
    let store = holding_store()?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let (err, code) = sipnab(&fetch_args(&rig, &store.url(""), &[H1, H2]), "")?;
    assert_eq!(code, Some(0), "{err}");
    assert!(rig.out(H1).exists() && rig.out(H2).exists(), "{err}");
    Ok(())
}

/// A uuid the store does not hold: the others are still fetched, and the run
/// exits 1 naming it.
#[test]
fn the_binary_exits_1_when_a_container_is_missing() -> Result<(), TestError> {
    let store = holding_store()?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let (err, code) = sipnab(&fetch_args(&rig, &store.url(""), &[G1, H2]), "")?;
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains(G1), "{err}");
    assert!(rig.out(H2).exists(), "{err}");
    Ok(())
}

/// A refused credential stops the run at the first uuid: exit 3, and the
/// second uuid is never asked for.
#[test]
fn the_binary_exits_3_and_stops_when_the_credential_is_refused() -> Result<(), TestError> {
    let store = FakeStore::start(|_| Reply::Json(403, r#"{"detail":"Invalid API Key"}"#.into()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let (err, code) = sipnab(&fetch_args(&rig, &store.url(""), &[H1, H2]), "")?;
    assert_eq!(code, Some(3), "{err}");
    assert_eq!(store.requests().len(), 1, "{err}");
    assert!(!err.contains(&secret()), "the credential leaked: {err}");
    Ok(())
}

/// `-` reads the uuids from standard input.
#[test]
fn the_binary_reads_uuids_from_standard_input() -> Result<(), TestError> {
    let store = holding_store()?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let (err, code) = sipnab(
        &fetch_args(&rig, &store.url(""), &["-"]),
        &format!("# two\n{H1}\n\n{H2}\n"),
    )?;
    assert_eq!(code, Some(0), "{err}");
    assert!(rig.out(H1).exists() && rig.out(H2).exists(), "{err}");
    Ok(())
}

/// A file that exists ends the run 1 without replacing it.
#[test]
fn the_binary_exits_1_rather_than_overwrite() -> Result<(), TestError> {
    let store = holding_store()?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    std::fs::create_dir_all(&rig.settings.out_dir)?;
    std::fs::write(rig.out(H1), "kept")?;
    let (err, code) = sipnab(&fetch_args(&rig, &store.url(""), &[H1]), "")?;
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("--vcon-fetch-overwrite"), "{err}");
    assert_eq!(std::fs::read_to_string(rig.out(H1))?, "kept");
    let mut args = fetch_args(&rig, &store.url(""), &[H1]);
    args.insert(0, "--vcon-fetch-overwrite".into());
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(std::fs::read_to_string(rig.out(H1))?, container(H1));
    Ok(())
}

/// An auth file other users can read is refused before any request: exit 2
/// for the flag that named it.
#[test]
fn the_binary_refuses_a_group_readable_auth_file() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let store = holding_store()?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    std::fs::set_permissions(rig.auth_file(), std::fs::Permissions::from_mode(0o640))?;
    let (err, code) = sipnab(&fetch_args(&rig, &store.url(""), &[H1]), "")?;
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("--vcon-fetch-auth-file"), "{err}");
    assert!(store.requests().is_empty());
    Ok(())
}

/// The fetcher is not a capture: a capture input beside it is refused.
#[test]
fn the_binary_refuses_a_fetcher_with_a_capture_flag() -> Result<(), TestError> {
    let rig = Rig::new("http://127.0.0.1:9", StoreKind::Conserver)?;
    let mut args = fetch_args(&rig, "http://127.0.0.1:9", &[H1]);
    args.extend(["-I".to_string(), "tests/fixtures/sip_call.pcap".to_string()]);
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("--vcon-fetch") && err.contains("--input"),
        "{err}"
    );
    Ok(())
}

/// `--vcon-fetch-ca` names the CA an `https://` store is verified against,
/// and without it the same store is refused.
#[test]
fn the_binary_honors_the_ca_flag() -> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject;
    let pki = tls_pki::test_pki("vcon-fetch-bin")?;
    let chain = rustls::pki_types::CertificateDer::pem_file_iter(&pki.cert)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key)?;
    let server = rustls::ServerConfig::builder_with_provider(crate::tls_pki::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    let store = FakeStore::start_with(
        Arc::new(|req: &Recorded| {
            let uuid = req
                .target
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_string();
            Reply::Json(200, container(&uuid))
        }),
        Some(Arc::new(server)),
    )?;
    let url = format!("https://{}", store.addr);
    let rig = Rig::new(&url, StoreKind::Conserver)?;
    let mut args = fetch_args(&rig, &url, &[H1]);
    args.splice(0..0, ["--vcon-fetch-ca".to_string(), pki.ca_file.clone()]);
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(0), "{err}");
    assert!(rig.out(H1).exists(), "{err}");
    let (err, code) = sipnab(&fetch_args(&rig, &url, &[H2]), "")?;
    assert_eq!(code, Some(1), "the host bundle trusted a test CA: {err}");
    assert!(!rig.out(H2).exists(), "{err}");
    Ok(())
}

/// `--vcon-fetch-timeout` bounds the wait on a store that accepts the
/// connection and never answers: with 1 s the run ends in a few seconds,
/// not the default 30, and writes nothing.
#[test]
fn the_binary_gives_up_on_a_silent_store_after_its_timeout() -> Result<(), TestError> {
    let store = FakeStore::start(|_| Reply::Silence(Duration::from_secs(20)))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let mut args = fetch_args(&rig, &store.url(""), &[H1]);
    args.splice(0..0, ["--vcon-fetch-timeout".to_string(), "1".to_string()]);
    let started = std::time::Instant::now();
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(1), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}: {err}",
        started.elapsed()
    );
    assert!(!rig.out(H1).exists(), "{err}");
    Ok(())
}

/// `--vcon-fetch-max-response-head` refuses an answer whose status line and
/// headers pass it, naming the flag, and writes nothing.
#[test]
fn the_binary_refuses_an_answer_head_past_its_limit() -> Result<(), TestError> {
    let body = container(H1);
    let raw = format!(
        "HTTP/1.1 200 OK\r\nX-Padding: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        "p".repeat(2048),
        body.len()
    )
    .into_bytes();
    let store = FakeStore::start(move |_| Reply::Raw(raw.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let mut args = fetch_args(&rig, &store.url(""), &[H1]);
    args.splice(
        0..0,
        [
            "--vcon-fetch-max-response-head".to_string(),
            "512".to_string(),
        ],
    );
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("--vcon-fetch-max-response-head"), "{err}");
    assert!(!rig.out(H1).exists(), "{err}");
    let (err, code) = sipnab(&fetch_args(&rig, &store.url(""), &[H1]), "")?;
    assert_eq!(
        code,
        Some(0),
        "the default limit refused 2 KiB of headers: {err}"
    );
    Ok(())
}

/// Nothing in this file writes outside its temporary directories.
#[test]
fn the_rig_writes_under_its_own_directory() -> Result<(), TestError> {
    let rig = Rig::new("http://127.0.0.1:9", StoreKind::Conserver)?;
    assert!(rig.settings.out_dir.starts_with(rig.dir.path()));
    assert!(Path::new(&rig.auth_file()).starts_with(rig.dir.path()));
    Ok(())
}

/// `--vcon-fetch-decrypt-key` on the binary: the encrypted container is
/// written decrypted, the run exits 0, and the log names the signer's
/// certificate.
#[test]
fn the_binary_decrypts_with_the_decrypt_key_flag() -> Result<(), TestError> {
    let answer = sealed(UUID)?;
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let key = private_key_copy(rig.dir.path(), "fake_grp.key")?;
    let mut args = fetch_args(&rig, &store.url(""), &[UUID]);
    args.splice(
        0..0,
        [
            "--vcon-fetch-decrypt-key".to_string(),
            key.display().to_string(),
        ],
    );
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, container(UUID));
    assert!(err.contains(&fixture_fingerprint()?), "{err}");
    Ok(())
}

/// A gzip container (core-05 section 6.2) whose vCon inflates past
/// `--vcon-fetch-max-size` writes nothing, though the answer itself is far
/// under it: the limit bounds the vCon inside as well as the answer. With a
/// limit that holds the vCon it decrypts, and the file is the vCon inflated.
#[test]
fn a_gzip_container_that_inflates_past_the_size_limit_writes_nothing() -> Result<(), TestError> {
    use sipnab::output::vcon_jose::{
        Compression, Recipient, Signer, encrypt_compressed, sign_compressed,
    };
    let key = std::fs::read_to_string(format!("{JOSE}/fake_grp.key"))?;
    let cert = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let big = container(UUID).replace("+15550100001", &"5".repeat(2 * 1024 * 1024));
    let signed = sign_compressed(
        big.as_bytes(),
        UUID,
        &Signer::from_pem(&key, &cert)?,
        Compression::Gzip,
    )?;
    let sealed = encrypt_compressed(
        &signed,
        UUID,
        &Recipient::from_cert_pem(&cert)?,
        Compression::Gzip,
    )?;
    let answer = String::from_utf8(sealed)?;
    assert!(answer.len() < 64 * 1024, "{}", answer.len());
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let mut rig = Rig::new(&store.url(""), StoreKind::Conserver)?.decrypting("fake_grp.key")?;
    match rig.fetch(UUID)? {
        Fetched::Failed(why) => assert!(
            why.contains(&rig.settings.limits.max_size.to_string()),
            "{why}"
        ),
        other => return Err(format!("{other:?}").into()),
    }
    assert!(!rig.out(UUID).exists());
    rig.settings.limits.max_size = 8 * 1024 * 1024;
    assert!(matches!(rig.fetch(UUID)?, Fetched::Decrypted { .. }));
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, big);
    Ok(())
}

// ── The signer's certificate ────────────────────────────────────────────

#[path = "support/vcon_signer_pki.rs"]
mod signer_pki;

/// `container(uuid)` signed with the fixture key under `pki`'s chain, then
/// encrypted to the fixture certificate.
fn sealed_by(pki: &signer_pki::SignerPki, uuid: &str) -> Result<String, TestError> {
    use sipnab::output::vcon_jose::{Recipient, Signer, seal};
    let key = std::fs::read_to_string(format!("{JOSE}/fake_grp.key"))?;
    let cert = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let bytes = seal(
        container(uuid).as_bytes(),
        uuid,
        &Signer::from_pem(&key, &pki.chain)?,
        &Recipient::from_cert_pem(&cert)?,
    )?;
    Ok(String::from_utf8(bytes)?)
}

/// `der`'s SHA-256, colon-separated upper-case hex.
fn colon_sha256(der: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl Rig {
    /// This rig, opening with the fixture key and accepting only a signer
    /// `trust` accepts.
    fn trusting(
        mut self,
        trust: sipnab::output::vcon_jose::SignerTrust,
    ) -> Result<Self, TestError> {
        let key = private_key_copy(self.dir.path(), "fake_grp.key")?;
        self.settings.decrypt = Some(Arc::new(
            sipnab::output::vcon_jose::Opener::load(&key)?.trusting(trust),
        ));
        Ok(self)
    }
}

/// A signer whose chain leads to the CA given is written; one another CA
/// issued writes nothing, and the outcome says why.
#[test]
fn only_a_signer_the_named_ca_issued_is_written() -> Result<(), TestError> {
    use sipnab::output::vcon_jose::SignerTrust;
    let (ours, theirs) = (
        signer_pki::signer_pki("ours")?,
        signer_pki::signer_pki("theirs")?,
    );
    for (pki, written) in [(&ours, true), (&theirs, false)] {
        let answer = sealed_by(pki, UUID)?;
        let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
        let rig = Rig::new(&store.url(""), StoreKind::Conserver)?
            .trusting(SignerTrust::from_ca_pem(&ours.ca, true)?)?;
        match (rig.fetch(UUID)?, written) {
            (Fetched::Decrypted { .. }, true) => {}
            (Fetched::Failed(why), false) => assert!(why.contains("trusted CA"), "{why}"),
            (other, _) => return Err(format!("{other:?}").into()),
        }
        assert_eq!(rig.out(UUID).exists(), written);
    }
    Ok(())
}

/// A pinned fingerprint admits that signer only.
#[test]
fn only_the_pinned_signer_is_written() -> Result<(), TestError> {
    use sipnab::output::vcon_jose::SignerTrust;
    let (ours, theirs) = (
        signer_pki::signer_pki("ours")?,
        signer_pki::signer_pki("theirs")?,
    );
    let pin = sipnab::config::parse_sha256_fingerprint(&colon_sha256(&ours.leaf_der))?;
    for (pki, written) in [(&ours, true), (&theirs, false)] {
        let answer = sealed_by(pki, UUID)?;
        let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
        let rig = Rig::new(&store.url(""), StoreKind::Conserver)?
            .trusting(SignerTrust::default().pinned(pin))?;
        match (rig.fetch(UUID)?, written) {
            (Fetched::Decrypted { .. }, true) => {}
            (Fetched::Failed(why), false) => assert!(why.contains("fingerprint"), "{why}"),
            (other, _) => return Err(format!("{other:?}").into()),
        }
        assert_eq!(rig.out(UUID).exists(), written);
    }
    Ok(())
}

/// With a signer check, a container that is not signed has no signer to
/// check: nothing is written.
#[test]
fn a_signer_check_writes_no_unsigned_container() -> Result<(), TestError> {
    use sipnab::output::vcon_jose::SignerTrust;
    let ours = signer_pki::signer_pki("ours")?;
    let answer = container(UUID);
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?
        .trusting(SignerTrust::from_ca_pem(&ours.ca, true)?)?;
    match rig.fetch(UUID)? {
        Fetched::Failed(why) => assert!(why.contains("not signed"), "{why}"),
        other => return Err(format!("{other:?}").into()),
    }
    assert!(!rig.out(UUID).exists());
    Ok(())
}

/// `container(uuid)` signed with the fixture key under `chain`, not
/// encrypted: the signed form of core-05 section 6.2.
fn signed_with(chain: &str, uuid: &str) -> Result<String, TestError> {
    use sipnab::output::vcon_jose::{Signer, sign};
    let key = std::fs::read_to_string(format!("{JOSE}/fake_grp.key"))?;
    let bytes = sign(
        container(uuid).as_bytes(),
        uuid,
        &Signer::from_pem(&key, chain)?,
    )?;
    Ok(String::from_utf8(bytes)?)
}

/// A signed container that is not encrypted is verified, as `-I` verifies
/// it, and written as the store holds it, signature included. The outcome
/// names the signer. No key is needed.
#[test]
fn a_signed_container_is_verified_and_written_as_stored() -> Result<(), TestError> {
    let cert = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let answer = signed_with(&cert, UUID)?;
    let stored = answer.clone();
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    match rig.fetch(UUID)? {
        Fetched::Signed {
            path,
            findings,
            signer,
        } => {
            assert_eq!(path, rig.out(UUID));
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(signer, fixture_fingerprint()?);
        }
        other => return Err(format!("{other:?}").into()),
    }
    assert_eq!(std::fs::read_to_string(rig.out(UUID))?, stored);
    Ok(())
}

/// A signed container whose signature does not verify is not written, as
/// `-I` does not read it.
#[test]
fn a_signed_container_whose_signature_fails_writes_nothing() -> Result<(), TestError> {
    let cert = std::fs::read_to_string(format!("{JOSE}/fake_grp.crt"))?;
    let mut jws: serde_json::Value = serde_json::from_str(&signed_with(&cert, UUID)?)?;
    let sig = jws["signatures"][0]["signature"]
        .as_str()
        .ok_or("signature")?
        .to_string();
    let flipped = if sig.starts_with('A') { "B" } else { "A" };
    jws["signatures"][0]["signature"] = format!("{flipped}{}", &sig[1..]).into();
    let answer = jws.to_string();
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    match rig.fetch(UUID)? {
        Fetched::Failed(why) => assert!(why.contains("signature"), "{why}"),
        other => return Err(format!("{other:?}").into()),
    }
    assert!(!rig.out(UUID).exists());
    Ok(())
}

/// The signer checks apply to a signed container that is not encrypted: a
/// pinned fingerprint admits that signer only.
#[test]
fn the_pinned_signer_check_applies_to_a_signed_container() -> Result<(), TestError> {
    use sipnab::output::vcon_jose::SignerTrust;
    let (ours, theirs) = (
        signer_pki::signer_pki("ours")?,
        signer_pki::signer_pki("theirs")?,
    );
    let pin = sipnab::config::parse_sha256_fingerprint(&colon_sha256(&ours.leaf_der))?;
    for (pki, written) in [(&ours, true), (&theirs, false)] {
        let answer = signed_with(&pki.chain, UUID)?;
        let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
        let rig = Rig::new(&store.url(""), StoreKind::Conserver)?
            .trusting(SignerTrust::default().pinned(pin))?;
        match (rig.fetch(UUID)?, written) {
            (Fetched::Signed { .. }, true) => {}
            (Fetched::Failed(why), false) => assert!(why.contains("fingerprint"), "{why}"),
            (other, _) => return Err(format!("{other:?}").into()),
        }
        assert_eq!(rig.out(UUID).exists(), written);
    }
    Ok(())
}

/// `--vcon-fetch-signer-ca` and `--vcon-fetch-signer-sha256` on the binary,
/// each accepting the signer it names and refusing another; `system`
/// refuses a signer a test CA issued.
#[test]
fn the_binary_checks_the_signer_flags() -> Result<(), TestError> {
    let (ours, theirs) = (
        signer_pki::signer_pki("ours")?,
        signer_pki::signer_pki("theirs")?,
    );
    let dir = tempfile::tempdir()?;
    let ca_file = dir.path().join("signer-ca.pem");
    std::fs::write(&ca_file, &ours.ca)?;
    let pin = colon_sha256(&ours.leaf_der).to_lowercase().replace(':', "");
    let cases: Vec<(&signer_pki::SignerPki, [String; 2], i32)> = vec![
        (
            &ours,
            [
                "--vcon-fetch-signer-ca".into(),
                ca_file.display().to_string(),
            ],
            0,
        ),
        (
            &theirs,
            [
                "--vcon-fetch-signer-ca".into(),
                ca_file.display().to_string(),
            ],
            1,
        ),
        (&ours, ["--vcon-fetch-signer-sha256".into(), pin.clone()], 0),
        (
            &theirs,
            ["--vcon-fetch-signer-sha256".into(), pin.clone()],
            1,
        ),
        (&ours, ["--vcon-fetch-signer-ca".into(), "system".into()], 1),
    ];
    for (pki, flag, code) in cases {
        let answer = sealed_by(pki, UUID)?;
        let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
        let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
        let key = private_key_copy(rig.dir.path(), "fake_grp.key")?;
        let mut args = fetch_args(&rig, &store.url(""), &[UUID]);
        args.splice(
            0..0,
            [
                "--vcon-fetch-decrypt-key".to_string(),
                key.display().to_string(),
                flag[0].clone(),
                flag[1].clone(),
            ],
        );
        let (err, got) = sipnab(&args, "")?;
        assert_eq!(got, Some(code), "{flag:?}: {err}");
        assert_eq!(rig.out(UUID).exists(), code == 0, "{flag:?}: {err}");
    }
    Ok(())
}

/// A fingerprint that is not 64 hex digits is refused before anything is
/// fetched: from the flag with exit 2, from the key with exit 1.
#[test]
fn a_malformed_signer_fingerprint_is_refused_unfetched() -> Result<(), TestError> {
    let store = holding_store()?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let mut args = fetch_args(&rig, &store.url(""), &[H1]);
    args.splice(
        0..0,
        [
            "--vcon-fetch-signer-sha256".to_string(),
            "ab:cd".to_string(),
        ],
    );
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("64 hex digits"), "{err}");
    let config = rig.dir.path().join("fetch.toml");
    std::fs::write(&config, "[vcon_fetch]\nsigner_sha256 = \"ab:cd\"\n")?;
    let mut args = fetch_args(&rig, &store.url(""), &[H1]);
    args.retain(|a| a != "--no-config");
    args.splice(0..0, ["--config".to_string(), config.display().to_string()]);
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("64 hex digits"), "{err}");
    assert!(store.requests().is_empty());
    Ok(())
}

/// A signer check needs no decryption key for a signed container that is
/// not encrypted: the pinned signer is verified and written, another signer
/// writes nothing. From the flag and from the key alike.
#[test]
fn a_signer_check_needs_no_decryption_key_for_a_signed_container() -> Result<(), TestError> {
    let (ours, theirs) = (
        signer_pki::signer_pki("ours")?,
        signer_pki::signer_pki("theirs")?,
    );
    let pin = colon_sha256(&ours.leaf_der);
    for (pki, from_key, code) in [
        (&ours, false, 0),
        (&theirs, false, 1),
        (&ours, true, 0),
        (&theirs, true, 1),
    ] {
        let answer = signed_with(&pki.chain, UUID)?;
        let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
        let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
        let mut args = fetch_args(&rig, &store.url(""), &[UUID]);
        if from_key {
            let config = rig.dir.path().join("fetch.toml");
            std::fs::write(
                &config,
                format!("[vcon_fetch]\nsigner_sha256 = \"{pin}\"\n"),
            )?;
            args.retain(|a| a != "--no-config");
            args.splice(0..0, ["--config".to_string(), config.display().to_string()]);
        } else {
            args.splice(
                0..0,
                ["--vcon-fetch-signer-sha256".to_string(), pin.clone()],
            );
        }
        let (err, got) = sipnab(&args, "")?;
        assert_eq!(got, Some(code), "from_key={from_key}: {err}");
        assert_eq!(rig.out(UUID).exists(), code == 0, "{err}");
        if code == 1 {
            assert!(err.contains("fingerprint"), "{err}");
        }
    }
    Ok(())
}

/// An encrypted container fetched with a signer check and no decryption
/// key is refused, naming the key flag: its signer is inside the
/// encryption, so it cannot be checked, and writing it as stored would
/// skip the check that was asked for.
#[test]
fn an_encrypted_container_with_a_signer_check_and_no_key_names_the_key() -> Result<(), TestError> {
    let ours = signer_pki::signer_pki("ours")?;
    let answer = sealed_by(&ours, UUID)?;
    let store = FakeStore::start(move |_| Reply::Json(200, answer.clone()))?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let mut args = fetch_args(&rig, &store.url(""), &[UUID]);
    args.splice(
        0..0,
        [
            "--vcon-fetch-signer-sha256".to_string(),
            colon_sha256(&ours.leaf_der),
        ],
    );
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("--vcon-fetch-decrypt-key"), "{err}");
    // The fetcher's flag, not the `-I` reader's: the reader's refusal names
    // `--vcon-key`, which does nothing for `--vcon-fetch`.
    assert!(!err.contains("--vcon-key"), "{err}");
    assert!(!rig.out(UUID).exists());
    Ok(())
}

// ── The CA an https store is verified against ───────────────────────────

/// [`sipnab`], with `env` added to the environment.
fn sipnab_env(args: &[String], env: &[(&str, &str)]) -> Result<(String, Option<i32>), TestError> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(args)
        .env("SIPNAB_LOG", "info")
        .env("NO_COLOR", "1")
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::null())
        .output()?;
    Ok((
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    ))
}

/// An HTTPS store whose certificate `pki`'s CA issued, holding every uuid.
fn tls_holding_store(pki: &tls_pki::TestPki) -> Result<FakeStore, TestError> {
    use rustls::pki_types::pem::PemObject;
    let chain = rustls::pki_types::CertificateDer::pem_file_iter(&pki.cert)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key)?;
    let server = rustls::ServerConfig::builder_with_provider(crate::tls_pki::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    FakeStore::start_with(
        Arc::new(|req: &Recorded| {
            let uuid = req
                .target
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_string();
            Reply::Json(200, container(&uuid))
        }),
        Some(Arc::new(server)),
    )
}

/// `--vcon-fetch-extra-ca` adds its CA to the host's bundle: a store its CA
/// issued is read, though the host's bundle (`SSL_CERT_FILE`, here another
/// test CA) does not hold that CA, and without the flag the same store is
/// refused. The flag replaces both `[vcon_fetch] ca` and `[vcon_fetch]
/// extra_ca`: a config file naming a CA that did not issue the store's
/// certificate does not stop it.
#[test]
fn the_binary_trusts_an_extra_ca_beside_the_host_bundle() -> Result<(), TestError> {
    let pki = tls_pki::test_pki("vcon-fetch-extra")?;
    let host = tls_pki::test_pki("vcon-fetch-host")?;
    let store = tls_holding_store(&pki)?;
    let url = format!("https://{}", store.addr);
    let env = [("SSL_CERT_FILE", host.ca_file.as_str())];
    let rig = Rig::new(&url, StoreKind::Conserver)?;

    let (err, code) = sipnab_env(&fetch_args(&rig, &url, &[H1]), &env)?;
    assert_eq!(
        code,
        Some(1),
        "the host bundle alone trusted a test CA: {err}"
    );

    let mut args = fetch_args(&rig, &url, &[H1]);
    args.splice(
        0..0,
        ["--vcon-fetch-extra-ca".to_string(), pki.ca_file.clone()],
    );
    let (err, code) = sipnab_env(&args, &env)?;
    assert_eq!(code, Some(0), "{err}");
    assert!(rig.out(H1).exists(), "{err}");

    let config = rig.dir.path().join("fetch.toml");
    std::fs::write(
        &config,
        format!("[vcon_fetch]\nca = \"{}\"\n", host.ca_file),
    )?;
    let mut args = fetch_args(&rig, &url, &[H2]);
    args.retain(|a| a != "--no-config");
    args.splice(
        0..0,
        [
            "--config".to_string(),
            config.display().to_string(),
            "--vcon-fetch-extra-ca".to_string(),
            pki.ca_file.clone(),
        ],
    );
    let (err, code) = sipnab_env(&args, &env)?;
    assert_eq!(
        code,
        Some(0),
        "the flag did not replace [vcon_fetch] ca: {err}"
    );
    Ok(())
}

/// The replacing CA and the adding one together are refused: from flags
/// with exit 2, from the config file with exit 1, each naming both.
#[test]
fn the_binary_refuses_ca_and_extra_ca_together() -> Result<(), TestError> {
    let rig = Rig::new("https://127.0.0.1:9", StoreKind::Conserver)?;
    let mut args = fetch_args(&rig, "https://127.0.0.1:9", &[H1]);
    args.splice(
        0..0,
        [
            "--vcon-fetch-ca".to_string(),
            "a.pem".to_string(),
            "--vcon-fetch-extra-ca".to_string(),
            "b.pem".to_string(),
        ],
    );
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("--vcon-fetch-ca") && err.contains("--vcon-fetch-extra-ca"),
        "{err}"
    );
    let config = rig.dir.path().join("fetch.toml");
    std::fs::write(
        &config,
        "[vcon_fetch]\nca = \"a.pem\"\nextra_ca = \"b.pem\"\n",
    )?;
    let mut args = fetch_args(&rig, "https://127.0.0.1:9", &[H1]);
    args.retain(|a| a != "--no-config");
    args.splice(0..0, ["--config".to_string(), config.display().to_string()]);
    let (err, code) = sipnab(&args, "")?;
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("[vcon_fetch] ca") && err.contains("[vcon_fetch] extra_ca"),
        "{err}"
    );
    Ok(())
}

// ── A stop signal (STDIN-READ-IGNORES-STOP) ─────────────────────────────

#[cfg(target_os = "linux")]
#[path = "support/held_stdin.rs"]
mod held_stdin;

#[cfg(target_os = "linux")]
include!("support/timeout.rs");

/// Start `--vcon-fetch <H1> -` against `store` with a standard input that
/// never ends, wait until the run can take a signal, send `signal`, and
/// return how the run ended. The run is waiting for the uuid list then: it
/// reads standard input before it asks the store for anything.
#[cfg(target_os = "linux")]
fn stop_while_reading_stdin(
    signal: libc::c_int,
) -> Result<(std::process::ExitStatus, String, usize), TestError> {
    let store = holding_store()?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let mut run = held_stdin::HeldStdin::spawn(&fetch_args(&rig, &store.url(""), &[H1, "-"]))?;
    run.wait_for_handlers(test_timeout(15))?;
    run.signal(signal)?;
    let (status, err) = run.wait_for_exit(test_timeout(10), "the signal")?;
    Ok((status, err, store.requests().len()))
}

/// SIGTERM ends a run waiting for uuids on standard input. It fetches
/// nothing, not even the uuid the command line gave, and exits 0, as
/// SIGTERM's stop of any other run does. Until this fix the read waited for
/// end-of-file and the run ignored the signal.
#[cfg(target_os = "linux")]
#[test]
fn sigterm_stops_a_fetch_waiting_on_standard_input() -> Result<(), TestError> {
    let (status, err, asked) = stop_while_reading_stdin(libc::SIGTERM)?;
    assert_eq!(status.code(), Some(0), "{status}: {err}");
    assert_eq!(asked, 0, "a stopped run asked the store: {err}");
    assert!(
        err.contains("--vcon-fetch -: stopped while reading standard input"),
        "{err}"
    );
    Ok(())
}

/// SIGINT is the same stop as SIGTERM.
#[cfg(target_os = "linux")]
#[test]
fn sigint_stops_a_fetch_waiting_on_standard_input() -> Result<(), TestError> {
    let (status, err, asked) = stop_while_reading_stdin(libc::SIGINT)?;
    assert_eq!(status.code(), Some(0), "{status}: {err}");
    assert_eq!(asked, 0, "a stopped run asked the store: {err}");
    Ok(())
}

/// SIGHUP is the same stop, and the run exits 129, as every run SIGHUP
/// stops does.
#[cfg(target_os = "linux")]
#[test]
fn sighup_stops_a_fetch_waiting_on_standard_input_with_129() -> Result<(), TestError> {
    let (status, err, asked) = stop_while_reading_stdin(libc::SIGHUP)?;
    assert_eq!(status.code(), Some(129), "{status}: {err}");
    assert_eq!(asked, 0, "a stopped run asked the store: {err}");
    Ok(())
}

/// A stop that arrives while the store answers one uuid ends the run before
/// it asks for the next: one request, the answered container saved, and
/// exit 0 for SIGTERM. The store sends the signal itself, from inside its
/// first answer, so the order is fixed.
#[cfg(target_os = "linux")]
#[test]
fn sigterm_between_uuids_asks_for_no_more() -> Result<(), TestError> {
    use std::sync::atomic::AtomicI32;
    let pid = Arc::new(AtomicI32::new(0));
    let target = Arc::clone(&pid);
    let sent = AtomicBool::new(false);
    let store = FakeStore::start(move |req| {
        // The pid is stored right after the spawn returns; a request cannot
        // come before the run starts, but never signal pid 0 or less.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut child = target.load(Ordering::SeqCst);
        while child <= 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
            child = target.load(Ordering::SeqCst);
        }
        // Once: the signal is for the first answer only.
        if child > 0 && !sent.swap(true, Ordering::SeqCst) {
            // SAFETY: kill(2) on the test's own unreaped child, recorded at
            // spawn by `HeldStdin`, which keeps it unreaped until it exits.
            unsafe { libc::kill(child, libc::SIGTERM) };
            // Give the handler time to run before the answer goes out.
            std::thread::sleep(Duration::from_millis(200));
        }
        let uuid = req.target.rsplit('/').next().unwrap_or_default();
        Reply::Json(200, container(uuid))
    })?;
    let rig = Rig::new(&store.url(""), StoreKind::Conserver)?;
    let mut run = held_stdin::HeldStdin::spawn(&fetch_args(&rig, &store.url(""), &[H1, H2]))?;
    pid.store(run.pid(), Ordering::SeqCst);
    let (status, err) = run.wait_for_exit(test_timeout(20), "the store's first answer")?;
    assert_eq!(status.code(), Some(0), "{status}: {err}");
    assert_eq!(store.requests().len(), 1, "{err}");
    assert!(rig.out(H1).exists(), "{err}");
    assert!(!rig.out(H2).exists(), "{err}");
    assert!(err.contains("--vcon-fetch: stopped before"), "{err}");
    Ok(())
}

include!("support/child_lifetime.rs");
