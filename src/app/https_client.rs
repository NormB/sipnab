// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors
//! A small HTTP/1.1 client over rustls: one request, one answer, then close.
//!
//! The vCon forwarder, the vCon fetcher and `sipnab g729 install` share it.
//! It lives here rather than in the forwarder so that a build with `g729`
//! and without `vcon` (the static musl release builds) can download the
//! ITU-T G.729 package too.

use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Where the forwarder sends a container: scheme, host, port and the path
/// with its query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// `https://` rather than `http://`.
    pub tls: bool,
    /// The host as written, without brackets around an IPv6 literal.
    pub host: String,
    /// The port, 80 or 443 when the URL names none.
    pub port: u16,
    /// The path and query, `/` when the URL names none.
    pub target: String,
}

/// The `User-Agent` every request carries. A Cloudflare front refuses some
/// client libraries' default agents with `403 error code: 1010`; an explicit,
/// honest one names the software that sent the request.
///
/// Not a setting: the header names the software that sent the request, and a
/// setting would let the request name other software.
#[cfg(any(feature = "vcon", feature = "api"))]
pub(crate) const USER_AGENT: &str = concat!("sipnab/", env!("CARGO_PKG_VERSION"));

/// Which part of sipnab reads a URL, so that a refusal of the URL names that
/// part and the setting it takes credentials from. One parser serves every
/// surface; each caller says which one it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UrlUse {
    /// The part that sends the request, as a refusal names it.
    pub client: &'static str,
    /// The setting this surface reads credentials from, or `None` when it
    /// takes none.
    pub credentials: Option<&'static str>,
    /// The setting that allows `http://` to this machine, as a refusal names
    /// it, or `None` where no setting does.
    pub allow_http: Option<&'static str>,
}

impl UrlUse {
    /// The vCon forwarder's store URL and replace URL.
    pub const FORWARDER: Self = Self {
        client: "the forwarder",
        credentials: Some("--vcon-forward-auth-file"),
        allow_http: Some("--allow-http (or [vcon_forward] allow_http = true)"),
    };
    /// The forwarder's transparency service URL.
    pub const FORWARDER_SCITT: Self = Self {
        client: "the forwarder",
        credentials: Some("--vcon-forward-scitt-auth-file"),
        allow_http: Some("--allow-http (or [vcon_forward] allow_http = true)"),
    };
    /// The vCon fetcher's store URL.
    pub const FETCHER: Self = Self {
        client: "the fetcher",
        credentials: Some("--vcon-fetch-auth-file"),
        allow_http: Some("--allow-http (or [vcon_fetch] allow_http = true)"),
    };
    /// A `[[vcon.enrich]]` service URL.
    pub const ENRICHER: Self = Self {
        client: "the enricher",
        credentials: Some("[[vcon.enrich]] auth_file"),
        allow_http: Some("--allow-http (or allow_http = true in this [[vcon.enrich]])"),
    };
    /// An instance URL in a `sipnab fleet` hosts file.
    pub const FLEET: Self = Self {
        client: "sipnab fleet",
        credentials: Some("the host's token_file"),
        allow_http: Some("allow_http = true in its [[host]]"),
    };
    /// A fleet member's center URL, `[fleet] report_url`.
    pub const FLEET_REPORT: Self = Self {
        client: "the fleet member",
        credentials: Some("--fleet-report-token-file"),
        allow_http: Some("--allow-http (or [fleet] allow_http = true)"),
    };
    /// The URL a fleet center pulls a member at.
    pub const FLEET_DRILL: Self = Self {
        client: "the fleet center",
        credentials: Some("--drill-token-dir"),
        allow_http: Some("--allow-http"),
    };
    /// A URL sipnab reads without credentials: one named inside a vCon, a
    /// transparency service's `Location`, or the G.729 package download.
    pub const DOWNLOAD: Self = Self {
        client: "sipnab",
        credentials: None,
        allow_http: None,
    };
}

impl Endpoint {
    /// Parse an `https://` URL read by `user`, or with `allow_http` an
    /// `http://` URL to this machine.
    ///
    /// # Errors
    ///
    /// Any other scheme, `http://` without `allow_http` or to a host with an
    /// address that is not loopback, whitespace, an empty host, a bad port,
    /// credentials in the URL (they would reach the log) or a fragment. The
    /// scheme and credential refusals name `user`.
    ///
    /// # Side effects
    ///
    /// Resolves the host of an allowed `http://` URL. A name that does not
    /// resolve yet is accepted: `connect` checks each address again before
    /// it connects to it.
    pub fn parse(url: &str, user: UrlUse, allow_http: bool) -> Result<Self, String> {
        let endpoint = Self::parse_text(url, user, allow_http)?;
        if !endpoint.tls
            && let Ok(addrs) = resolve(&endpoint)
        {
            check_plain_http(&endpoint, addrs.as_slice())?;
        }
        Ok(endpoint)
    }

    /// [`Self::parse`] without its lookup: the host of an `http://` URL is
    /// checked only when it is an address. For a URL that another machine
    /// sent and sipnab does not connect to.
    ///
    /// # Errors
    ///
    /// As [`Self::parse`], but for a name.
    pub fn parse_text(url: &str, user: UrlUse, allow_http: bool) -> Result<Self, String> {
        // Every refusal below quotes the URL; none may quote a credential.
        let shown = crate::app::run_provenance::shown_url(url);
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            let client = user.client;
            return Err(format!("'{shown}': {client} speaks https:// only"));
        };
        if !tls && !allow_http {
            if let Some(setting) = user.allow_http {
                return Err(format!(
                    "'{shown}' is plain HTTP: use https://, or allow plain HTTP to this \
                     machine with {setting}"
                ));
            }
            return Err(format!("'{shown}' is plain HTTP: use https://"));
        }
        if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("'{shown}': a URL cannot hold whitespace"));
        }
        if url.contains('#') {
            return Err(format!("'{shown}': a URL sent to a store has no fragment"));
        }
        let (authority, target) = match rest.find(['/', '?']) {
            Some(i) => rest.split_at(i),
            None => (rest, "/"),
        };
        // Userinfo by the redaction rule, not by `authority`: a password
        // typed with an unescaped `?` ends `authority` early, and its tail
        // would otherwise be read, and quoted, as the port.
        if crate::app::run_provenance::redact_url_userinfo(url) != url {
            let client = user.client;
            return match user.credentials {
                Some(setting) => Err(format!(
                    "'{shown}': put credentials in {setting}, not in the URL"
                )),
                None => Err(format!(
                    "'{shown}': a URL {client} reads cannot hold credentials"
                )),
            };
        }
        let (host, port) = split_authority(authority).map_err(|e| format!("'{shown}': {e}"))?;
        let port = match port {
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("'{shown}': '{p}' is not a port"))?,
            None if tls => 443,
            None => 80,
        };
        let target = if target.starts_with('?') {
            format!("/{target}")
        } else {
            target.to_string()
        };
        let endpoint = Self {
            tls,
            host: host.to_string(),
            port,
            target,
        };
        if let Ok(ip) = endpoint.host.parse::<std::net::IpAddr>() {
            check_plain_http(&endpoint, &[(ip, endpoint.port).into()])?;
        }
        Ok(endpoint)
    }

    /// The port this scheme uses when the URL names none.
    fn default_port(&self) -> u16 {
        if self.tls { 443 } else { 80 }
    }

    /// The `Host` header's value: the host, bracketed when it is an IPv6
    /// literal, and the port when it is not the scheme's default.
    #[must_use]
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// The URL as a message or a record shows it
/// ([`shown_url`](crate::app::run_provenance::shown_url)). A request is made
/// from the fields.
impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = if self.tls { "https" } else { "http" };
        let url = format!("{scheme}://{}{}", self.host_header(), self.target);
        f.write_str(&crate::app::run_provenance::shown_url(&url))
    }
}

/// Refuse to send plain HTTP to `endpoint` unless every address of `addrs`
/// is loopback.
///
/// Every address, not the one that is tried first: a name with a loopback
/// address and another one would send the request to another machine whenever
/// the first does not answer. Nothing is asked of an `https://` endpoint.
///
/// # Errors
///
/// The first address that is not loopback, named.
fn check_plain_http(endpoint: &Endpoint, addrs: &[std::net::SocketAddr]) -> Result<(), String> {
    if endpoint.tls {
        return Ok(());
    }
    match addrs.iter().find(|a| !crate::net::is_loopback(a.ip())) {
        None => Ok(()),
        Some(addr) => Err(format!(
            "'{}' has the address {}, which is not loopback; sipnab sends plain HTTP to this \
             machine only. Use https://",
            endpoint.host,
            addr.ip()
        )),
    }
}

/// `host[:port]` or `[v6][:port]`, split. The port is `None` when absent.
fn split_authority(authority: &str) -> Result<(&str, Option<&str>), String> {
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (host, tail) = after
            .split_once(']')
            .ok_or("an IPv6 address needs its closing ']'")?;
        match tail {
            "" => (host, None),
            _ => (
                host,
                Some(
                    tail.strip_prefix(':')
                        .ok_or("only a port may follow an IPv6 address")?,
                ),
            ),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err("the URL names no host".to_string());
    }
    Ok((host, port))
}

/// Connect to `endpoint`, over TLS with `tls` when it is `https://`, write
/// `request`, and hand the answer to `read`.
///
/// # Errors
///
/// No connection, an `https://` endpoint without `tls`, a host that is not a
/// certificate name, a failed write, or what `read` returns.
pub(crate) fn exchange<T>(
    endpoint: &Endpoint,
    timeout: Duration,
    tls: Option<&Arc<TlsClient>>,
    request: &[u8],
    read: impl FnOnce(&mut dyn BufRead) -> Result<T, String>,
) -> Result<T, String> {
    over(open(endpoint, timeout, tls)?, request, read)
}

/// [`exchange`] with `addrs` rather than with what `endpoint`'s host
/// resolves to, all of it by `deadline`.
///
/// A caller that decides by address where a request may go resolves the host
/// once ([`resolve`]), checks the addresses, and passes those: a second
/// lookup here could answer otherwise. A server that sends a byte at a time
/// does not outlast `deadline`, as it would a timeout of each read.
///
/// # Errors
///
/// As [`exchange`], or `deadline` passed.
#[cfg(feature = "api")]
pub(crate) fn exchange_at<T>(
    endpoint: &Endpoint,
    addrs: &[std::net::SocketAddr],
    deadline: std::time::Instant,
    tls: Option<&Arc<TlsClient>>,
    request: &[u8],
    read: impl FnOnce(&mut dyn BufRead) -> Result<T, String>,
) -> Result<T, String> {
    check_plain_http(endpoint, addrs)?;
    let mut last = format!("'{}' resolved to no address", endpoint.host);
    for addr in addrs {
        let left = left_until(deadline).map_err(|e| format!("{addr}: {e}"))?;
        match std::net::TcpStream::connect_timeout(addr, left) {
            Ok(sock) => {
                let sock = Socket {
                    sock,
                    deadline: Some(deadline),
                };
                return over(session(sock, endpoint, tls)?, request, read);
            }
            Err(e) => last = format!("{addr}: {e}"),
        }
    }
    Err(last)
}

/// The time left until `deadline`.
///
/// # Errors
///
/// None is left.
fn left_until(deadline: std::time::Instant) -> std::io::Result<Duration> {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    if left.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "no whole answer in the time allowed",
        ));
    }
    Ok(left)
}

/// A TCP connection under the timeouts set on it or, with a deadline, one
/// whose every read and write ends by it.
///
/// Every exchange runs over this one type, so the binary holds one copy of
/// the TLS and buffered-read code and not one for each kind of connection.
struct Socket {
    /// The connection.
    sock: std::net::TcpStream,
    /// When it may no longer be used.
    deadline: Option<std::time::Instant>,
}

impl Socket {
    /// `done`, with the socket timeout's `WouldBlock` as the deadline it is.
    fn ended<T>(&self, done: std::io::Result<T>) -> std::io::Result<T> {
        match (done, self.deadline) {
            (Err(e), Some(deadline)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                left_until(deadline).and(Err(e))
            }
            (done, _) => done,
        }
    }
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(deadline) = self.deadline {
            self.sock.set_read_timeout(Some(left_until(deadline)?))?;
        }
        let got = self.sock.read(buf);
        self.ended(got)
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(deadline) = self.deadline {
            self.sock.set_write_timeout(Some(left_until(deadline)?))?;
        }
        let put = self.sock.write(buf);
        self.ended(put)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

/// A connection a caller keeps between requests: plain TCP or TLS over it.
pub(crate) trait Duplex: Read + Write + Send {}

impl<T: Read + Write + Send> Duplex for T {}

/// Connect to `endpoint`, over TLS with `tls` when it is `https://`, and
/// return the connection for the caller to keep.
///
/// # Errors
///
/// As [`exchange`], before anything is sent.
pub(crate) fn open(
    endpoint: &Endpoint,
    timeout: Duration,
    tls: Option<&Arc<TlsClient>>,
) -> Result<Box<dyn Duplex>, String> {
    session(connect(endpoint, timeout)?, endpoint, tls)
}

/// `sock`, a connection to `endpoint`, over TLS with `tls` when the endpoint
/// is `https://`.
fn session(
    sock: Socket,
    endpoint: &Endpoint,
    tls: Option<&Arc<TlsClient>>,
) -> Result<Box<dyn Duplex>, String> {
    if !endpoint.tls {
        return Ok(Box::new(sock));
    }
    let client = tls.cloned().ok_or("no TLS configuration")?;
    let name = rustls::pki_types::ServerName::try_from(endpoint.host.clone())
        .map_err(|e| format!("'{}' is not a certificate name: {e}", endpoint.host))?;
    let conn = rustls::ClientConnection::new(Arc::clone(&client.config), name.clone())
        .map_err(|e| e.to_string())?;
    Ok(Box::new(TlsSession {
        stream: rustls::StreamOwned::new(conn, sock),
        client,
        server: Some(name),
    }))
}

/// What a TLS client connects with: whom it trusts, and the certificate it
/// presents to a server that asks for one.
#[derive(Debug)]
pub struct TlsClient {
    /// The rustls configuration.
    config: Arc<rustls::ClientConfig>,
    /// The certificate it presents, when it has one.
    #[cfg(any(feature = "vcon", feature = "api"))]
    identity: Option<Arc<crate::tls_files::identity::Identity>>,
    /// The settings that name that certificate, for a client that has them.
    #[cfg(any(feature = "vcon", feature = "api"))]
    cert_names: Option<crate::tls_files::identity::CertNames>,
}

impl TlsClient {
    /// Take a renewed client certificate into use. Returns how many times
    /// that happened: a connection opened under a smaller number shows the
    /// server an old certificate.
    #[cfg(feature = "api")]
    pub(crate) fn renewals(&self) -> u64 {
        self.identity
            .as_ref()
            .map_or(0, |identity| identity.refresh(chrono::Utc::now()))
    }

    /// `e`, with why the server refused this client's certificate added when
    /// that is what it is.
    #[cfg(any(feature = "vcon", feature = "api"))]
    fn explain(&self, e: std::io::Error) -> std::io::Error {
        let Some(rustls::Error::AlertReceived(alert)) = crate::tls_files::rustls_error_in(&e)
        else {
            return e;
        };
        match crate::tls_files::identity::refusal(*alert, self.identity.as_deref(), self.cert_names)
        {
            Some(why) => std::io::Error::new(e.kind(), format!("{e}: {why}")),
            None => e,
        }
    }

    /// `e` as it is: this build's one client presents no certificate.
    #[cfg(not(any(feature = "vcon", feature = "api")))]
    fn explain(&self, e: std::io::Error) -> std::io::Error {
        e
    }

    /// The rustls configuration, for a test that drives a handshake.
    #[cfg(all(test, any(feature = "hep", feature = "api", feature = "metrics")))]
    pub(crate) fn config(&self) -> Arc<rustls::ClientConfig> {
        Arc::clone(&self.config)
    }
}

/// A TLS connection to a server. Its handshake runs inside the first read or
/// write, so what it agreed is noted after the call that finished it.
struct TlsSession {
    /// The connection.
    stream: rustls::StreamOwned<rustls::ClientConnection, Socket>,
    /// What it was opened with.
    client: Arc<TlsClient>,
    /// The server's name, until the handshake has been noted.
    server: Option<rustls::pki_types::ServerName<'static>>,
}

impl TlsSession {
    /// Note the handshake, once it is done.
    fn note(&mut self) {
        if !self.stream.conn.is_handshaking()
            && let Some(server) = self.server.take()
        {
            crate::tls_files::unapproved::connected(&server, &self.stream.conn);
        }
    }

    /// `e` as the reason the connection ended.
    ///
    /// In TLS 1.3 a server judges the client's certificate after the client
    /// has begun to send, so its refusal can arrive behind a reset that a
    /// write meets first. The alert that names the reason is then still
    /// waiting to be read.
    fn reason(&mut self, e: std::io::Error) -> std::io::Error {
        use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
        let mut e = e;
        if matches!(e.kind(), BrokenPipe | ConnectionAborted | ConnectionReset) {
            while matches!(self.stream.conn.read_tls(&mut self.stream.sock), Ok(n) if n > 0) {
                if let Err(refused) = self.stream.conn.process_new_packets() {
                    e = std::io::Error::new(std::io::ErrorKind::InvalidData, refused);
                    break;
                }
            }
        }
        self.client.explain(e)
    }
}

impl Read for TlsSession {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let got = self.stream.read(buf);
        self.note();
        got.map_err(|e| self.reason(e))
    }
}

impl Write for TlsSession {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let put = self.stream.write(buf);
        self.note();
        put.map_err(|e| self.reason(e))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush().map_err(|e| self.reason(e))
    }
}

/// [`exchange`] over one connection.
fn over<T>(
    stream: Box<dyn Duplex>,
    request: &[u8],
    read: impl FnOnce(&mut dyn BufRead) -> Result<T, String>,
) -> Result<T, String> {
    let mut reader = std::io::BufReader::new(stream);
    let out = reader.get_mut();
    out.write_all(request)
        .and_then(|()| out.flush())
        .map_err(|e| format!("sending: {}", crate::tls_files::describe(&e)))?;
    read(&mut reader)
}

/// The TLS client of a surface that presents no certificate: trusting only
/// `ca` when named, else the host's CA bundle, with `extra` added to it.
///
/// `names` are the settings that name a CA file, for the refusal when the
/// host has no bundle.
pub(crate) fn client_config(
    ca: Option<&Path>,
    extra: Option<&Path>,
    names: &crate::tls_files::TrustNames<'_>,
) -> Result<Arc<TlsClient>, String> {
    client_config_for(crate::tls_files::active_rules(), ca, extra, names)
}

/// [`client_config`] under `rules` rather than this run's.
///
/// # Errors
///
/// As [`client_config`].
pub(crate) fn client_config_for(
    rules: impl Into<crate::tls_files::TlsRules>,
    ca: Option<&Path>,
    extra: Option<&Path>,
    names: &crate::tls_files::TrustNames<'_>,
) -> Result<Arc<TlsClient>, String> {
    Ok(Arc::new(TlsClient {
        config: Arc::new(trusting(rules.into(), ca, extra, names)?.with_no_client_auth()),
        #[cfg(any(feature = "vcon", feature = "api"))]
        identity: None,
        #[cfg(any(feature = "vcon", feature = "api"))]
        cert_names: None,
    }))
}

/// [`client_config`] for a surface with settings for a client certificate:
/// the one `files` names is presented to a server that asks for one.
///
/// # Errors
///
/// As [`client_config`], or the certificate or its key is refused.
#[cfg(any(feature = "vcon", feature = "api"))]
pub(crate) fn client_config_with_cert(
    ca: Option<&Path>,
    extra: Option<&Path>,
    names: &crate::tls_files::TrustNames<'_>,
    files: crate::tls_files::identity::CertFiles<'_>,
) -> Result<Arc<TlsClient>, String> {
    let rules = crate::tls_files::active_rules();
    let builder = trusting(rules, ca, extra, names)?;
    let identity = crate::tls_files::identity::Identity::load(rules, files)?.map(Arc::new);
    let config = match &identity {
        Some(identity) => {
            let mut config = builder.with_client_cert_resolver(Arc::clone(identity) as _);
            // A resumed session keeps the certificate of the handshake it
            // resumes, so a renewed one would not reach the server.
            config.resumption = rustls::client::Resumption::disabled();
            config
        }
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(TlsClient {
        config: Arc::new(config),
        identity,
        cert_names: Some(files.names),
    }))
}

/// A rustls client configuration under `rules` that trusts what `ca`,
/// `extra` and `names` say, before it is told what certificate to present.
fn trusting(
    rules: crate::tls_files::TlsRules,
    ca: Option<&Path>,
    extra: Option<&Path>,
    names: &crate::tls_files::TrustNames<'_>,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>, String> {
    let roots = crate::tls_files::trust_roots(
        ca,
        extra,
        crate::tls_files::host_ca_bundle().as_deref(),
        names,
    )
    .map_err(|e| format!("{e:#}"))?;
    Ok(
        rustls::ClientConfig::builder_with_provider(crate::tls_files::provider_for(rules))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots),
    )
}

/// The addresses `endpoint`'s host resolves to, with its port.
///
/// # Errors
///
/// The host does not resolve.
pub(crate) fn resolve(
    endpoint: &Endpoint,
) -> Result<std::vec::IntoIter<std::net::SocketAddr>, String> {
    use std::net::ToSocketAddrs as _;
    (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve '{}': {e}", endpoint.host))
}

/// Connect to `endpoint`, trying each address it resolves to, and set the
/// read and write timeouts. Plain HTTP connects only when every one of those
/// addresses is loopback, and to the address that was checked: the host is
/// looked up once.
fn connect(endpoint: &Endpoint, timeout: Duration) -> Result<Socket, String> {
    let addrs = resolve(endpoint)?;
    check_plain_http(endpoint, addrs.as_slice())?;
    let mut last = format!("'{}' resolved to no address", endpoint.host);
    for addr in addrs {
        match std::net::TcpStream::connect_timeout(&addr, timeout) {
            Ok(sock) => {
                sock.set_read_timeout(Some(timeout))
                    .and_then(|()| sock.set_write_timeout(Some(timeout)))
                    .map_err(|e| e.to_string())?;
                return Ok(Socket {
                    sock,
                    deadline: None,
                });
            }
            Err(e) => last = format!("{addr}: {e}"),
        }
    }
    Err(last)
}

/// The status line and headers, as lines, refused past `max` bytes.
///
/// `flag` names the setting that sets `max`, for the refusal.
pub(crate) fn read_head(
    reader: &mut (impl BufRead + ?Sized),
    max: usize,
    flag: &str,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let mut total = 0usize;
    loop {
        let mut line = Vec::new();
        // One byte past what is left is enough to know the head is over
        // `max`; a line that never ends is not read to its end.
        let room = max.saturating_sub(total).saturating_add(1);
        let n = read_line_within(reader, room, &mut line)
            .map_err(|e| format!("reading the answer: {e}"))?;
        if n == 0 {
            return Err("the store closed the connection without an answer".into());
        }
        total += n;
        if total > max {
            return Err(format!(
                "the answer's status line and headers are larger than {max} bytes ({flag})"
            ));
        }
        let text = String::from_utf8_lossy(&line).trim_end().to_string();
        if text.is_empty() {
            return Ok(lines);
        }
        lines.push(text);
    }
}

/// The status code in a status line.
pub(crate) fn status_of(head: &[String]) -> Result<u16, String> {
    let line = head.first().map(String::as_str).unwrap_or_default();
    let mut words = line.split_whitespace();
    match (
        words.next(),
        words.next().and_then(|c| c.parse::<u16>().ok()),
    ) {
        (Some(v), Some(code)) if v.starts_with("HTTP/") => Ok(code),
        _ => Err("the answer is not HTTP".into()),
    }
}

/// The value of header `name` in `head`, case-insensitively.
pub(crate) fn header_value<'a>(head: &'a [String], name: &str) -> Option<&'a str> {
    head.iter().skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

/// The wait a `Retry-After` value asks for, at `now`:
/// [RFC 9110 section 10.2.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3)'s
/// delay-seconds, or an HTTP-date in any of the three forms
/// [section 5.6.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7)
/// has a recipient accept. A date in the past is no wait; anything else is
/// no value.
#[must_use]
pub fn retry_after(value: &str, now: chrono::DateTime<chrono::Utc>) -> Option<Duration> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(
            value
                .parse::<u64>()
                .map_or(Duration::MAX, Duration::from_secs),
        );
    }
    let at = chrono::DateTime::parse_from_rfc2822(value)
        .map(|d| d.with_timezone(&chrono::Utc))
        .ok()
        .or_else(|| {
            // rfc850-date, then asctime-date.
            ["%A, %d-%b-%y %H:%M:%S GMT", "%a %b %e %H:%M:%S %Y"]
                .iter()
                .find_map(|form| chrono::NaiveDateTime::parse_from_str(value, form).ok())
                .map(|naive| naive.and_utc())
        })?;
    Some((at - now).to_std().unwrap_or(Duration::ZERO))
}

/// A body as it was read: at most `keep` bytes, whether there was more, and,
/// when the body did not arrive whole, why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Body {
    /// At most `keep` bytes of the body.
    pub(crate) bytes: Vec<u8>,
    /// The body was longer than `keep`; the rest was not read.
    pub(crate) more: bool,
    /// The body ended before its framing said it ends (a `Content-Length`
    /// not reached, a chunked body without its last chunk) or a read failed
    /// (a timeout, a reset): the message names the bytes read.
    pub(crate) short: Option<String>,
}

/// At most `keep` bytes of a body the caller acts on, and whether there was
/// more.
///
/// # Errors
///
/// The body did not arrive whole: it ended before its `Content-Length` or
/// before its last chunk, a chunk size is not hex, or a read failed. The
/// message names the bytes read and, when the answer declared it, the
/// length expected.
pub(crate) fn read_body(
    reader: &mut (impl BufRead + ?Sized),
    head: &[String],
    keep: usize,
) -> Result<(Vec<u8>, bool), String> {
    let body = read_body_parts(reader, head, keep);
    match body.short {
        Some(why) => Err(why),
        None => Ok((body.bytes, body.more)),
    }
}

/// At most `keep` bytes of a body quoted to a person (the text of a refusal),
/// and whether there was more. A body that ends early or fails to read ends
/// where it ended: it is evidence for a person, not data anything acts on.
///
/// Its callers are the vCon clients and the fleet member, so a build with
/// `g729` alone (the static release builds' downloader) leaves it out.
#[cfg(any(feature = "vcon", feature = "api"))]
pub(crate) fn read_quoted_body(
    reader: &mut (impl BufRead + ?Sized),
    head: &[String],
    keep: usize,
) -> (Vec<u8>, bool) {
    let body = read_body_parts(reader, head, keep);
    (body.bytes, body.more)
}

/// The one reading of a body that [`read_body`] and [`read_quoted_body`]
/// share.
pub(crate) fn read_body_parts(
    reader: &mut (impl BufRead + ?Sized),
    head: &[String],
    keep: usize,
) -> Body {
    let chunked = header_value(head, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        return read_chunked(reader, keep);
    }
    let length = header_value(head, "content-length").and_then(|v| v.parse::<u64>().ok());
    let limit = length.map_or(keep as u64 + 1, |n| n.min(keep as u64 + 1));
    let mut bytes = Vec::new();
    let failed = reader.take(limit).read_to_end(&mut bytes).err();
    let got = bytes.len();
    // A body is whole when it reached its limit (its length, or one byte
    // past what is kept) or, without a length, when the peer closed.
    let reached = got as u64 == limit;
    let short = match (length, failed) {
        (Some(n), failed) if !reached => Some(match failed {
            Some(e) => format!("the answer ended after {got} of its {n} bytes: {e}"),
            None => format!("the answer ended after {got} of its {n} bytes"),
        }),
        (None, Some(e)) if !reached => Some(format!(
            "reading the answer's body failed after {got} bytes: {e}"
        )),
        _ => None,
    };
    let more = short.is_none() && (got > keep || length.is_some_and(|n| n > keep as u64));
    bytes.truncate(keep);
    Body { bytes, more, short }
}

/// The longest line of a chunked body's framing a reader takes: a chunk's
/// size line with its extensions, or the end of a chunk. A peer that sends
/// a longer one is refused, not read to its end.
const CHUNK_LINE_BYTES: usize = 4096;

/// Read one line of `reader` into `line`, newline included, taking at most
/// `limit` bytes: a line longer than that is cut there, not read to its end.
/// Returns the bytes read.
fn read_line_within(
    reader: &mut (impl BufRead + ?Sized),
    limit: usize,
    line: &mut Vec<u8>,
) -> std::io::Result<usize> {
    reader
        .take(u64::try_from(limit).unwrap_or(u64::MAX))
        .read_until(b'\n', line)
}

/// [`read_body_parts`] for `Transfer-Encoding: chunked`.
fn read_chunked(reader: &mut (impl BufRead + ?Sized), keep: usize) -> Body {
    let mut bytes = Vec::new();
    let end = |bytes: Vec<u8>, more: bool, short: Option<String>| Body { bytes, more, short };
    let too_long = |got: usize| {
        format!(
            "the chunked answer has a framing line longer than {CHUNK_LINE_BYTES} bytes after \
             {got} bytes"
        )
    };
    loop {
        let got = bytes.len();
        let mut raw = Vec::new();
        match read_line_within(reader, CHUNK_LINE_BYTES + 1, &mut raw) {
            Ok(0) => {
                let why =
                    format!("the chunked answer ended after {got} bytes, before its last chunk");
                return end(bytes, false, Some(why));
            }
            Ok(n) if n > CHUNK_LINE_BYTES => return end(bytes, false, Some(too_long(got))),
            Ok(_) => {}
            Err(e) => {
                let why = format!("the chunked answer ended after {got} bytes: {e}");
                return end(bytes, false, Some(why));
            }
        }
        let size_line = String::from_utf8_lossy(&raw);
        let hex = size_line.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(hex, 16) else {
            let why = format!(
                "the chunked answer has a chunk size that is not hex after {got} bytes: {:?}",
                size_line.trim_end()
            );
            return end(bytes, false, Some(why));
        };
        if size == 0 {
            return end(bytes, false, None);
        }
        let room = keep.saturating_sub(got);
        let want = size.min(room);
        let mut chunk = Vec::new();
        let failed = reader.take(want as u64).read_to_end(&mut chunk).err();
        let read = chunk.len();
        bytes.extend_from_slice(&chunk);
        if read < want {
            let why = match failed {
                Some(e) => {
                    format!("a chunk of the answer ended after {read} of its {size} bytes: {e}")
                }
                None => format!("a chunk of the answer ended after {read} of its {size} bytes"),
            };
            return end(bytes, false, Some(why));
        }
        if size > room {
            return end(bytes, true, None);
        }
        let mut crlf = Vec::new();
        match read_line_within(reader, CHUNK_LINE_BYTES + 1, &mut crlf) {
            Ok(n) if n > CHUNK_LINE_BYTES => {
                let why = too_long(bytes.len());
                return end(bytes, false, Some(why));
            }
            Ok(_) => {}
            Err(e) => {
                let why = format!("the chunked answer ended after {} bytes: {e}", bytes.len());
                return end(bytes, false, Some(why));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `http://` needs the option, and then goes to loopback only: by
    /// address, by a name, and by the short forms (`127.1`, `10.1`) that a
    /// resolver reads as an address.
    #[test]
    fn plain_http_goes_to_this_machine_only_and_with_the_option() {
        for (url, loopback) in [
            ("http://127.0.0.1:8000/x", true),
            ("http://127.0.0.2:8000/x", true),
            ("http://[::1]:8000/x", true),
            ("http://[::ffff:127.0.0.1]:8000/x", true),
            ("http://localhost:8000/x", true),
            ("http://127.1:8000/x", true),
            ("http://120.0.0.1:8000/x", false),
            ("http://10.0.0.1:8000/x", false),
            ("http://10.1:8000/x", false),
            ("http://0.0.0.0:8000/x", false),
            ("http://[::]:8000/x", false),
            ("http://[::ffff:10.0.0.1]:8000/x", false),
        ] {
            let without = Endpoint::parse(url, UrlUse::FORWARDER, false);
            assert!(
                without.is_err_and(|e| e.contains("--allow-http")),
                "{url} without the option"
            );
            let with = Endpoint::parse(url, UrlUse::FORWARDER, true);
            assert_eq!(with.is_ok(), loopback, "{url} with the option: {with:?}");
            if let Err(e) = with {
                assert!(e.contains("not loopback"), "{url}: {e}");
            }
        }
        // A surface with no such option takes none.
        let refused = Endpoint::parse("http://127.0.0.1/x", UrlUse::DOWNLOAD, false);
        assert!(
            refused.is_err_and(|e| e.contains("use https://")),
            "a download takes no plain HTTP"
        );
    }

    /// A name counts as loopback only when every address it has is: with one
    /// other address nothing is sent, not even to the loopback one.
    #[test]
    fn one_other_address_refuses_the_name() -> Result<(), Box<dyn std::error::Error>> {
        let endpoint = |scheme: &str| {
            Endpoint::parse_text(
                &format!("{scheme}://store.invalid/"),
                UrlUse::FORWARDER,
                true,
            )
        };
        let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], 80));
        let other = std::net::SocketAddr::from(([10, 0, 0, 1], 80));
        for addrs in [&[loopback, other][..], &[other, loopback], &[other]] {
            let got = check_plain_http(&endpoint("http")?, addrs);
            assert!(got.is_err_and(|e| e.contains("10.0.0.1")), "{addrs:?}");
            assert!(
                check_plain_http(&endpoint("https")?, addrs).is_ok(),
                "HTTPS goes to any address: {addrs:?}"
            );
        }
        assert!(
            check_plain_http(&endpoint("http")?, &[loopback]).is_ok(),
            "loopback alone is this machine"
        );
        Ok(())
    }

    /// The check runs again when it connects: a name that resolved to
    /// loopback at the start and to another machine later gets nothing.
    #[test]
    fn a_connection_checks_the_addresses_it_uses() -> Result<(), Box<dyn std::error::Error>> {
        // `10.1` is 10.0.0.1 to a resolver, and no address to the parser.
        let endpoint = Endpoint::parse_text("http://10.1:9/", UrlUse::FORWARDER, true)?;
        let got = exchange(&endpoint, Duration::from_secs(5), None, b"x", |_| Ok(()));
        assert!(
            got.as_ref().is_err_and(|e| e.contains("not loopback")),
            "{got:?}"
        );
        Ok(())
    }

    /// [`exchange_at`] goes to the addresses it is given and looks nothing
    /// up: the host here has no address at all.
    #[cfg(feature = "api")]
    #[test]
    fn success_an_exchange_at_checked_addresses_resolves_nothing()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let _ = sock.read(&mut [0; 64]);
                let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
            }
        });
        let endpoint = Endpoint::parse("http://member.invalid/", UrlUse::DOWNLOAD, true)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let status = exchange_at(
            &endpoint,
            &[addr],
            deadline,
            None,
            b"GET / HTTP/1.1\r\n\r\n",
            |r| status_of(&read_head(r, 1024, "test")?),
        );
        assert_eq!(status, Ok(204), "the given address answered");
        server.join().map_err(|_| "the server's thread")?;
        Ok(())
    }
    use std::io::{BufReader, ErrorKind};

    /// `Retry-After` is delay-seconds or an HTTP-date in any of the three
    /// forms [RFC 9110 section 5.6.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7) has a recipient accept; anything else
    /// is no value.
    #[test]
    fn retry_after_reads_seconds_and_each_http_date_form() -> Result<(), String> {
        let now = chrono::DateTime::parse_from_rfc3339("1994-11-06T08:49:30Z")
            .map_err(|e| e.to_string())?
            .with_timezone(&chrono::Utc);
        let seven = Some(Duration::from_secs(7));
        assert_eq!(retry_after("0", now), Some(Duration::ZERO), "zero seconds");
        assert_eq!(
            retry_after(" 120 ", now),
            Some(Duration::from_secs(120)),
            "seconds, trimmed"
        );
        assert_eq!(
            retry_after("99999999999999999999999", now),
            Some(Duration::MAX),
            "too many seconds to count is still a wait"
        );
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now),
            seven,
            "IMF-fixdate"
        );
        assert_eq!(
            retry_after("Sunday, 06-Nov-94 08:49:37 GMT", now),
            seven,
            "rfc850-date"
        );
        assert_eq!(
            retry_after("Sun Nov  6 08:49:37 1994", now),
            seven,
            "asctime-date"
        );
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:00:00 GMT", now),
            Some(Duration::ZERO),
            "a date in the past is no wait"
        );
        for bad in ["", "-1", "1.5", "soon", "5 s"] {
            assert_eq!(retry_after(bad, now), None, "{bad:?} is no value");
        }
        Ok(())
    }

    /// A connection that hands out `data`, at most `step` bytes a read,
    /// then ends: with `end` as the error of the next read, or at end of
    /// file when `end` is `None`. `fail_once` makes the first read at that
    /// offset fail once with that kind: `Interrupted`, as a signal does, or
    /// a one-time error the connection then reads on after.
    struct Wire {
        data: Vec<u8>,
        at: usize,
        step: usize,
        end: Option<ErrorKind>,
        fail_once: Option<(usize, ErrorKind)>,
    }

    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Some((at, kind)) = self.fail_once
                && at == self.at
            {
                self.fail_once = None;
                return Err(std::io::Error::new(kind, "the wire failed once"));
            }
            if self.at == self.data.len() {
                return match self.end {
                    Some(kind) => Err(std::io::Error::new(kind, "the wire failed")),
                    None => Ok(0),
                };
            }
            let n = buf.len().min(self.step).min(self.data.len() - self.at);
            buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }

    /// The wire for `data`, read 7 bytes at a time through a 16-byte buffer
    /// so that a body spans several reads.
    fn wire(data: &[u8], end: Option<ErrorKind>) -> BufReader<Wire> {
        BufReader::with_capacity(
            16,
            Wire {
                data: data.to_vec(),
                at: 0,
                step: 7,
                end,
                fail_once: None,
            },
        )
    }

    /// The wire for `data`, one byte a read, whose read at offset `at`
    /// fails once with `kind`.
    fn wire_failing_once(data: &[u8], at: usize, kind: ErrorKind) -> BufReader<Wire> {
        BufReader::with_capacity(
            16,
            Wire {
                data: data.to_vec(),
                at: 0,
                step: 1,
                end: None,
                fail_once: Some((at, kind)),
            },
        )
    }

    fn head(lines: &[&str]) -> Vec<String> {
        std::iter::once("HTTP/1.1 200 OK")
            .chain(lines.iter().copied())
            .map(str::to_owned)
            .collect()
    }

    fn sized(n: usize) -> Vec<String> {
        head(&[&format!("Content-Length: {n}")])
    }

    fn chunked() -> Vec<String> {
        head(&["Transfer-Encoding: chunked"])
    }

    fn bytes(n: usize) -> Vec<u8> {
        (0..n).map(|i| b'a' + (i % 26) as u8).collect()
    }

    // SUCCESS

    #[test]
    fn a_body_of_its_content_length_is_read_whole() {
        let body = bytes(100);
        let got = read_body(&mut wire(&body, None), &sized(100), 1000);
        assert_eq!(got, Ok((body, false)), "a whole sized body is the body");
    }

    #[test]
    fn a_body_without_a_length_is_read_to_the_close() {
        let body = bytes(50);
        let got = read_body(&mut wire(&body, None), &head(&[]), 1000);
        assert_eq!(got, Ok((body, false)), "an unsized body ends at the close");
    }

    #[test]
    fn a_chunked_body_is_its_chunks_joined() {
        let got = read_body(
            &mut wire(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", None),
            &chunked(),
            1000,
        );
        assert_eq!(
            got,
            Ok((b"hello world".to_vec(), false)),
            "chunks join in order"
        );
    }

    #[test]
    fn a_chunk_extension_does_not_change_the_size() {
        let got = read_body(
            &mut wire(b"5;name=x\r\nhello\r\n0\r\n\r\n", None),
            &chunked(),
            1000,
        );
        assert_eq!(
            got,
            Ok((b"hello".to_vec(), false)),
            "an extension is not part of the size"
        );
    }

    #[test]
    fn a_sized_body_past_the_limit_is_cut_and_says_more() {
        let body = bytes(100);
        let got = read_body(&mut wire(&body, None), &sized(100), 10);
        assert_eq!(
            got,
            Ok((body[..10].to_vec(), true)),
            "the first 10 bytes, and more"
        );
    }

    #[test]
    fn a_chunked_body_past_the_limit_is_cut_and_says_more() {
        let got = read_body(
            &mut wire(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", None),
            &chunked(),
            8,
        );
        assert_eq!(
            got,
            Ok((b"hello wo".to_vec(), true)),
            "the first 8 bytes, and more"
        );
    }

    #[test]
    fn an_unsized_body_past_the_limit_is_cut_and_says_more() {
        let body = bytes(30);
        let got = read_body(&mut wire(&body, None), &head(&[]), 20);
        assert_eq!(
            got,
            Ok((body[..20].to_vec(), true)),
            "the first 20 bytes, and more"
        );
    }

    #[cfg(any(feature = "vcon", feature = "api"))]
    #[test]
    fn a_quoted_body_that_arrived_whole_is_the_body() {
        let body = bytes(40);
        let got = read_quoted_body(&mut wire(&body, None), &sized(40), 1000);
        assert_eq!(got, (body, false), "a whole quoted body is the body");
    }

    // FAILURE

    #[test]
    fn a_sized_body_that_closes_early_is_refused_with_both_counts() {
        let got = read_body(&mut wire(&bytes(40), None), &sized(100), 1000);
        let e = got.expect_err("a body 60 bytes short is not the body");
        assert!(
            e.contains("40 of its 100 bytes"),
            "names read and expected: {e}"
        );
    }

    #[test]
    fn a_sized_body_whose_read_times_out_is_refused_with_the_reason() {
        let got = read_body(
            &mut wire(&bytes(40), Some(ErrorKind::TimedOut)),
            &sized(100),
            1000,
        );
        let e = got.expect_err("a timed-out body is not the body");
        assert!(
            e.contains("40 of its 100 bytes"),
            "names read and expected: {e}"
        );
        assert!(e.contains("the wire failed"), "names the read error: {e}");
    }

    #[test]
    fn a_sized_body_whose_connection_resets_is_refused() {
        let got = read_body(
            &mut wire(&bytes(3), Some(ErrorKind::ConnectionReset)),
            &sized(10),
            1000,
        );
        let e = got.expect_err("a reset body is not the body");
        assert!(
            e.contains("3 of its 10 bytes"),
            "names read and expected: {e}"
        );
    }

    #[test]
    fn an_unsized_body_whose_read_fails_is_refused_with_the_count() {
        let got = read_body(
            &mut wire(&bytes(12), Some(ErrorKind::WouldBlock)),
            &head(&[]),
            1000,
        );
        let e = got.expect_err("an unsized body cut by a read error is not the body");
        assert!(e.contains("after 12 bytes"), "names the bytes read: {e}");
        assert!(e.contains("the wire failed"), "names the read error: {e}");
    }

    #[test]
    fn a_chunked_body_that_closes_before_its_last_chunk_is_refused() {
        let got = read_body(&mut wire(b"5\r\nhello\r\n", None), &chunked(), 1000);
        let e = got.expect_err("no last chunk, no whole body");
        assert!(
            e.contains("before its last chunk"),
            "says what is missing: {e}"
        );
        assert!(e.contains("after 5 bytes"), "names the bytes read: {e}");
    }

    #[test]
    fn a_chunked_body_whose_chunk_closes_early_is_refused() {
        let got = read_body(&mut wire(b"a\r\nhel", None), &chunked(), 1000);
        let e = got.expect_err("a chunk 7 bytes short is not the body");
        assert!(
            e.contains("3 of its 10 bytes"),
            "names read and the chunk size: {e}"
        );
    }

    #[test]
    fn a_chunked_body_whose_read_times_out_inside_a_chunk_is_refused() {
        let got = read_body(
            &mut wire(b"a\r\nhel", Some(ErrorKind::TimedOut)),
            &chunked(),
            1000,
        );
        let e = got.expect_err("a timed-out chunk is not the body");
        assert!(e.contains("the wire failed"), "names the read error: {e}");
    }

    #[test]
    fn a_chunked_body_whose_size_line_read_fails_is_refused() {
        let got = read_body(
            &mut wire(b"5\r\nhello\r\n", Some(ErrorKind::TimedOut)),
            &chunked(),
            1000,
        );
        let e = got.expect_err("a failed size line read is not the end of the body");
        assert!(e.contains("the wire failed"), "names the read error: {e}");
        assert!(e.contains("after 5 bytes"), "names the bytes read: {e}");
    }

    #[test]
    fn a_chunk_size_that_is_not_hex_is_refused() {
        let got = read_body(
            &mut wire(b"zz\r\nhello\r\n0\r\n\r\n", None),
            &chunked(),
            1000,
        );
        let e = got.expect_err("a size line that is not hex is not a chunked body");
        assert!(e.contains("\"zz\""), "quotes the size line: {e}");
    }

    #[test]
    fn a_chunked_body_whose_chunk_end_read_fails_is_refused() {
        let got = read_body(
            &mut wire(b"5\r\nhello", Some(ErrorKind::TimedOut)),
            &chunked(),
            1000,
        );
        let e = got.expect_err("a failed read after a chunk is not the end of the body");
        assert!(e.contains("the wire failed"), "names the read error: {e}");
    }

    #[test]
    fn a_short_sized_body_under_the_limit_is_refused_not_cut() {
        let got = read_body(&mut wire(&bytes(5), None), &sized(100), 10);
        let e = got.expect_err("5 bytes of 100 under a 10-byte limit is short, not more");
        assert!(
            e.contains("5 of its 100 bytes"),
            "names read and expected: {e}"
        );
    }

    // EDGE

    #[test]
    fn a_body_of_length_zero_is_empty_and_whole() {
        let got = read_body(&mut wire(b"", Some(ErrorKind::TimedOut)), &sized(0), 1000);
        assert_eq!(
            got,
            Ok((Vec::new(), false)),
            "nothing is read for a length of 0"
        );
    }

    #[test]
    fn a_body_exactly_the_limit_is_whole_and_not_more() {
        let body = bytes(10);
        let got = read_body(&mut wire(&body, None), &sized(10), 10);
        assert_eq!(
            got,
            Ok((body, false)),
            "10 bytes under a 10-byte limit is whole"
        );
    }

    #[test]
    fn a_read_error_after_the_whole_sized_body_does_not_count() {
        let body = bytes(20);
        let got = read_body(
            &mut wire(&body, Some(ErrorKind::TimedOut)),
            &sized(20),
            1000,
        );
        assert_eq!(
            got,
            Ok((body, false)),
            "the body is whole before the failing read"
        );
    }

    #[test]
    fn a_sized_body_one_byte_short_of_the_limit_plus_one_is_refused() {
        let got = read_body(&mut wire(&bytes(10), None), &sized(11), 10);
        let e = got.expect_err("10 of 11 bytes is short even at the limit");
        assert!(
            e.contains("10 of its 11 bytes"),
            "names read and expected: {e}"
        );
    }

    #[test]
    fn a_signal_during_a_body_read_is_read_through() {
        let body = bytes(30);
        let mut reader = wire_failing_once(&body, 14, ErrorKind::Interrupted);
        let got = read_body(&mut reader, &sized(30), 1000);
        assert_eq!(got, Ok((body, false)), "an interrupted read is read again");
    }

    #[test]
    fn a_one_time_error_at_a_chunk_end_is_refused_with_that_error() {
        // "5\r\nhello" is 8 bytes; the read of the chunk's CRLF fails once.
        let mut reader = wire_failing_once(b"5\r\nhello\r\n0\r\n\r\n", 8, ErrorKind::TimedOut);
        let e = read_body(&mut reader, &chunked(), 1000).expect_err("a failed chunk end");
        assert!(
            e.contains("after 5 bytes: the wire failed once"),
            "names the bytes and the read error, not a later parse: {e}"
        );
    }

    // BOUNDS: a peer that sends one line and never ends it cannot make the
    // reader hold more than the bound (FD-19).

    #[test]
    fn edge_a_head_line_that_never_ends_is_read_no_further_than_the_bound() {
        let mut peer = std::io::Cursor::new(vec![b'a'; 1 << 20]);
        let got = read_head(&mut peer, 1024, "the limit");
        assert!(got.is_err(), "a head over its bound is refused: {got:?}");
        assert!(
            peer.position() <= 1025,
            "the reader stops one byte past the bound, not at the line's end: read {}",
            peer.position()
        );
    }

    #[test]
    fn edge_a_chunk_size_line_that_never_ends_is_read_no_further_than_its_bound() {
        let mut peer = std::io::Cursor::new(vec![b'5'; 1 << 20]);
        let got = read_body(&mut peer, &chunked(), 1000);
        assert!(
            got.is_err(),
            "a size line over its bound is refused: {got:?}"
        );
        assert!(
            peer.position() <= CHUNK_LINE_BYTES as u64 + 1,
            "the reader stops one byte past the size line's bound: read {}",
            peer.position()
        );
    }

    #[test]
    fn edge_a_chunk_end_that_never_ends_is_read_no_further_than_its_bound() {
        let mut wire = b"5\r\nhello".to_vec();
        wire.extend(vec![b'x'; 1 << 20]);
        let mut peer = std::io::Cursor::new(wire);
        let got = read_body(&mut peer, &chunked(), 1000);
        assert!(
            got.is_err(),
            "a chunk end over its bound is refused: {got:?}"
        );
        assert!(
            peer.position() <= 8 + CHUNK_LINE_BYTES as u64 + 1,
            "the reader stops one byte past the chunk end's bound: read {}",
            peer.position()
        );
    }

    #[test]
    fn a_first_chunk_of_size_zero_is_an_empty_whole_body() {
        let got = read_body(&mut wire(b"0\r\n\r\n", None), &chunked(), 1000);
        assert_eq!(
            got,
            Ok((Vec::new(), false)),
            "a lone last chunk is an empty body"
        );
    }

    #[test]
    fn a_chunked_body_with_another_coding_listed_is_chunked() {
        let head = head(&["Transfer-Encoding: gzip, Chunked"]);
        let got = read_body(&mut wire(b"2\r\nhi\r\n0\r\n\r\n", None), &head, 1000);
        assert_eq!(
            got,
            Ok((b"hi".to_vec(), false)),
            "chunked is found in a list, any case"
        );
    }

    #[test]
    fn a_content_length_that_is_not_a_number_reads_to_the_close() {
        let head = head(&["Content-Length: many"]);
        let got = read_body(&mut wire(b"abc", None), &head, 1000);
        assert_eq!(
            got,
            Ok((b"abc".to_vec(), false)),
            "no length means the close ends it"
        );
    }

    #[cfg(any(feature = "vcon", feature = "api"))]
    #[test]
    fn a_quoted_body_that_closes_early_keeps_what_arrived() {
        let got = read_quoted_body(&mut wire(&bytes(4), None), &sized(100), 1000);
        assert_eq!(got, (bytes(4), false), "evidence keeps the bytes that came");
    }

    #[cfg(any(feature = "vcon", feature = "api"))]
    #[test]
    fn a_quoted_chunked_body_whose_read_fails_keeps_what_arrived() {
        let got = read_quoted_body(
            &mut wire(b"5\r\nhello\r\n3\r\nab", Some(ErrorKind::TimedOut)),
            &chunked(),
            1000,
        );
        assert_eq!(
            got,
            (b"helloab".to_vec(), false),
            "evidence keeps the bytes that came"
        );
    }

    #[cfg(any(feature = "vcon", feature = "api"))]
    #[test]
    fn a_short_body_declared_past_the_limit_is_short_not_more() {
        let got = read_body_parts(&mut wire(&bytes(5), None), &sized(100), 10);
        assert!(!got.more, "5 bytes that came are not more than the 10 kept");
        assert!(got.short.is_some(), "5 of 100 bytes is short");
        let quoted = read_quoted_body(&mut wire(&bytes(5), None), &sized(100), 10);
        assert_eq!(
            quoted,
            (bytes(5), false),
            "quoted as far as it came, not as cut"
        );
    }

    #[test]
    fn the_parts_of_a_short_body_carry_both_the_bytes_and_the_reason() {
        let got = read_body_parts(&mut wire(&bytes(6), None), &sized(9), 1000);
        assert_eq!(got.bytes, bytes(6), "the bytes that came");
        assert!(!got.more, "not more: short");
        let reason = got.short.unwrap_or_default();
        assert!(
            reason.contains("6 of its 9 bytes"),
            "the reason names both: {reason}"
        );
    }
}
