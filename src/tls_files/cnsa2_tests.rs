// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The CNSA 2.0 TLS profile (`--tls-profile cnsa2`,
//! draft-becker-cnsa2-tls-profile-06), and the `hybrid` default it must not
//! change.
//!
//! Each handshake runs in memory between a sipnab configuration built from
//! [`super::provider_for`] and a rustls peer whose groups, suites, versions
//! and certificates the test chooses. The certificates are made per test
//! with rcgen on aws-lc-rs (ML-DSA-44/65/87, ECDSA, Ed25519, RSA); the
//! OpenSSL- and wolfCLU-made chains are tested in [`fixtures`].
//!
//! Counts: success 20, failure 26, edge 23.

mod fixtures;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, Connection, DigitallySignedStruct, HandshakeKind,
    NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, SignatureScheme,
    SupportedCipherSuite, SupportedProtocolVersion,
};

use super::TlsProfile;

/// The error a fallible test returns.
type TestError = Box<dyn std::error::Error>;

/// ML-KEM-1024's code point.
const MLKEM1024: u16 = 0x0202;
/// TLS_AES_256_GCM_SHA384's code point.
const AES256: u16 = 0x1302;
/// ML-DSA-87's code point.
const MLDSA87: u16 = 0x0906;
/// TLS 1.3 alone.
const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
/// TLS 1.2 alone.
pub(super) const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
/// TLS 1.3 and 1.2.
pub(super) const BOTH: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

// ---- Certificates ----

/// The ML-DSA-87 signature algorithm, as rcgen names it.
fn mldsa87() -> &'static rcgen::SignatureAlgorithm {
    &rcgen::PKCS_ML_DSA_87
}

/// A CA, a server certificate and a client certificate, as files in `dir`.
pub(super) struct Pki {
    /// Holds the files; removed on drop.
    dir: tempfile::TempDir,
    /// The CA certificate (DER).
    ca: CertificateDer<'static>,
    /// The CA certificate (PEM file).
    ca_file: PathBuf,
    /// The server chain (PEM file): the leaf, then the CA.
    pub(super) cert: PathBuf,
    /// The server key (PEM file, mode 0600).
    pub(super) key: PathBuf,
    /// The server chain (DER), the leaf first.
    pub(super) chain: Vec<CertificateDer<'static>>,
    /// The server key (PKCS#8 DER).
    key_der: Vec<u8>,
    /// The client chain (DER), the leaf first.
    client_chain: Vec<CertificateDer<'static>>,
    /// The client key (PKCS#8 DER). Only the client-certificate tests,
    /// which need the REST API's verifier, read it.
    #[cfg(feature = "api")]
    client_key: Vec<u8>,
}

impl Pki {
    /// The server key, as rustls takes it.
    fn server_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key_der.clone().into())
    }

    /// The client key, as rustls takes it.
    #[cfg(feature = "api")]
    fn client_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.client_key.clone().into())
    }

    /// A root store holding only this CA.
    fn roots(&self) -> Result<rustls::RootCertStore, TestError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.ca.clone())?;
        Ok(roots)
    }
}

/// Issue a [`Pki`]: a CA keyed with `ca_alg`, and a server and a client
/// certificate keyed with `leaf_alg`, both signed by the CA.
pub(super) fn pki(
    ca_alg: &'static rcgen::SignatureAlgorithm,
    leaf_alg: &'static rcgen::SignatureAlgorithm,
) -> Result<Pki, TestError> {
    pki3(ca_alg, leaf_alg, leaf_alg)
}

/// [`pki`] with the client certificate keyed with `client_alg`.
fn pki3(
    ca_alg: &'static rcgen::SignatureAlgorithm,
    leaf_alg: &'static rcgen::SignatureAlgorithm,
    client_alg: &'static rcgen::SignatureAlgorithm,
) -> Result<Pki, TestError> {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    let dir = tempfile::tempdir()?;
    let ca_key = KeyPair::generate_for(ca_alg)?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "sipnab cnsa2 test CA");
    let ca_cert = ca_params.clone().self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, &ca_key);

    let leaf = |alg: &'static rcgen::SignatureAlgorithm,
                usage: ExtendedKeyUsagePurpose,
                name: &str|
     -> Result<(rcgen::Certificate, KeyPair), TestError> {
        let key = KeyPair::generate_for(alg)?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::ExplicitNoCa;
        params.subject_alt_names = vec![
            SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            SanType::DnsName("client.example.com".try_into()?),
        ];
        params.extended_key_usages = vec![usage];
        params.distinguished_name.push(DnType::CommonName, name);
        Ok((params.signed_by(&key, &issuer)?, key))
    };
    let (server, server_key) = leaf(
        leaf_alg,
        ExtendedKeyUsagePurpose::ServerAuth,
        "sipnab test server",
    )?;
    // The certificate and its key: the key is read only by the api
    // client-certificate tests, so it is taken from the pair in that cfg.
    let client = leaf(
        client_alg,
        ExtendedKeyUsagePurpose::ClientAuth,
        "sipnab test client",
    )?;

    let cert = dir.path().join("server.pem");
    let key = dir.path().join("server.key");
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&cert, format!("{}{}", server.pem(), ca_cert.pem()))?;
    std::fs::write(&key, server_key.serialize_pem())?;
    std::fs::write(&ca_file, ca_cert.pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        std::fs::set_permissions(&ca_file, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(Pki {
        ca: ca_cert.der().clone(),
        ca_file,
        cert,
        key,
        chain: vec![server.der().clone(), ca_cert.der().clone()],
        key_der: server_key.serialize_der(),
        client_chain: vec![client.0.der().clone(), ca_cert.der().clone()],
        #[cfg(feature = "api")]
        client_key: client.1.serialize_der(),
        dir,
    })
}

/// A [`Pki`] all ML-DSA-87: what the profile asks for.
fn good() -> Result<Pki, TestError> {
    pki(mldsa87(), mldsa87())
}

// ---- Configurations ----

/// sipnab's server configuration under `profile`, from `pki`'s files.
pub(super) fn sipnab_server(
    rules: impl Into<super::TlsRules>,
    pki: &Pki,
) -> anyhow::Result<Arc<ServerConfig>> {
    super::server_config_for(
        rules,
        &pki.cert,
        &pki.key,
        "test TLS",
        ("--test-tls-cert", "--test-tls-key"),
        Vec::new(),
        None,
    )
}

/// sipnab's server configuration under `cnsa2`, requiring a client
/// certificate from `pki`'s CA.
#[cfg(feature = "api")]
fn sipnab_mtls_server(pki: &Pki) -> Result<Arc<ServerConfig>, TestError> {
    sipnab_mtls_server_as(TlsProfile::Cnsa2, pki)
}

/// [`sipnab_mtls_server`] under `profile`.
#[cfg(feature = "api")]
fn sipnab_mtls_server_as(profile: TlsProfile, pki: &Pki) -> Result<Arc<ServerConfig>, TestError> {
    let verifier = super::client_verifier_for(
        profile,
        &pki.ca_file,
        crate::config::ClientAuthMode::Required,
        "test TLS",
    )?;
    Ok(super::server_config_for(
        profile,
        &pki.cert,
        &pki.key,
        "test TLS",
        ("--test-tls-cert", "--test-tls-key"),
        Vec::new(),
        verifier,
    )?)
}

/// sipnab's HTTPS client configuration under `profile`, trusting only
/// `pki`'s CA.
#[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
fn sipnab_client(profile: TlsProfile, pki: &Pki) -> Result<Arc<ClientConfig>, TestError> {
    Ok(crate::app::https_client::client_config_for(
        profile,
        Some(&pki.ca_file),
        None,
        &super::TrustNames {
            ca: "--test-ca",
            extra: "--test-extra-ca",
            issuer: "the test server's issuer",
        },
    )?
    .config())
}

/// sipnab's client configuration under `profile`, built the way every
/// sipnab client builds it, trusting only `pki`'s CA.
pub(super) fn profile_client(
    rules: impl Into<super::TlsRules>,
    pki: &Pki,
) -> Result<Arc<ClientConfig>, TestError> {
    Ok(Arc::new(
        ClientConfig::builder_with_provider(super::provider_for(rules))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(pki.roots()?)
            .with_no_client_auth(),
    ))
}

/// A peer's provider: aws-lc-rs with these groups and suites, verifying
/// every signature algorithm it knows.
pub(super) fn peer_provider(
    groups: &[&'static dyn SupportedKxGroup],
    suites: &[SupportedCipherSuite],
) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        cipher_suites: suites.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// The profile's group and suite, which a peer offering the profile uses.
fn cnsa_peer() -> Arc<CryptoProvider> {
    peer_provider(
        &[kx_group::MLKEM1024],
        &[cipher_suite::TLS13_AES_256_GCM_SHA384],
    )
}

/// A peer client on `provider` and `versions`, trusting `pki`'s CA.
pub(super) fn peer_client(
    provider: Arc<CryptoProvider>,
    versions: &[&'static SupportedProtocolVersion],
    pki: &Pki,
) -> Result<Arc<ClientConfig>, TestError> {
    Ok(Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .with_root_certificates(pki.roots()?)
            .with_no_client_auth(),
    ))
}

/// A peer client that presents `pki`'s client certificate.
#[cfg(feature = "api")]
fn peer_client_with_cert(
    provider: Arc<CryptoProvider>,
    pki: &Pki,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>, TestError> {
    Ok(Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(TLS13)?
            .with_root_certificates(pki.roots()?)
            .with_client_auth_cert(chain, key)?,
    ))
}

/// A peer server on `provider` and `versions`, presenting `pki`'s chain.
pub(super) fn peer_server(
    provider: Arc<CryptoProvider>,
    versions: &[&'static SupportedProtocolVersion],
    pki: &Pki,
) -> Result<Arc<ServerConfig>, TestError> {
    Ok(Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .with_no_client_auth()
            .with_single_cert(pki.chain.clone(), pki.server_key())?,
    ))
}

// ---- The handshake ----

/// Which end refused a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// The server.
    Server,
    /// The client.
    Client,
}

/// What one completed handshake agreed, as the client saw it.
#[derive(Debug)]
pub(super) struct Agreed {
    /// The key-exchange group, as each end saw it.
    pub(super) groups: (Option<u16>, Option<u16>),
    /// The cipher suite, as each end saw it.
    pub(super) suites: (Option<u16>, Option<u16>),
    /// The protocol version.
    version: Option<ProtocolVersion>,
    /// Full, full after a HelloRetryRequest, or resumed.
    kind: Option<HandshakeKind>,
    /// Whether the server saw a client certificate (read by the
    /// client-certificate tests, which need the `api` feature).
    #[cfg(feature = "api")]
    client_cert: bool,
}

/// Move every record `from` wants to write into `to`, and let `to` process
/// them; an error is `to`'s.
pub(super) fn deliver(from: &mut Connection, to: &mut Connection) -> Result<bool, rustls::Error> {
    let mut wire = Vec::new();
    while from.wants_write() {
        if from.write_tls(&mut wire).is_err() {
            break;
        }
    }
    let mut rest = &wire[..];
    while !rest.is_empty() {
        if to.read_tls(&mut rest).is_err() {
            break;
        }
        to.process_new_packets()?;
    }
    Ok(!wire.is_empty())
}

/// One handshake in memory. A refusal names the end that refused and its
/// rustls error.
pub(super) fn handshake(
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
) -> Result<Agreed, (End, rustls::Error)> {
    let name = ServerName::try_from("127.0.0.1").map_err(|_| {
        (
            End::Client,
            rustls::Error::General("server name".to_string()),
        )
    })?;
    let mut client =
        Connection::Client(ClientConnection::new(client, name).map_err(|e| (End::Client, e))?);
    let mut server =
        Connection::Server(ServerConnection::new(server).map_err(|e| (End::Server, e))?);
    for _ in 0..16 {
        let sent = deliver(&mut client, &mut server).map_err(|e| (End::Server, e))?;
        let answered = deliver(&mut server, &mut client).map_err(|e| (End::Client, e))?;
        if !client.is_handshaking() && !server.is_handshaking() {
            let group = |c: &Connection| {
                c.negotiated_key_exchange_group()
                    .map(|g| u16::from(g.name()))
            };
            let suite = |c: &Connection| c.negotiated_cipher_suite().map(|s| u16::from(s.suite()));
            return Ok(Agreed {
                groups: (group(&server), group(&client)),
                suites: (suite(&server), suite(&client)),
                version: client.protocol_version(),
                kind: client.handshake_kind(),
                #[cfg(feature = "api")]
                client_cert: server.peer_certificates().is_some(),
            });
        }
        if !sent && !answered {
            return Err((
                End::Client,
                rustls::Error::General("the handshake stalled".to_string()),
            ));
        }
    }
    Err((
        End::Client,
        rustls::Error::General("no end after 16 rounds".to_string()),
    ))
}

/// Assert a handshake agreed the profile: TLS 1.3, ML-KEM-1024 and
/// TLS_AES_256_GCM_SHA384 at both ends.
fn assert_profile(agreed: &Agreed, what: &str) {
    assert_eq!(
        agreed.groups,
        (Some(MLKEM1024), Some(MLKEM1024)),
        "{what}: both ends agree group 0x0202, in {agreed:?}"
    );
    assert_eq!(
        agreed.suites,
        (Some(AES256), Some(AES256)),
        "{what}: both ends agree suite 0x1302, in {agreed:?}"
    );
    assert_eq!(
        agreed.version,
        Some(ProtocolVersion::TLSv1_3),
        "{what}: TLS 1.3, in {agreed:?}"
    );
}

/// Assert `result` is a refusal by `end` whose cnsa2 reason names `needle`.
fn assert_refused(
    result: Result<Agreed, (End, rustls::Error)>,
    end: End,
    needle: &str,
    what: &str,
) {
    assert!(
        result.is_err(),
        "{what}: must be refused, but agreed {:?}",
        result.as_ref().ok()
    );
    if let Err((by, error)) = result {
        assert_eq!(by, end, "{what}: refused by the wrong end: {error}");
        let reason = super::refusal_reason(TlsProfile::Cnsa2, &error);
        assert!(
            reason.is_some_and(|r| r.contains(needle)),
            "{what}: the reason for {error:?} must name {needle:?}, got {reason:?}"
        );
    }
}

// ---- The ClientHello on the wire ----

/// A parsed ClientHello: the cipher suites it lists, and its extensions as
/// `(type, body)`.
type ClientHelloParts = (Vec<u16>, Vec<(u16, Vec<u8>)>);

/// The first ClientHello a client on `config` sends.
fn client_hello(config: Arc<ClientConfig>) -> Result<ClientHelloParts, TestError> {
    let name = ServerName::try_from("127.0.0.1")?;
    let mut conn = ClientConnection::new(config, name)?;
    let mut wire = Vec::new();
    conn.write_tls(&mut wire)?;
    parse_client_hello(&wire)
}

/// Parse one ClientHello record.
fn parse_client_hello(wire: &[u8]) -> Result<ClientHelloParts, TestError> {
    let take = |at: &mut usize, n: usize| -> Result<Vec<u8>, TestError> {
        let end = at.checked_add(n).ok_or("overflow")?;
        let bytes = wire.get(*at..end).ok_or("short ClientHello")?.to_vec();
        *at = end;
        Ok(bytes)
    };
    let u16_at = |b: &[u8]| -> Result<usize, TestError> {
        Ok(usize::from(u16::from_be_bytes([
            *b.first().ok_or("short")?,
            *b.get(1).ok_or("short")?,
        ])))
    };
    // Record header (5), handshake header (4), version (2), random (32).
    let mut at = 5 + 4 + 2 + 32;
    let sid = take(&mut at, 1)?;
    take(&mut at, usize::from(*sid.first().ok_or("short")?))?;
    let suites_len = u16_at(&take(&mut at, 2)?)?;
    let suites = take(&mut at, suites_len)?
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    let comp = take(&mut at, 1)?;
    take(&mut at, usize::from(*comp.first().ok_or("short")?))?;
    let ext_len = u16_at(&take(&mut at, 2)?)?;
    let end = at + ext_len;
    let mut exts = Vec::new();
    while at < end {
        let ty = u16_at(&take(&mut at, 2)?)?;
        let len = u16_at(&take(&mut at, 2)?)?;
        let body = take(&mut at, len)?;
        exts.push((u16::try_from(ty)?, body));
    }
    Ok((suites, exts))
}

/// The body of extension `ty`, if the hello carries it.
fn ext(exts: &[(u16, Vec<u8>)], ty: u16) -> Option<&[u8]> {
    exts.iter()
        .find(|(t, _)| *t == ty)
        .map(|(_, b)| b.as_slice())
}

/// A list of 16-bit values after a length prefix of `prefix` bytes.
fn u16_list(body: &[u8], prefix: usize) -> Vec<u16> {
    body.get(prefix..)
        .unwrap_or_default()
        .chunks(2)
        .filter(|c| c.len() == 2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

/// The groups of the key shares in a key_share extension body, in order.
fn key_share_groups(body: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    let mut at = 2;
    while at + 4 <= body.len() {
        let group = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        out.push(group);
        at += 4 + len;
    }
    out
}

/// A client verifier that records the handshake signature schemes the
/// server used, and otherwise verifies as `inner` does.
#[derive(Debug)]
struct Recording {
    /// The verifier that decides.
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    /// Every CertificateVerify scheme seen.
    seen: Mutex<Vec<SignatureScheme>>,
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.push(dss.scheme);
        }
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A profile client that records the server's signature schemes.
fn recording_client(pki: &Pki) -> Result<(Arc<ClientConfig>, Arc<Recording>), TestError> {
    let provider = super::provider_for(TlsProfile::Cnsa2);
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(pki.roots()?),
        Arc::clone(&provider),
    )
    .build()?;
    let recording = Arc::new(Recording {
        inner,
        seen: Mutex::new(Vec::new()),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&recording) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    Ok((Arc::new(config), recording))
}

/// The error text of a cnsa2 listener built from `pki`.
fn start_refusal(pki: &Pki) -> String {
    match sipnab_server(TlsProfile::Cnsa2, pki) {
        Ok(_) => "started".to_string(),
        Err(e) => format!("{e:#}"),
    }
}

// =====================================================================
// Success
// =====================================================================

/// S1. The profile's provider offers ML-KEM-1024 and nothing else.
#[test]
fn s_the_profile_offers_only_mlkem1024() {
    let groups: Vec<u16> = super::provider_for(TlsProfile::Cnsa2)
        .kx_groups
        .iter()
        .map(|g| u16::from(g.name()))
        .collect();
    assert_eq!(groups, vec![MLKEM1024], "cnsa2 groups");
}

/// S2. The profile's provider has TLS_AES_256_GCM_SHA384 and nothing else.
#[test]
fn s_the_profile_has_only_aes256_gcm_sha384() {
    let suites: Vec<u16> = super::provider_for(TlsProfile::Cnsa2)
        .cipher_suites
        .iter()
        .map(|s| u16::from(s.suite()))
        .collect();
    assert_eq!(suites, vec![AES256], "cnsa2 cipher suites");
}

/// S3. The profile verifies ML-DSA-87 signatures and nothing else.
#[test]
fn s_the_profile_verifies_only_mldsa87() {
    let schemes: Vec<u16> = super::provider_for(TlsProfile::Cnsa2)
        .signature_verification_algorithms
        .supported_schemes()
        .into_iter()
        .map(u16::from)
        .collect();
    assert_eq!(schemes, vec![MLDSA87], "cnsa2 verify schemes");
}

/// S4. sipnab's cnsa2 listener and sipnab's cnsa2 HTTPS client agree on
/// 0x0202 and 0x1302 over TLS 1.3.
#[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
#[test]
fn s_sipnab_to_sipnab_agrees_mlkem1024_and_aes256() -> Result<(), TestError> {
    let pki = good()?;
    let agreed = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        sipnab_client(TlsProfile::Cnsa2, &pki)?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "sipnab to sipnab");
    assert_eq!(
        agreed.kind,
        Some(HandshakeKind::Full),
        "no HelloRetryRequest: the client's first share is ML-KEM-1024"
    );
    Ok(())
}

/// S5. The server signs its CertificateVerify with ML-DSA-87.
#[test]
fn s_the_server_signs_with_mldsa87() -> Result<(), TestError> {
    let pki = good()?;
    let (client, recording) = recording_client(&pki)?;
    let agreed = handshake(sipnab_server(TlsProfile::Cnsa2, &pki)?, client)
        .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "recorded");
    let seen = recording.seen.lock().map_err(|e| e.to_string())?.clone();
    assert_eq!(
        seen,
        vec![SignatureScheme::ML_DSA_87],
        "one CertificateVerify, ML-DSA-87"
    );
    Ok(())
}

/// S6. A peer that offers exactly the profile is served.
#[test]
fn s_a_profile_peer_client_is_served() -> Result<(), TestError> {
    let pki = good()?;
    let agreed = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(cnsa_peer(), TLS13, &pki)?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "peer client");
    Ok(())
}

/// S7. sipnab's cnsa2 client is served by a peer server that offers exactly
/// the profile.
#[test]
fn s_the_client_meets_a_profile_peer_server() -> Result<(), TestError> {
    let pki = good()?;
    let agreed = handshake(
        peer_server(cnsa_peer(), TLS13, &pki)?,
        profile_client(TlsProfile::Cnsa2, &pki)?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "peer server");
    Ok(())
}

/// S8. With a required client certificate, an ML-DSA-87 client certificate
/// from the client CA completes the handshake.
#[cfg(feature = "api")]
#[test]
fn s_an_mldsa87_client_certificate_is_accepted() -> Result<(), TestError> {
    let pki = good()?;
    let agreed = handshake(
        sipnab_mtls_server(&pki)?,
        peer_client_with_cert(
            cnsa_peer(),
            &pki,
            pki.client_chain.clone(),
            pki.client_key(),
        )?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "mutual TLS");
    assert!(agreed.client_cert, "the server saw the client certificate");
    Ok(())
}

/// S9. A resumed session agrees ML-KEM-1024 again.
#[test]
fn s_a_resumed_session_agrees_mlkem1024() -> Result<(), TestError> {
    let pki = good()?;
    let server = sipnab_server(TlsProfile::Cnsa2, &pki)?;
    let client = profile_client(TlsProfile::Cnsa2, &pki)?;
    let first = handshake(Arc::clone(&server), Arc::clone(&client))
        .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&first, "first");
    // The ticket arrives after the handshake; a second connection on the
    // same client configuration resumes with it.
    let second = handshake(server, client).map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&second, "resumed");
    Ok(())
}

/// S10. The profile's key provider loads an ML-DSA-87 key.
#[test]
fn s_the_key_provider_loads_an_mldsa87_key() -> Result<(), TestError> {
    let pki = good()?;
    let key = super::provider_for(TlsProfile::Cnsa2)
        .key_provider
        .load_private_key(pki.server_key())?;
    assert!(
        key.choose_scheme(&[SignatureScheme::ML_DSA_87]).is_some(),
        "the loaded key signs ML-DSA-87"
    );
    Ok(())
}

/// S11. The own-chain check accepts an ML-DSA-87 leaf and CA.
#[test]
fn s_an_mldsa87_chain_passes_the_own_chain_check() -> Result<(), TestError> {
    let pki = good()?;
    super::check_own_chain(TlsProfile::Cnsa2, &pki.chain)?;
    Ok(())
}

/// S12. The own-chain check accepts a leaf on its own.
#[test]
fn s_an_mldsa87_leaf_alone_passes() -> Result<(), TestError> {
    let pki = good()?;
    super::check_own_chain(TlsProfile::Cnsa2, &pki.chain[..1])?;
    Ok(())
}

/// S13. The cnsa2 ClientHello lists ML-KEM-1024 as its only group.
#[test]
fn s_the_hello_lists_only_mlkem1024() -> Result<(), TestError> {
    let pki = good()?;
    let (_, exts) = client_hello(profile_client(TlsProfile::Cnsa2, &pki)?)?;
    let groups = u16_list(ext(&exts, 10).ok_or("supported_groups")?, 2);
    assert_eq!(groups, vec![MLKEM1024], "supported_groups");
    Ok(())
}

/// S14. The cnsa2 ClientHello's first key share is ML-KEM-1024 (1568
/// bytes) and it is the only one.
#[test]
fn s_the_hello_shares_only_an_mlkem1024_key() -> Result<(), TestError> {
    let pki = good()?;
    let (_, exts) = client_hello(profile_client(TlsProfile::Cnsa2, &pki)?)?;
    let body = ext(&exts, 51).ok_or("key_share")?;
    assert_eq!(key_share_groups(body), vec![MLKEM1024], "key shares");
    assert_eq!(
        body.len(),
        2 + 4 + 1568,
        "one ML-KEM-1024 encapsulation key"
    );
    Ok(())
}

/// S15. The cnsa2 ClientHello lists TLS_AES_256_GCM_SHA384 as its only
/// cipher suite.
#[test]
fn s_the_hello_lists_only_aes256() -> Result<(), TestError> {
    let pki = good()?;
    let (suites, _) = client_hello(profile_client(TlsProfile::Cnsa2, &pki)?)?;
    assert_eq!(suites, vec![AES256], "cipher suites");
    Ok(())
}

/// S16. The cnsa2 ClientHello offers ML-DSA-87 as its only signature
/// algorithm.
#[test]
fn s_the_hello_offers_only_mldsa87() -> Result<(), TestError> {
    let pki = good()?;
    let (_, exts) = client_hello(profile_client(TlsProfile::Cnsa2, &pki)?)?;
    let algs = u16_list(ext(&exts, 13).ok_or("signature_algorithms")?, 2);
    assert_eq!(algs, vec![MLDSA87], "signature_algorithms");
    Ok(())
}

/// S17. The cnsa2 ClientHello's supported_versions lists TLS 1.3 only.
#[test]
fn s_the_hello_offers_only_tls13() -> Result<(), TestError> {
    let pki = good()?;
    let (_, exts) = client_hello(profile_client(TlsProfile::Cnsa2, &pki)?)?;
    let versions = u16_list(ext(&exts, 43).ok_or("supported_versions")?, 1);
    assert_eq!(versions, vec![0x0304], "supported_versions");
    Ok(())
}

/// S18. `[tls] profile = "cnsa2"` parses, and is a known key.
#[test]
fn s_the_config_key_parses_cnsa2() -> Result<(), TestError> {
    let text = "[tls]\nprofile = \"cnsa2\"\n";
    let cfg: crate::config::Config = toml::from_str(text)?;
    assert_eq!(cfg.tls.profile, Some(TlsProfile::Cnsa2), "[tls] profile");
    assert!(
        crate::config::Config::unknown_keys(text)?.is_empty(),
        "[tls] profile is registered in KNOWN_KEYS"
    );
    Ok(())
}

/// S19. `--tls-profile cnsa2` parses, and the run's profile is cnsa2.
#[test]
fn s_the_flag_parses_cnsa2() -> Result<(), TestError> {
    use clap::Parser as _;
    let cli = crate::cli::Cli::try_parse_from(["sipnab", "--tls-profile", "cnsa2"])?;
    assert_eq!(
        cli.tls_profile(&crate::config::Config::default()),
        TlsProfile::Cnsa2,
        "the flag sets the profile"
    );
    Ok(())
}

/// S20. The flag replaces the config key, either way round.
#[test]
fn s_the_flag_replaces_the_key() -> Result<(), TestError> {
    use clap::Parser as _;
    let cnsa: crate::config::Config = toml::from_str("[tls]\nprofile = \"cnsa2\"\n")?;
    let hybrid: crate::config::Config = toml::from_str("[tls]\nprofile = \"hybrid\"\n")?;
    let flag_hybrid = crate::cli::Cli::try_parse_from(["sipnab", "--tls-profile", "hybrid"])?;
    let flag_cnsa = crate::cli::Cli::try_parse_from(["sipnab", "--tls-profile", "cnsa2"])?;
    let none = crate::cli::Cli::try_parse_from(["sipnab"])?;
    assert_eq!(
        flag_hybrid.tls_profile(&cnsa),
        TlsProfile::Hybrid,
        "flag over key"
    );
    assert_eq!(
        flag_cnsa.tls_profile(&hybrid),
        TlsProfile::Cnsa2,
        "flag over key"
    );
    assert_eq!(none.tls_profile(&cnsa), TlsProfile::Cnsa2, "the key alone");
    Ok(())
}

// =====================================================================
// Failure
// =====================================================================

/// F1. A classical peer (X25519 only) is refused, naming ML-KEM-1024.
#[test]
fn f_an_x25519_peer_is_refused() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            peer_provider(
                &[kx_group::X25519],
                &[cipher_suite::TLS13_AES_256_GCM_SHA384],
            ),
            TLS13,
            &pki,
        )?,
    );
    assert_refused(result, End::Server, "ML-KEM-1024", "X25519 peer");
    Ok(())
}

/// F2. A peer offering only X25519MLKEM768 (the hybrid default) is refused.
#[test]
fn f_an_x25519mlkem768_only_peer_is_refused() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            peer_provider(
                &[kx_group::X25519MLKEM768],
                &[cipher_suite::TLS13_AES_256_GCM_SHA384],
            ),
            TLS13,
            &pki,
        )?,
    );
    assert_refused(result, End::Server, "ML-KEM-1024", "X25519MLKEM768 peer");
    Ok(())
}

/// F3. A secp384r1-only peer is refused.
#[test]
fn f_a_secp384r1_peer_is_refused() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            peer_provider(
                &[kx_group::SECP384R1],
                &[cipher_suite::TLS13_AES_256_GCM_SHA384],
            ),
            TLS13,
            &pki,
        )?,
    );
    assert_refused(result, End::Server, "ML-KEM-1024", "secp384r1 peer");
    Ok(())
}

/// F4. An ML-KEM-768-only peer is refused: 1024 is the profile's.
#[test]
fn f_an_mlkem768_peer_is_refused() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            peer_provider(
                &[kx_group::MLKEM768],
                &[cipher_suite::TLS13_AES_256_GCM_SHA384],
            ),
            TLS13,
            &pki,
        )?,
    );
    assert_refused(result, End::Server, "ML-KEM-1024", "ML-KEM-768 peer");
    Ok(())
}

/// F5. A peer offering only TLS_AES_128_GCM_SHA256 is refused, naming the
/// profile's suite.
#[test]
fn f_an_aes128_peer_is_refused() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            peer_provider(
                &[kx_group::MLKEM1024],
                &[cipher_suite::TLS13_AES_128_GCM_SHA256],
            ),
            TLS13,
            &pki,
        )?,
    );
    assert_refused(
        result,
        End::Server,
        "TLS_AES_256_GCM_SHA384",
        "AES-128 peer",
    );
    Ok(())
}

/// F6. A peer offering only ChaCha20-Poly1305 is refused.
#[test]
fn f_a_chacha20_peer_is_refused() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            peer_provider(
                &[kx_group::MLKEM1024],
                &[cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
            ),
            TLS13,
            &pki,
        )?,
    );
    assert_refused(
        result,
        End::Server,
        "TLS_AES_256_GCM_SHA384",
        "ChaCha20 peer",
    );
    Ok(())
}

/// F7. A TLS 1.2 peer client is refused, naming TLS 1.3.
#[test]
fn f_a_tls12_peer_client_is_refused() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            TLS12,
            &pki,
        )?,
    );
    assert_refused(result, End::Server, "TLS 1.3", "TLS 1.2 client");
    Ok(())
}

/// F8. sipnab's cnsa2 client refuses a TLS 1.2-only server.
#[test]
fn f_the_client_refuses_a_tls12_server() -> Result<(), TestError> {
    let pki = pki(
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )?;
    let result = handshake(
        peer_server(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            TLS12,
            &pki,
        )?,
        profile_client(TlsProfile::Cnsa2, &pki)?,
    );
    assert_refused(result, End::Server, "TLS 1.3", "TLS 1.2 server");
    Ok(())
}

/// F9. sipnab's cnsa2 client and a hybrid-default server do not agree: the
/// server has no ML-KEM-1024.
#[test]
fn f_the_client_and_a_hybrid_server_do_not_agree() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Hybrid, &pki)?,
        profile_client(TlsProfile::Cnsa2, &pki)?,
    );
    assert_refused(result, End::Server, "ML-KEM-1024", "hybrid server");
    Ok(())
}

/// F10. A hybrid-default sipnab client is refused by a cnsa2 listener.
#[test]
fn f_a_hybrid_client_is_refused_by_a_cnsa2_listener() -> Result<(), TestError> {
    let pki = good()?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        profile_client(TlsProfile::Hybrid, &pki)?,
    );
    assert_refused(result, End::Server, "ML-KEM-1024", "hybrid client");
    Ok(())
}

/// F11. A cnsa2 listener with an ECDSA certificate refuses to start.
#[test]
fn f_an_ecdsa_certificate_does_not_start() -> Result<(), TestError> {
    let pki = pki(
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ECDSA_P384_SHA384,
    )?;
    let err = start_refusal(&pki);
    assert!(err.contains("--test-tls-cert"), "names the setting: {err}");
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    assert!(err.contains("ECDSA"), "names what it found: {err}");
    Ok(())
}

/// F12. A cnsa2 listener with an RSA certificate refuses to start.
#[test]
fn f_an_rsa_certificate_does_not_start() -> Result<(), TestError> {
    let pki = pki(&rcgen::PKCS_RSA_SHA256, &rcgen::PKCS_RSA_SHA256)?;
    let err = start_refusal(&pki);
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    assert!(err.contains("RSA"), "names what it found: {err}");
    Ok(())
}

/// F13. A cnsa2 listener with an Ed25519 certificate refuses to start.
#[test]
fn f_an_ed25519_certificate_does_not_start() -> Result<(), TestError> {
    let pki = pki(&rcgen::PKCS_ED25519, &rcgen::PKCS_ED25519)?;
    let err = start_refusal(&pki);
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    assert!(err.contains("Ed25519"), "names what it found: {err}");
    Ok(())
}

/// F14. A cnsa2 listener with an ML-DSA-65 certificate refuses to start.
#[test]
fn f_an_mldsa65_certificate_does_not_start() -> Result<(), TestError> {
    let pki = pki(&rcgen::PKCS_ML_DSA_65, &rcgen::PKCS_ML_DSA_65)?;
    let err = start_refusal(&pki);
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    assert!(err.contains("ML-DSA-65"), "names what it found: {err}");
    Ok(())
}

/// F15. A cnsa2 listener with an ML-DSA-44 certificate refuses to start.
#[test]
fn f_an_mldsa44_certificate_does_not_start() -> Result<(), TestError> {
    let pki = pki(&rcgen::PKCS_ML_DSA_44, &rcgen::PKCS_ML_DSA_44)?;
    let err = start_refusal(&pki);
    assert!(err.contains("ML-DSA-44"), "names what it found: {err}");
    Ok(())
}

/// F16. A mixed chain, an ML-DSA-87 leaf signed by an ECDSA CA, refuses to
/// start: the leaf's signature is ECDSA.
#[test]
fn f_an_mldsa87_leaf_under_an_ecdsa_ca_does_not_start() -> Result<(), TestError> {
    let pki = pki(&rcgen::PKCS_ECDSA_P384_SHA384, mldsa87())?;
    let err = start_refusal(&pki);
    assert!(err.contains("signed with"), "names the signature: {err}");
    assert!(err.contains("ECDSA"), "names what signed it: {err}");
    Ok(())
}

/// F17. A mixed chain, an ECDSA leaf signed by an ML-DSA-87 CA, refuses to
/// start: the leaf's key is ECDSA.
#[test]
fn f_an_ecdsa_leaf_under_an_mldsa87_ca_does_not_start() -> Result<(), TestError> {
    let pki = pki(mldsa87(), &rcgen::PKCS_ECDSA_P256_SHA256)?;
    let err = start_refusal(&pki);
    assert!(err.contains("public key"), "names the key: {err}");
    assert!(err.contains("ECDSA"), "names what it found: {err}");
    Ok(())
}

/// F18. A server key that is not the profile's is refused by name, though
/// the certificate is ML-DSA-87.
#[test]
fn f_an_ecdsa_key_with_an_mldsa87_certificate_does_not_start() -> Result<(), TestError> {
    let pki = good()?;
    let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    std::fs::write(&pki.key, other.serialize_pem())?;
    let err = start_refusal(&pki);
    assert!(
        err.contains("--test-tls-key"),
        "names the key setting: {err}"
    );
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    Ok(())
}

/// F19. sipnab's cnsa2 client refuses a peer server whose certificate is
/// ECDSA: the server has no ML-DSA-87 signature to make.
#[test]
fn f_the_client_refuses_an_ecdsa_server() -> Result<(), TestError> {
    let pki = pki(
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ECDSA_P384_SHA384,
    )?;
    let result = handshake(
        peer_server(cnsa_peer(), TLS13, &pki)?,
        profile_client(TlsProfile::Cnsa2, &pki)?,
    );
    assert_refused(result, End::Server, "ML-DSA-87", "ECDSA server");
    Ok(())
}

/// F20. sipnab's cnsa2 client refuses a peer server whose certificate is
/// ML-DSA-65.
#[test]
fn f_the_client_refuses_an_mldsa65_server() -> Result<(), TestError> {
    let pki = pki(&rcgen::PKCS_ML_DSA_65, &rcgen::PKCS_ML_DSA_65)?;
    let result = handshake(
        peer_server(cnsa_peer(), TLS13, &pki)?,
        profile_client(TlsProfile::Cnsa2, &pki)?,
    );
    assert_refused(result, End::Server, "ML-DSA-87", "ML-DSA-65 server");
    Ok(())
}

/// F21. sipnab's cnsa2 client refuses a mixed chain: an ML-DSA-87 leaf
/// signed by an ECDSA CA the client trusts.
#[test]
fn f_the_client_refuses_a_mixed_chain() -> Result<(), TestError> {
    let pki = pki(&rcgen::PKCS_ECDSA_P384_SHA384, mldsa87())?;
    let result = handshake(
        peer_server(cnsa_peer(), TLS13, &pki)?,
        profile_client(TlsProfile::Cnsa2, &pki)?,
    );
    assert_refused(result, End::Client, "ML-DSA-87", "mixed chain");
    Ok(())
}

/// F22. With a required client certificate, an ECDSA client certificate is
/// refused.
#[cfg(feature = "api")]
#[test]
fn f_an_ecdsa_client_certificate_is_refused() -> Result<(), TestError> {
    // One ML-DSA-87 CA issues both: only the client key's type differs.
    let pki = pki_with_client(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    assert_client_certificate_refused(&pki, "ECDSA client certificate")
}

/// The cnsa2 listener asks for ML-DSA-87 only, so a client whose key is
/// another type has no signature to make and sends no certificate, which a
/// required client certificate refuses; the hybrid listener accepts the
/// same client, so the refusal is the profile's.
#[cfg(feature = "api")]
fn assert_client_certificate_refused(pki: &Pki, what: &str) -> Result<(), TestError> {
    let client =
        |provider| peer_client_with_cert(provider, pki, pki.client_chain.clone(), pki.client_key());
    let result = handshake(sipnab_mtls_server(pki)?, client(cnsa_peer())?);
    let (by, error) = result.err().ok_or(format!("{what} must be refused"))?;
    assert_eq!(by, End::Server, "{what}: the server refuses: {error}");
    assert_eq!(
        error,
        rustls::Error::NoCertificatesPresented,
        "{what}: the client had no ML-DSA-87 signature to offer"
    );
    let hybrid = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let control = handshake(
        sipnab_mtls_server_as(TlsProfile::Hybrid, pki)?,
        client(hybrid)?,
    )
    .map_err(|(end, e)| format!("{what} under hybrid: {end:?}: {e}"))?;
    assert!(
        control.client_cert,
        "{what}: hybrid takes the same certificate"
    );
    Ok(())
}

/// F23. With a required client certificate, an ML-DSA-65 client
/// certificate is refused.
#[cfg(feature = "api")]
#[test]
fn f_an_mldsa65_client_certificate_is_refused() -> Result<(), TestError> {
    let pki = pki_with_client(&rcgen::PKCS_ML_DSA_65)?;
    assert_client_certificate_refused(&pki, "ML-DSA-65 client certificate")
}

/// An ML-DSA-87 CA and server, and a client certificate from the same CA
/// keyed with `alg`.
#[cfg(feature = "api")]
fn pki_with_client(alg: &'static rcgen::SignatureAlgorithm) -> Result<Pki, TestError> {
    pki3(mldsa87(), mldsa87(), alg)
}

/// F24. The profile's key provider refuses an ECDSA key, naming ML-DSA-87.
#[test]
fn f_the_key_provider_refuses_an_ecdsa_key() -> Result<(), TestError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let err = super::provider_for(TlsProfile::Cnsa2)
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .err()
        .ok_or("an ECDSA key must be refused")?
        .to_string();
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    Ok(())
}

/// F25. The profile's key provider refuses an ML-DSA-65 key.
#[test]
fn f_the_key_provider_refuses_an_mldsa65_key() -> Result<(), TestError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let err = super::provider_for(TlsProfile::Cnsa2)
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .err()
        .ok_or("an ML-DSA-65 key must be refused")?
        .to_string();
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    assert!(err.contains("ML-DSA-65"), "names what it found: {err}");
    Ok(())
}

/// F26. `[tls] profile` and `--tls-profile` refuse a name they do not know.
#[test]
fn f_an_unknown_profile_name_is_refused() {
    use clap::Parser as _;
    let file: Result<crate::config::Config, _> = toml::from_str("[tls]\nprofile = \"cnsa3\"\n");
    assert!(file.is_err(), "[tls] profile = cnsa3 must not parse");
    let flag = crate::cli::Cli::try_parse_from(["sipnab", "--tls-profile", "CNSA2"]);
    assert!(
        flag.is_err(),
        "--tls-profile is case-sensitive, as the key is"
    );
    let empty = crate::cli::Cli::try_parse_from(["sipnab", "--tls-profile", ""]);
    assert!(empty.is_err(), "--tls-profile '' must not parse");
}

// =====================================================================
// Edge
// =====================================================================

/// E1. The hybrid default's groups: the two with ML-KEM, then the classical.
#[test]
fn e_the_hybrid_groups_are_the_named_ones() {
    let groups: Vec<NamedGroup> = super::provider_for(TlsProfile::Hybrid)
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        groups,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ],
        "hybrid groups"
    );
}

/// E2. The hybrid default's cipher suites are aws-lc-rs's defaults.
#[test]
fn e_the_hybrid_suites_are_unchanged() {
    let want: Vec<CipherSuite> = rustls::crypto::aws_lc_rs::default_provider()
        .cipher_suites
        .iter()
        .map(|s| s.suite())
        .collect();
    let got: Vec<CipherSuite> = super::provider_for(TlsProfile::Hybrid)
        .cipher_suites
        .iter()
        .map(|s| s.suite())
        .collect();
    assert_eq!(got, want, "hybrid suites");
    assert!(got.len() > 3, "hybrid keeps TLS 1.2 suites: {got:?}");
}

/// E3. The hybrid default verifies every algorithm aws-lc-rs does.
#[test]
fn e_the_hybrid_verify_schemes_are_unchanged() {
    let want = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .supported_schemes();
    let got = super::provider_for(TlsProfile::Hybrid)
        .signature_verification_algorithms
        .supported_schemes();
    assert_eq!(got, want, "hybrid verify schemes");
}

/// E4. With no profile installed, the run's provider is the hybrid one.
#[test]
fn e_no_install_means_hybrid() {
    // No lib test installs cnsa2 (see `e_install_is_once`), so the run's
    // profile here is the default.
    assert_eq!(super::active_rules(), TlsProfile::Hybrid.into(), "default");
    let groups: Vec<NamedGroup> = super::provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        groups.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "provider() is hybrid"
    );
}

/// E5. Installing the same profile twice is allowed; a different one is
/// refused and the first stays.
#[test]
fn e_install_is_once() {
    assert!(
        super::install_rules(TlsProfile::Hybrid.into()).is_ok(),
        "first"
    );
    assert!(
        super::install_rules(TlsProfile::Hybrid.into()).is_ok(),
        "same again"
    );
    let err = super::install_rules(TlsProfile::Cnsa2.into())
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        err.contains("already hybrid"),
        "a change is refused: {err:?}"
    );
    assert_eq!(
        super::active_rules(),
        TlsProfile::Hybrid.into(),
        "the first stays"
    );
}

/// E6. Under hybrid, nothing is a profile refusal.
#[test]
fn e_hybrid_has_no_refusal_reasons() {
    let e = rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon);
    assert_eq!(
        super::refusal_reason(TlsProfile::Hybrid, &e),
        None,
        "hybrid names no profile requirement"
    );
}

/// E7. Under cnsa2, an error that is not about the profile has no reason.
#[test]
fn e_an_unrelated_error_has_no_reason() {
    // Each case carries a fixed label for the assertion message, so no
    // error value is formatted into it.
    for (label, e) in [
        ("DecryptError", rustls::Error::DecryptError),
        (
            "InvalidCertificate(Expired)",
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
        ),
        (
            "NoCertificatesPresented",
            rustls::Error::NoCertificatesPresented,
        ),
    ] {
        assert_eq!(
            super::refusal_reason(TlsProfile::Cnsa2, &e),
            None,
            "{label} is not a profile refusal"
        );
    }
}

/// E8. A hybrid listener still starts with an ECDSA certificate.
#[test]
fn e_a_hybrid_listener_takes_ecdsa() -> Result<(), TestError> {
    let pki = pki(
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )?;
    sipnab_server(TlsProfile::Hybrid, &pki)?;
    Ok(())
}

/// E9. A hybrid listener also starts with an ML-DSA-87 certificate, and a
/// hybrid client agrees X25519MLKEM768 with it.
#[test]
fn e_a_hybrid_listener_takes_mldsa87() -> Result<(), TestError> {
    let pki = good()?;
    let agreed = handshake(
        sipnab_server(TlsProfile::Hybrid, &pki)?,
        profile_client(TlsProfile::Hybrid, &pki)?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_eq!(
        agreed.groups.0,
        Some(u16::from(NamedGroup::X25519MLKEM768)),
        "hybrid keeps its group: {agreed:?}"
    );
    Ok(())
}

/// E10. The hybrid ClientHello: X25519MLKEM768 first, SecP256r1MLKEM768
/// second, then the classical groups; TLS 1.3 and 1.2.
#[test]
fn e_the_hybrid_hello_names_its_groups_and_versions() -> Result<(), TestError> {
    let pki = good()?;
    let (_, exts) = client_hello(profile_client(TlsProfile::Hybrid, &pki)?)?;
    let groups = u16_list(ext(&exts, 10).ok_or("supported_groups")?, 2);
    assert_eq!(
        groups,
        vec![0x11ec, 0x11eb, 0x001d, 0x0017, 0x0018],
        "hybrid supported_groups"
    );
    let versions = u16_list(ext(&exts, 43).ok_or("supported_versions")?, 1);
    assert_eq!(versions, vec![0x0304, 0x0303], "hybrid versions");
    Ok(())
}

/// E11. A peer that lists X25519 first and ML-KEM-1024 second gets
/// ML-KEM-1024 after a HelloRetryRequest.
#[test]
fn e_a_peer_listing_mlkem1024_second_is_retried_onto_it() -> Result<(), TestError> {
    let pki = good()?;
    let agreed = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            peer_provider(
                &[kx_group::X25519, kx_group::MLKEM1024],
                &[cipher_suite::TLS13_AES_256_GCM_SHA384],
            ),
            TLS13,
            &pki,
        )?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "retried");
    assert_eq!(
        agreed.kind,
        Some(HandshakeKind::FullWithHelloRetryRequest),
        "one retry"
    );
    Ok(())
}

/// E12. A peer that lists AES-128 before AES-256 gets AES-256.
#[test]
fn e_a_peer_listing_aes128_first_gets_aes256() -> Result<(), TestError> {
    let pki = good()?;
    let agreed = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(
            peer_provider(
                &[kx_group::MLKEM1024],
                &[
                    cipher_suite::TLS13_AES_128_GCM_SHA256,
                    cipher_suite::TLS13_AES_256_GCM_SHA384,
                ],
            ),
            TLS13,
            &pki,
        )?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "AES-128 first");
    Ok(())
}

/// E13. A peer offering TLS 1.3 and 1.2 gets TLS 1.3.
#[test]
fn e_a_peer_offering_both_versions_gets_tls13() -> Result<(), TestError> {
    let pki = good()?;
    let provider = Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::MLKEM1024, kx_group::X25519],
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let agreed = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(provider, BOTH, &pki)?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "both versions");
    Ok(())
}

/// E14. A peer offering every group and suite aws-lc-rs has, ML-KEM-1024
/// last among the groups, is served with the profile's.
#[test]
fn e_a_peer_offering_everything_is_served_the_profile() -> Result<(), TestError> {
    let pki = good()?;
    let provider = Arc::new(CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::MLKEM768,
            kx_group::MLKEM1024,
        ],
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let agreed = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(provider, BOTH, &pki)?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "many algorithms");
    Ok(())
}

/// E15. The own-chain check refuses an empty chain.
#[test]
fn e_an_empty_chain_is_refused() {
    let err = super::check_own_chain(TlsProfile::Cnsa2, &[])
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("no certificate"), "empty chain: {err:?}");
}

/// E16. The own-chain check refuses bytes that are not a certificate.
#[test]
fn e_a_chain_that_is_not_der_is_refused() {
    let junk = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01]);
    let err = super::check_own_chain(TlsProfile::Cnsa2, &[junk])
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("cannot be parsed"), "junk: {err:?}");
}

/// E17. Under hybrid the own-chain check accepts anything, as before.
#[test]
fn e_hybrid_checks_no_chain() -> Result<(), TestError> {
    let pki = pki(&rcgen::PKCS_RSA_SHA256, &rcgen::PKCS_ECDSA_P256_SHA256)?;
    super::check_own_chain(TlsProfile::Hybrid, &pki.chain)?;
    super::check_own_chain(TlsProfile::Hybrid, &[])?;
    Ok(())
}

/// E18. The profile names: `hybrid`, `approved` and `cnsa2`, in that order, the same
/// in the flag, the key and Display.
#[test]
fn e_the_profile_names() -> Result<(), TestError> {
    let names: Vec<&str> = TlsProfile::ALL.iter().map(|p| p.name()).collect();
    assert_eq!(
        names,
        vec!["hybrid", "approved", "cnsa2"],
        "names and order"
    );
    for p in TlsProfile::ALL {
        assert_eq!(p.to_string(), p.name(), "Display is the name");
        let text = format!("[tls]\nprofile = \"{}\"\n", p.name());
        let cfg: crate::config::Config = toml::from_str(&text)?;
        assert_eq!(cfg.tls.profile, Some(p), "the key takes {}", p.name());
    }
    assert_eq!(TlsProfile::default(), TlsProfile::Hybrid, "default");
    Ok(())
}

/// E19. With neither the flag nor the key, the run is hybrid.
#[test]
fn e_neither_flag_nor_key_is_hybrid() -> Result<(), TestError> {
    use clap::Parser as _;
    let cli = crate::cli::Cli::try_parse_from(["sipnab"])?;
    assert_eq!(
        cli.tls_profile(&crate::config::Config::default()),
        TlsProfile::Hybrid,
        "default"
    );
    assert_eq!(
        TlsProfile::effective(None, None),
        TlsProfile::Hybrid,
        "rule"
    );
    Ok(())
}

/// E20. The cnsa2 ClientHello carries no early_data, and its
/// psk_key_exchange_modes (on a resumption) is psk_dhe_ke only.
#[test]
fn e_the_hello_has_no_early_data_and_dhe_only_resumption() -> Result<(), TestError> {
    let pki = good()?;
    let server = sipnab_server(TlsProfile::Cnsa2, &pki)?;
    let client = profile_client(TlsProfile::Cnsa2, &pki)?;
    handshake(server, Arc::clone(&client)).map_err(|(end, e)| format!("{end:?}: {e}"))?;
    let (_, exts) = client_hello(client)?;
    assert!(ext(&exts, 42).is_none(), "no early_data extension");
    let modes = ext(&exts, 45).ok_or("a resuming hello lists psk_key_exchange_modes")?;
    assert_eq!(modes, &[1, 1], "psk_dhe_ke (1) only");
    let shares = key_share_groups(ext(&exts, 51).ok_or("key_share")?);
    assert_eq!(shares, vec![MLKEM1024], "resumption shares ML-KEM-1024");
    Ok(())
}

/// E21. A SEC1 EC key file is refused by the profile's key provider.
#[test]
fn e_a_sec1_key_is_refused() -> Result<(), TestError> {
    // Any bytes under the SEC1 label: the profile refuses the form itself.
    let err = super::provider_for(TlsProfile::Cnsa2)
        .key_provider
        .load_private_key(PrivateKeyDer::Sec1(vec![0x30, 0x00].into()))
        .err()
        .ok_or("a SEC1 key must be refused")?
        .to_string();
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    Ok(())
}

/// E22. A refusal reason is attached to an error's message through its
/// source chain, as a surface prints it.
#[test]
fn e_the_description_carries_the_reason() {
    let inner = rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon);
    let io = std::io::Error::new(std::io::ErrorKind::InvalidData, inner);
    let text = super::describe_for(TlsProfile::Cnsa2, &io);
    assert!(
        text.contains("ML-KEM-1024"),
        "cnsa2 adds the reason: {text}"
    );
    let plain = super::describe_for(TlsProfile::Hybrid, &io);
    assert_eq!(plain, io.to_string(), "hybrid adds nothing");
}

/// E23. The PEM files a listener is started from hold what the chain and
/// key fields hold, so the file-based and in-memory tests test one PKI.
#[test]
fn e_the_pki_files_match_the_chain() -> Result<(), TestError> {
    let pki = good()?;
    for p in [&pki.cert, &pki.key, &pki.ca_file] {
        assert!(Path::new(p).is_file(), "{} written", p.display());
    }
    assert!(pki.dir.path().is_dir(), "the directory is held");
    let read = super::pem_certificates(&pki.cert)?;
    assert_eq!(read, pki.chain, "the chain file is the chain");
    Ok(())
}

/// E24. The startup line names the versions each profile serves: TLS 1.2
/// and 1.3 under `hybrid`, TLS 1.3 alone under `cnsa2`.
#[cfg(any(feature = "api", feature = "metrics"))]
#[test]
fn e_the_startup_line_names_each_profiles_versions() {
    assert_eq!(
        super::served_versions(TlsProfile::Hybrid.into()),
        "TLS 1.2/1.3",
        "hybrid"
    );
    assert_eq!(
        super::served_versions(TlsProfile::Cnsa2.into()),
        "TLS 1.3, CNSA 2.0 profile",
        "cnsa2 serves TLS 1.3 only"
    );
}
