// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Server-side TLS material shared by the listeners that terminate TLS
//! themselves: the HEP listener (`--hep-listen-transport tls`), the REST API
//! (`--api-tls-cert` / `--api-tls-key`), MCP over HTTP (`--mcp-tls-cert` /
//! `--mcp-tls-key`) and the metrics endpoint (`--metrics-tls-cert` /
//! `--metrics-tls-key`).
//!
//! One reader for a PEM certificate chain, one for a private key (refusing a
//! world-readable one), and one builder for a `rustls` server configuration,
//! so the listeners cannot drift apart on what they accept. Each caller
//! names its own surface (`"HEP TLS"`, `"API TLS"`, `"MCP TLS"`,
//! `"metrics TLS"`) so an error says which flags to look at.
//!
//! The vCon forwarder (`--vcon-forward`) is the one TLS client here: it reads
//! a CA file or the host's bundle with the same readers, through
//! [`host_ca_bundle`] and [`pem_certificates`].
//!
//! Named `tls_files` rather than `tls` because `tls` is the Cargo feature for
//! capture-side decryption, which this has nothing to do with.

use anyhow::{Context, Result, ensure};

/// The crypto provider every TLS configuration sipnab builds is based on.
///
/// aws-lc-rs, with the key-exchange groups in [`HYBRID_KX_ORDER`]:
/// X25519MLKEM768 first, then X25519, secp256r1 and secp384r1. A sipnab
/// client offers the hybrid group first; a sipnab server takes the first
/// group in the client's list that it supports. The `post_quantum` tests
/// below hold the order.
///
/// Named explicitly rather than taken from the process default, which
/// `ClientConfig::builder()` panics on when no provider is installed. A capture
/// tool must not abort a run inside a builder.
///
/// The HEP sender is the one caller outside tests; every other surface
/// takes [`provider_for`] with the profile it was given.
#[cfg(any(feature = "hep", all(test, any(feature = "api", feature = "metrics"))))]
pub(crate) fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    provider_for(active_rules())
}

pub(crate) use crate::config::TlsProfile;

/// What every TLS client and listener of a run holds to: the profile, and
/// whether a key exchange without ML-KEM will do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TlsRules {
    /// `--tls-profile`, `[tls] profile`.
    pub profile: TlsProfile,
    /// `--allow-classical-tls` / `--no-classical-tls`, `[tls]
    /// allow_classical_tls`. `cnsa2` has no classical key exchange whatever
    /// this says.
    pub allow_classical: bool,
}

impl From<TlsProfile> for TlsRules {
    /// The profile as it is without the other setting.
    fn from(profile: TlsProfile) -> Self {
        Self {
            profile,
            allow_classical: true,
        }
    }
}

impl std::fmt::Display for TlsRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let classical = if self.allow_classical {
            ""
        } else {
            " without classical key exchange"
        };
        write!(f, "{}{classical}", self.profile)
    }
}

/// The rules [`install_rules`] set for this run.
static ACTIVE_RULES: std::sync::OnceLock<TlsRules> = std::sync::OnceLock::new();

/// Set this run's TLS rules, once, before any TLS configuration is built.
///
/// # Errors
///
/// Different rules were installed before.
pub(crate) fn install_rules(rules: TlsRules) -> Result<()> {
    let set = *ACTIVE_RULES.get_or_init(|| rules);
    ensure!(
        set == rules,
        "the TLS profile is already {set}; it cannot change to {rules} in a run"
    );
    Ok(())
}

/// This run's TLS rules: those [`install_rules`] set, else `hybrid`'s.
pub(crate) fn active_rules() -> TlsRules {
    ACTIVE_RULES
        .get()
        .copied()
        .unwrap_or_else(|| TlsProfile::default().into())
}

/// The TLS versions a listener under `rules` serves, as its startup line
/// names them: `hybrid` and `approved` keep rustls's TLS 1.2 and 1.3 while a
/// classical key exchange is allowed; without one, and under `cnsa2`, there
/// are TLS 1.3 suites only.
#[cfg(any(feature = "api", feature = "metrics"))]
pub(crate) fn served_versions(rules: TlsRules) -> &'static str {
    match (rules.profile, rules.allow_classical) {
        (TlsProfile::Hybrid, true) => "TLS 1.2/1.3",
        (TlsProfile::Hybrid, false) => "TLS 1.3, post-quantum key exchange only",
        (TlsProfile::Approved, true) => "TLS 1.2/1.3, approved profile",
        (TlsProfile::Approved, false) => {
            "TLS 1.3, approved profile, post-quantum key exchange only"
        }
        (TlsProfile::Cnsa2, _) => "TLS 1.3, CNSA 2.0 profile",
    }
}

/// The crypto provider of `rules`. The one place they become algorithms:
/// every client, listener and verifier is built from it.
pub(crate) fn provider_for(
    rules: impl Into<TlsRules>,
) -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    let rules = rules.into();
    std::sync::Arc::new(match (rules.profile, rules.allow_classical) {
        (TlsProfile::Hybrid, true) => hybrid_provider(),
        (TlsProfile::Hybrid, false) => post_quantum_only(hybrid_provider()),
        (TlsProfile::Approved, true) => approved_provider(),
        (TlsProfile::Approved, false) => post_quantum_only(approved_provider()),
        (TlsProfile::Cnsa2, _) => cnsa2::provider(),
    })
}

/// `base` with a key exchange that needs ML-KEM (FIPS 203) alone, in the
/// order of preference. The groups are defined for TLS 1.3 only; without a
/// TLS 1.2 suite, rustls neither offers nor accepts that version.
fn post_quantum_only(base: rustls::crypto::CryptoProvider) -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::kx_group;
    rustls::crypto::CryptoProvider {
        cipher_suites: base
            .cipher_suites
            .into_iter()
            .filter(|suite| suite.tls13().is_some())
            .collect(),
        kx_groups: vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768],
        ..base
    }
}

/// The key-exchange groups of the `hybrid` profile, in sipnab's order.
///
/// Named here, not taken from rustls's default list: rustls 0.23.48 moved
/// secp384r1 ahead of X25519 in that list (rustls PR 3491), which changed the
/// group a classical peer agreed with sipnab in a patch release.
pub(crate) const HYBRID_KX_ORDER: [rustls::NamedGroup; 4] = [
    rustls::NamedGroup::X25519MLKEM768,
    rustls::NamedGroup::X25519,
    rustls::NamedGroup::secp256r1,
    rustls::NamedGroup::secp384r1,
];

/// The `hybrid` profile's provider: aws-lc-rs's default provider, with its
/// own group objects put in [`HYBRID_KX_ORDER`].
///
/// When the default provider lacks a named group, the provider is kept as
/// rustls ships it, with every group it has, and the run logs an error naming
/// the missing group; no group is dropped. The test
/// `the_default_provider_has_every_named_group` fails on such a rustls.
fn hybrid_provider() -> rustls::crypto::CryptoProvider {
    let base = rustls::crypto::aws_lc_rs::default_provider();
    match ordered_kx_groups(&base.kx_groups, &HYBRID_KX_ORDER) {
        Ok(kx_groups) => rustls::crypto::CryptoProvider { kx_groups, ..base },
        Err(missing) => {
            tracing::error!(
                "the TLS provider has no {missing:?} key-exchange group; using its own \
                 group order instead of sipnab's"
            );
            base
        }
    }
}

/// The `approved` profile's provider: X25519MLKEM768, secp256r1 and
/// secp384r1 with AES-GCM.
///
/// Written out, so that a suite or group a later aws-lc-rs adds is not taken
/// before someone has looked for its standard.
fn approved_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
    rustls::crypto::CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..default_provider()
    }
}

/// The groups of `available` that `order` names, in `order`'s order.
///
/// # Errors
///
/// The first group of `order` that `available` lacks.
fn ordered_kx_groups(
    available: &[&'static dyn rustls::crypto::SupportedKxGroup],
    order: &[rustls::NamedGroup],
) -> std::result::Result<Vec<&'static dyn rustls::crypto::SupportedKxGroup>, rustls::NamedGroup> {
    order
        .iter()
        .map(|name| {
            available
                .iter()
                .find(|g| g.name() == *name)
                .copied()
                .ok_or(*name)
        })
        .collect()
}

/// The requirement of `rules` that the rustls error `e` failed, for the
/// refusal message; `None` when `e` is not a refusal by them.
pub(crate) fn refusal_reason(
    rules: impl Into<TlsRules>,
    e: &rustls::Error,
) -> Option<&'static str> {
    let rules = rules.into();
    if !rules.allow_classical
        && rules.profile != TlsProfile::Cnsa2
        && let Some(reason) = post_quantum_reason(e)
    {
        return Some(reason);
    }
    match rules.profile {
        TlsProfile::Hybrid => None,
        TlsProfile::Approved => approved_reason(e),
        TlsProfile::Cnsa2 => cnsa2::reason(e),
    }
}

/// The requirement of `--no-classical-tls` a rustls error `e` is the refusal
/// of, if any.
fn post_quantum_reason(e: &rustls::Error) -> Option<&'static str> {
    use rustls::{
        AlertDescription as Alert, Error, PeerIncompatible as Peer, PeerMisbehaved as Misbehaved,
    };
    match e {
        Error::PeerIncompatible(
            Peer::NoKxGroupsInCommon
            | Peer::KeyShareExtensionRequired
            | Peer::NamedGroupsExtensionRequired
            | Peer::SupportedVersionsExtensionRequired
            | Peer::Tls12NotOffered
            | Peer::Tls12NotOfferedOrEnabled
            | Peer::ServerTlsVersionIsDisabledByOurConfig
            | Peer::ServerDoesNotSupportTls12Or13,
        )
        | Error::PeerMisbehaved(Misbehaved::SelectedUnofferedKxGroup) => Some(
            "--no-classical-tls ([tls] allow_classical_tls = false) requires TLS 1.3 and a \
             post-quantum key exchange with ML-KEM (FIPS 203): X25519MLKEM768 \
             or SecP256r1MLKEM768",
        ),
        Error::AlertReceived(
            Alert::HandshakeFailure | Alert::ProtocolVersion | Alert::InsufficientSecurity,
        ) => Some(
            "the peer refused the handshake; --no-classical-tls ([tls] allow_classical_tls = \
             false) offers only TLS 1.3 and a post-quantum key exchange with ML-KEM (FIPS 203), \
             so the peer may have none",
        ),
        _ => None,
    }
}

/// The requirement of the `approved` profile a rustls error `e` is the
/// refusal of, if any.
fn approved_reason(e: &rustls::Error) -> Option<&'static str> {
    use rustls::{
        AlertDescription as Alert, Error, PeerIncompatible as Peer, PeerMisbehaved as Misbehaved,
    };
    match e {
        Error::PeerIncompatible(Peer::NoKxGroupsInCommon)
        | Error::PeerMisbehaved(Misbehaved::SelectedUnofferedKxGroup) => Some(
            "--tls-profile approved requires the key-exchange group X25519MLKEM768, secp256r1 \
             or secp384r1",
        ),
        Error::PeerIncompatible(Peer::NoCipherSuitesInCommon)
        | Error::PeerMisbehaved(Misbehaved::SelectedUnofferedCipherSuite) => {
            Some("--tls-profile approved requires a cipher suite with AES-GCM")
        }
        Error::AlertReceived(Alert::HandshakeFailure) => Some(
            "--tls-profile approved requires AES-GCM and one of X25519MLKEM768, secp256r1 and \
             secp384r1, and the peer refused the handshake",
        ),
        _ => None,
    }
}

/// The message for a TLS error `e` under `rules`: `e`, then the requirement
/// it failed when a rustls error in its source chain is a refusal by them
/// ([`refusal_reason`]).
pub(crate) fn describe_for(
    rules: impl Into<TlsRules>,
    e: &(dyn std::error::Error + 'static),
) -> String {
    match cnsa2::find_rustls(e).and_then(|r| refusal_reason(rules, r)) {
        Some(reason) => format!("{e}: {reason}"),
        None => e.to_string(),
    }
}

/// [`describe_for`] under this run's rules: what every TLS surface logs
/// or returns for a failed handshake.
pub(crate) fn describe(e: &(dyn std::error::Error + 'static)) -> String {
    describe_for(active_rules(), e)
}

/// `e` with the profile requirement it failed added to its message, for a
/// surface that carries an `std::io::Error` on; `e` itself when it is not a
/// profile refusal.
#[cfg(feature = "hep")]
pub(crate) fn explain_io(e: std::io::Error) -> std::io::Error {
    let text = describe(&e);
    if text == e.to_string() {
        e
    } else {
        std::io::Error::new(e.kind(), text)
    }
}

/// The rustls error behind `e`, if there is one.
#[cfg(any(feature = "vcon", feature = "api"))]
pub(crate) fn rustls_error_in<'a>(
    e: &'a (dyn std::error::Error + 'static),
) -> Option<&'a rustls::Error> {
    cnsa2::find_rustls(e)
}

/// Check that every certificate of a chain this run presents meets
/// `profile`.
///
/// # Errors
///
/// A certificate whose key or signature is not one the profile allows, or
/// which cannot be parsed.
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "metrics",
    feature = "vcon"
))]
pub(crate) fn check_own_chain(
    profile: TlsProfile,
    chain: &[rustls::pki_types::CertificateDer<'_>],
) -> Result<()> {
    match profile {
        TlsProfile::Hybrid | TlsProfile::Approved => Ok(()),
        TlsProfile::Cnsa2 => cnsa2::check_chain(chain),
    }
}

mod cnsa2;
#[cfg(any(feature = "vcon", feature = "api"))]
pub(crate) mod identity;
pub(crate) mod unapproved;

/// One DER TLV at the start of `input`: `(tag, contents, the rest)`; `None`
/// when it is truncated, uses a high tag number, or a length past four bytes.
pub(crate) fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(count)?;
        let len = digits.iter().try_fold(0usize, |len, &d| {
            len.checked_mul(256)?.checked_add(usize::from(d))
        })?;
        (len, rest)
    };
    let (contents, rest) = rest.split_at_checked(len)?;
    Some((tag, contents, rest))
}

/// The validity period of a DER certificate
/// ([RFC 5280 section 4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5)),
/// `notBefore` and `notAfter` in seconds since the Unix epoch.
///
/// # Errors
///
/// A certificate that is not DER X.509, or a time that does not parse.
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "metrics",
    feature = "vcon"
))]
pub(crate) fn certificate_validity(certificate: &[u8]) -> std::result::Result<(u64, u64), String> {
    const BAD: &str = "the certificate is not DER X.509";
    let (0x30, body, _) = der_tlv(certificate).ok_or(BAD)? else {
        return Err(BAD.into());
    };
    let (0x30, tbs, _) = der_tlv(body).ok_or(BAD)? else {
        return Err(BAD.into());
    };
    let mut rest = tbs;
    if rest.first() == Some(&0xA0) {
        rest = der_tlv(rest).ok_or(BAD)?.2;
    }
    // serialNumber, signature, issuer
    for _ in 0..3 {
        rest = der_tlv(rest).ok_or(BAD)?.2;
    }
    let (0x30, validity, _) = der_tlv(rest).ok_or(BAD)? else {
        return Err(BAD.into());
    };
    let (tag, first, after) = der_tlv(validity).ok_or(BAD)?;
    let (tag2, second, _) = der_tlv(after).ok_or(BAD)?;
    Ok((x509_time(tag, first)?, x509_time(tag2, second)?))
}

/// A `UTCTime` (tag 0x17, `YYMMDDHHMMSSZ`, years 1950 to 2049) or
/// `GeneralizedTime` (tag 0x18, `YYYYMMDDHHMMSSZ`) in seconds since the
/// Unix epoch (RFC 5280 sections 4.1.2.5.1 and 4.1.2.5.2).
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "metrics",
    feature = "vcon"
))]
fn x509_time(tag: u8, text: &[u8]) -> std::result::Result<u64, String> {
    let text = std::str::from_utf8(text).map_err(|_| "a certificate time is not ASCII")?;
    let full = match (tag, text.len()) {
        (0x17, 13) => {
            let year: u32 = text[..2].parse().map_err(|_| "a UTCTime year")?;
            format!("{}{text}", if year >= 50 { "19" } else { "20" })
        }
        (0x18, 15) => text.to_owned(),
        _ => return Err("a certificate time is neither UTCTime nor GeneralizedTime".into()),
    };
    let parsed = chrono::NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%SZ")
        .map_err(|e| format!("a certificate time does not parse: {e}"))?;
    u64::try_from(parsed.and_utc().timestamp())
        .map_err(|_| "a certificate time is before 1970".to_owned())
}

/// How long before a listener's certificate expires its start warns.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
const EXPIRY_NOTICE: chrono::Duration = chrono::Duration::days(14);

/// The warning a listener logs when it starts with a certificate that has
/// expired, is not valid yet, or expires within [`EXPIRY_NOTICE`]: clients
/// refuse it outside its validity period, and their message names neither
/// the file nor this host.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
fn expiry_notice(
    surface: &str,
    cert: &std::path::Path,
    validity: (u64, u64),
    now: chrono::DateTime<chrono::Utc>,
) -> Option<String> {
    let at = |secs: u64| {
        i64::try_from(secs)
            .ok()
            .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
    };
    let (from, until) = (at(validity.0)?, at(validity.1)?);
    let when = if now < from {
        format!("is not valid before {from}")
    } else if until < now {
        format!("expired at {until}")
    } else if until - now <= EXPIRY_NOTICE {
        format!("expires at {until}")
    } else {
        return None;
    };
    Some(format!(
        "{surface}: the certificate {} {when}, and clients refuse it outside its validity \
         period. Renew it and restart sipnab",
        cert.display()
    ))
}

/// CA bundles a host may keep, tried in order when no CA file is named
/// (`--hep-tls-ca`, `--vcon-forward-ca`).
///
/// Reading the host's own bundle rather than compiling Mozilla's list in has
/// two consequences worth stating: an operator who adds their collector's
/// issuer to the system store does not also have to name it here, and a host
/// whose bundle sipnab cannot find is told to pass a CA file rather than
/// silently trusting nothing.
#[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
const SYSTEM_CA_BUNDLES: &[&str] = &[
    // Debian, Ubuntu, Arch
    "/etc/ssl/certs/ca-certificates.crt",
    // RHEL, Fedora, CentOS
    "/etc/pki/tls/certs/ca-bundle.crt",
    // openSUSE
    "/etc/ssl/ca-bundle.pem",
    // Alpine, and the OpenSSL default on the BSDs
    "/etc/ssl/cert.pem",
    // Homebrew's OpenSSL on macOS
    "/opt/homebrew/etc/openssl@3/cert.pem",
];

/// The host's CA bundle: `$SSL_CERT_FILE` if it names a file, else the first
/// of [`SYSTEM_CA_BUNDLES`] that exists, else `None`.
///
/// Once [`pin_host_ca_bundle`] has run, the bundle it found is the answer: a
/// run that chroots pins it before the chroot, because inside the new root
/// the candidate paths normally do not exist.
#[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
pub(crate) fn host_ca_bundle() -> Option<std::path::PathBuf> {
    bundle_from(
        std::env::var_os("SSL_CERT_FILE"),
        PINNED_HOST_BUNDLE.get(),
        |p| p.is_file(),
    )
}

/// The bundle [`pin_host_ca_bundle`] found, once it has run.
#[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
static PINNED_HOST_BUNDLE: std::sync::OnceLock<Option<std::path::PathBuf>> =
    std::sync::OnceLock::new();

/// Find the host's CA bundle now and make it [`host_ca_bundle`]'s answer
/// for the rest of the process. Called before a chroot, while the host's
/// files are still visible; the bundle's bytes are read in the same advance
/// read as the secret files (`crate::secret_files`).
///
/// # Side effects
///
/// Reads `$SSL_CERT_FILE` and stats the candidate paths, once.
#[cfg(all(
    not(target_arch = "wasm32"),
    feature = "native",
    any(feature = "hep", feature = "vcon", feature = "g729", feature = "api")
))]
pub(crate) fn pin_host_ca_bundle() -> Option<std::path::PathBuf> {
    PINNED_HOST_BUNDLE
        .get_or_init(|| bundle_from(std::env::var_os("SSL_CERT_FILE"), None, |p| p.is_file()))
        .clone()
}

/// The bundle rule, its inputs passed in: `ssl_cert_file` is
/// `$SSL_CERT_FILE`, `pinned` the answer [`pin_host_ca_bundle`] recorded, and
/// `is_file` the existence test.
#[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
fn bundle_from(
    ssl_cert_file: Option<std::ffi::OsString>,
    pinned: Option<&Option<std::path::PathBuf>>,
    is_file: impl Fn(&std::path::Path) -> bool,
) -> Option<std::path::PathBuf> {
    if let Some(Some(found)) = pinned {
        return Some(found.clone());
    }
    ssl_cert_file
        .map(std::path::PathBuf::from)
        .filter(|p| is_file(p))
        .or_else(|| {
            SYSTEM_CA_BUNDLES
                .iter()
                .map(std::path::PathBuf::from)
                .find(|p| is_file(p))
        })
}

/// What a trust rule's refusals call its two settings and the certificate
/// the operator is told to name.
#[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
pub(crate) struct TrustNames<'a> {
    /// The setting whose CA file replaces the trust store (`--hep-tls-ca`).
    pub ca: &'a str,
    /// The setting whose CA file joins the host's bundle
    /// (`--hep-tls-extra-ca`).
    pub extra: &'a str,
    /// The certificate to name with [`Self::ca`]: "the collector's issuer".
    pub issuer: &'a str,
}

/// The roots a TLS client trusts, by one rule for every client that has a
/// replacing CA setting and an adding one.
///
/// * `ca` — the replacing CA file: the whole store.
/// * `extra` — the adding CA file: joined to `host_bundle`.
/// * `host_bundle` — the host's CA bundle, if it has one
///   ([`host_ca_bundle`]); a parameter so the rule can be driven with any
///   bundle, or none.
///
/// With neither file, the host's bundle. Individual certificates a host
/// bundle carries that rustls declines are skipped, because one unsupported
/// root in a 140-certificate bundle must not take the other 139 with it; a
/// bundle from which nothing at all loads is an error.
///
/// # Errors
///
/// Both files named; a named file that cannot be read, holds no
/// certificate, or holds one rustls refuses; or no host bundle where one is
/// needed, the message naming `names.ca` as the way out.
#[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
pub(crate) fn trust_roots(
    ca: Option<&std::path::Path>,
    extra: Option<&std::path::Path>,
    host_bundle: Option<&std::path::Path>,
    names: &TrustNames<'_>,
) -> Result<rustls::RootCertStore> {
    let TrustNames {
        ca: ca_name,
        extra: extra_name,
        issuer,
    } = names;
    ensure!(
        !(ca.is_some() && extra.is_some()),
        "{ca_name} and {extra_name} cannot both be used: {ca_name} \
         trusts only its file, {extra_name} trusts its file in addition \
         to the host's CA bundle"
    );
    let mut store = rustls::RootCertStore::empty();
    if let Some(path) = ca {
        // Named by the setting, so the refusal says which flag or key to fix.
        for cert in pem_certificates(path).map_err(|e| named_by(ca_name, &e))? {
            store
                .add(cert)
                .with_context(|| format!("{}: rustls rejected a certificate", path.display()))?;
        }
        return Ok(store);
    }
    let bundle = match (host_bundle, extra) {
        (Some(bundle), _) => bundle,
        (None, Some(_)) => anyhow::bail!(
            "no system CA bundle found for {extra_name} to add to; name \
             {issuer} with {ca_name} to trust only that file"
        ),
        (None, None) => {
            anyhow::bail!("no system CA bundle found; name {issuer} with {ca_name}")
        }
    };
    let mut added = 0usize;
    for cert in pem_certificates(bundle)? {
        if store.add(cert).is_ok() {
            added += 1;
        }
    }
    ensure!(
        added > 0,
        "{}: the system CA bundle yielded no usable certificate; name \
         {issuer} with {ca_name}",
        bundle.display()
    );
    if let Some(path) = extra {
        for cert in pem_certificates(path).map_err(|e| named_by(extra_name, &e))? {
            store
                .add(cert)
                .with_context(|| format!("{}: rustls rejected a certificate", path.display()))?;
        }
    }
    Ok(store)
}

/// A `rustls` server configuration presenting the chain in `cert` with the
/// key in `key`.
///
/// Protocol versions are rustls's safe defaults, TLS 1.2 and TLS 1.3; no
/// client certificate is asked for ([`server_config_with_clients`] asks for
/// one).
///
/// # Arguments
///
/// * `cert` — PEM certificate chain, the leaf first.
/// * `key` — PEM private key for the leaf; refused when world-readable.
/// * `surface` — the listener being configured (`"HEP TLS"`, `"API TLS"`),
///   named in every error.
/// * `settings` — the settings that name `cert` and `key`
///   (`("--hep-tls-cert", "--hep-tls-key")`), which name a file that cannot
///   be read ([`named_by`]).
/// * `alpn` — the application protocols to offer, in preference order; empty
///   for none.
///
/// # Errors
///
/// Either file is unreadable, the certificate file holds no certificate, the
/// key file holds no private key or is world-readable, or the key is not the
/// certificate's (rustls checks the pair).
///
/// # Side effects
///
/// Reads and stats both files.
// The REST API and MCP build theirs with `server_config_with_clients`, so
// only the HEP listener and the metrics endpoint call this.
#[cfg(any(feature = "hep", feature = "metrics"))]
pub(crate) fn server_config(
    cert: &std::path::Path,
    key: &std::path::Path,
    surface: &str,
    settings: (&str, &str),
    alpn: Vec<Vec<u8>>,
) -> Result<std::sync::Arc<rustls::ServerConfig>> {
    server_config_with_clients(cert, key, surface, settings, alpn, None)
}

/// A file error `e`, named by the `setting` that named the file:
/// `--mcp-tls-key: /etc/sipnab/mcp.key: Permission denied (os error 13)`.
///
/// The one rule for every TLS file a listener or client reads. The chain is
/// flattened into the message rather than kept as a context, because a
/// caller that prints an error with `{}` shows only its outermost context:
/// the MCP refusal of an unreadable key printed the bare path that way,
/// while the REST and metrics refusals, printed with `{:#}`, gave the
/// reason. Flattened here, every printer shows the setting, the path and
/// the operating system's reason.
pub(crate) fn named_by(setting: &str, e: &anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!("{setting}: {e:#}")
}

/// A rustls verifier of client certificates, as one listener uses it.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
pub(crate) type ClientVerifier = std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>;

/// [`server_config`], asking each client for a certificate that `clients`
/// verifies; `None` asks for none, as [`server_config`] does.
///
/// # Errors
///
/// As [`server_config`].
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
pub(crate) fn server_config_with_clients(
    cert: &std::path::Path,
    key: &std::path::Path,
    surface: &str,
    settings: (&str, &str),
    alpn: Vec<Vec<u8>>,
    clients: Option<ClientVerifier>,
) -> Result<std::sync::Arc<rustls::ServerConfig>> {
    server_config_for(active_rules(), cert, key, surface, settings, alpn, clients)
}

/// [`server_config_with_clients`] under `rules` rather than this run's.
///
/// The two files hold one certificate and its key, or two pairs for the same
/// names: one with an ML-DSA key (FIPS 204) and one with a classical key, in
/// any order, each certificate before those between it and its CA. A client
/// that checks ML-DSA gets the first, and any other client the classical one
/// ([`BothKinds`]).
///
/// Under `cnsa2` the chain and the key are checked against the profile
/// before the listener is built, so a listener whose certificate the
/// profile does not allow never starts.
///
/// # Errors
///
/// As [`server_config_with_clients`], and a certificate or key the profile
/// does not allow, named by its setting.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
pub(crate) fn server_config_for(
    rules: impl Into<TlsRules>,
    cert: &std::path::Path,
    key: &std::path::Path,
    surface: &str,
    settings: (&str, &str),
    alpn: Vec<Vec<u8>>,
    clients: Option<ClientVerifier>,
) -> Result<std::sync::Arc<rustls::ServerConfig>> {
    let rules = rules.into();
    let profile = rules.profile;
    let mut chain = pem_certificates(cert).map_err(|e| named_by(settings.0, &e))?;
    let mut keys = pem_private_keys(key, surface).map_err(|e| named_by(settings.1, &e))?;
    let provider = provider_for(rules);
    check_own_chain(profile, &chain)
        .map_err(|e| named_by(settings.0, &e.context(cert.display().to_string())))?;
    let both = if keys.len() > 1 {
        let both = BothKinds::of(
            std::mem::take(&mut chain),
            std::mem::take(&mut keys),
            &provider,
        )
        .map_err(|e| {
            named_by(
                settings.0,
                &e.context(format!("{} with {}", cert.display(), key.display())),
            )
        })?;
        tracing::info!(
            "{surface}: {} has a certificate with an ML-DSA key (FIPS 204), for clients that \
             check it, and a classical one for the others",
            cert.display()
        );
        Some(both)
    } else {
        None
    };
    // A date that does not parse is left to rustls, which reads the pair next.
    let leaves = match &both {
        Some(both) => both.leaves(),
        None => chain.first().into_iter().collect(),
    };
    for leaf in leaves {
        if let Ok(validity) = certificate_validity(leaf)
            && let Some(notice) = expiry_notice(surface, cert, validity, chrono::Utc::now())
        {
            tracing::warn!("{notice}");
        }
    }
    if profile == TlsProfile::Cnsa2
        && let Some(private) = keys.first()
    {
        // The profile's own key rule, named by the key's setting; under the
        // others rustls's pairing check below keeps its message. The
        // profile's refusal is a `General` error, whose Display adds
        // "unexpected error: "; it is expected, so its text goes out alone.
        provider
            .key_provider
            .load_private_key(private.clone_key())
            .map_err(|e| {
                let text = match e {
                    rustls::Error::General(text) => text,
                    other => other.to_string(),
                };
                named_by(settings.1, &anyhow::anyhow!("{}: {text}", key.display()))
            })?;
    }
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .with_context(|| format!("{surface} listener: no usable protocol versions"))?;
    let builder = match clients {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = match (both, keys.pop()) {
        (Some(both), _) => builder.with_cert_resolver(std::sync::Arc::new(both)),
        (None, Some(private)) => builder.with_single_cert(chain, private).with_context(|| {
            format!(
                "{surface} listener: {} does not go with {}",
                cert.display(),
                key.display()
            )
        })?,
        (None, None) => anyhow::bail!("{}: no private key in this file", key.display()),
    };
    config.alpn_protocols = alpn;
    Ok(std::sync::Arc::new(config))
}

/// The two certificates of a listener that has one of each kind.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
#[derive(Debug)]
struct BothKinds {
    /// The one with an ML-DSA key.
    ml_dsa: std::sync::Arc<rustls::sign::CertifiedKey>,
    /// The one with an RSA, ECDSA or Ed25519 key.
    classical: std::sync::Arc<rustls::sign::CertifiedKey>,
}

/// Whether `key` signs with ML-DSA and the client that offers `schemes`
/// checks what it signs.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
fn signs_ml_dsa(key: &dyn rustls::sign::SigningKey, schemes: &[rustls::SignatureScheme]) -> bool {
    use rustls::SignatureScheme as S;
    [S::ML_DSA_44, S::ML_DSA_65, S::ML_DSA_87]
        .iter()
        .any(|s| schemes.contains(s) && key.choose_scheme(&[*s]).is_some())
}

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
impl BothKinds {
    /// The two pairs in `certs` and `keys`: each key goes with the certificate
    /// that names it, and with those after it up to the next such one.
    ///
    /// # Errors
    ///
    /// Another number of keys than two, a key that is no certificate's, two
    /// keys of one kind, or a certificate before the first pair.
    fn of(
        mut certs: Vec<rustls::pki_types::CertificateDer<'static>>,
        keys: Vec<rustls::pki_types::PrivateKeyDer<'static>>,
        provider: &rustls::crypto::CryptoProvider,
    ) -> Result<Self> {
        use rustls::SignatureScheme as S;
        use rustls::sign::CertifiedKey;
        ensure!(
            keys.len() == 2,
            "there are {} private keys; a listener takes one, or two: one for ML-DSA (FIPS 204) \
             and a classical one",
            keys.len()
        );
        let mut found = Vec::with_capacity(keys.len());
        for key in keys {
            let key = provider.key_provider.load_private_key(key)?;
            let at = certs
                .iter()
                .position(|cert| {
                    CertifiedKey::new(vec![cert.clone()], std::sync::Arc::clone(&key))
                        .keys_match()
                        .is_ok()
                })
                .context("one of the two private keys is no certificate's in the file")?;
            found.push((at, key));
        }
        // From the last, so that each cut leaves the chain before it whole.
        found.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        let (mut ml_dsa, mut classical) = (None, None);
        for (at, key) in found {
            let is_ml_dsa = signs_ml_dsa(key.as_ref(), &[S::ML_DSA_44, S::ML_DSA_65, S::ML_DSA_87]);
            let slot = if is_ml_dsa {
                &mut ml_dsa
            } else {
                &mut classical
            };
            ensure!(
                slot.is_none(),
                "both private keys are {}; two are for one with ML-DSA (FIPS 204) and a \
                 classical one",
                if is_ml_dsa { "for ML-DSA" } else { "classical" }
            );
            *slot = Some(std::sync::Arc::new(CertifiedKey::new(
                certs.split_off(at),
                key,
            )));
        }
        ensure!(
            certs.is_empty(),
            "the file does not begin with the certificate of one of the two private keys"
        );
        let (Some(ml_dsa), Some(classical)) = (ml_dsa, classical) else {
            anyhow::bail!("the file does not have a certificate for each of the two private keys");
        };
        Ok(Self { ml_dsa, classical })
    }

    /// The certificate of each key.
    fn leaves(&self) -> Vec<&rustls::pki_types::CertificateDer<'static>> {
        [&self.ml_dsa, &self.classical]
            .into_iter()
            .filter_map(|pair| pair.cert.first())
            .collect()
    }
}

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
impl rustls::server::ResolvesServerCert for BothKinds {
    /// The ML-DSA pair for a client that checks its signature. That is over
    /// TLS 1.3 alone: TLS 1.2 has no suite for such a key. The hello names no
    /// versions here, so the suites tell which the client has.
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
        let tls13 = hello.cipher_suites().iter().any(|suite| {
            rustls::crypto::aws_lc_rs::ALL_CIPHER_SUITES
                .iter()
                .any(|known| known.suite() == *suite && known.tls13().is_some())
        });
        let pair = if tls13 && signs_ml_dsa(self.ml_dsa.key.as_ref(), hello.signature_schemes()) {
            &self.ml_dsa
        } else {
            &self.classical
        };
        Some(std::sync::Arc::clone(pair))
    }
}

/// The verifier a listener checks client certificates with, or `None` when
/// `mode` asks for none.
///
/// The CA file is the whole trust store for client certificates: the host's
/// CA bundle is never added, because a public CA issues certificates to
/// anyone and would admit any of them. rustls's `WebPkiClientVerifier` does
/// the checking: the chain to one of the file's CAs, each certificate's
/// validity period against the clock, and the `clientAuth` extended key usage
/// when the certificate lists any. Certificate revocation lists are not
/// consulted (see `docs/mtls.md`).
///
/// # Arguments
///
/// * `ca` — the client CA file: PEM, one or more CA certificates.
/// * `mode` — [`ClientAuthMode::Optional`] admits a client that sends no
///   certificate; [`ClientAuthMode::Required`] refuses its handshake.
/// * `surface` — the listener (`"API TLS"`, `"MCP TLS"`), named in errors.
///
/// # Errors
///
/// The file cannot be read or stat'd, any user may write to it, it holds no
/// certificate, rustls refuses a certificate in it, or the verifier cannot be
/// built from them.
///
/// # Side effects
///
/// Reads and stats `ca`.
///
/// [`ClientAuthMode::Optional`]: crate::config::ClientAuthMode::Optional
/// [`ClientAuthMode::Required`]: crate::config::ClientAuthMode::Required
#[cfg(feature = "api")]
pub(crate) fn client_verifier(
    ca: &std::path::Path,
    mode: crate::config::ClientAuthMode,
    surface: &str,
) -> Result<Option<ClientVerifier>> {
    client_verifier_for(active_rules(), ca, mode, surface)
}

/// [`client_verifier`] under `rules` rather than this run's: under
/// `cnsa2` it accepts only ML-DSA-87 client chains and handshake signatures.
///
/// # Errors
///
/// As [`client_verifier`].
#[cfg(feature = "api")]
pub(crate) fn client_verifier_for(
    rules: impl Into<TlsRules>,
    ca: &std::path::Path,
    mode: crate::config::ClientAuthMode,
    surface: &str,
) -> Result<Option<ClientVerifier>> {
    use crate::config::ClientAuthMode;
    if mode == ClientAuthMode::Off {
        return Ok(None);
    }
    // The mode as the read before the privilege drop found it, when this run
    // drops; see `crate::secret_files`. Readable by all is fine, a CA
    // certificate is public; writable by all is not, because whoever can
    // write the file chooses which clients get in.
    #[cfg(unix)]
    {
        let bits = crate::secret_files::mode(ca).with_context(|| format!("{}", ca.display()))?;
        ensure!(
            bits & 0o002 == 0,
            "{}: the {surface} client CA file is writable by every user (mode {:04o}); \
             chmod o-w it",
            ca.display(),
            bits & 0o7777
        );
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in pem_certificates(ca)? {
        roots
            .add(cert)
            .with_context(|| format!("{}: rustls rejected a certificate", ca.display()))?;
    }
    let builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
        std::sync::Arc::new(roots),
        provider_for(rules),
    );
    let builder = match mode {
        ClientAuthMode::Optional => builder.allow_unauthenticated(),
        ClientAuthMode::Off | ClientAuthMode::Required => builder,
    };
    let verifier = builder.build().with_context(|| {
        format!(
            "{surface} listener: cannot verify client certificates with {}",
            ca.display()
        )
    })?;
    Ok(Some(verifier))
}

/// Every `-----BEGIN <label>-----` block in a PEM file, as `(label, DER)`.
///
/// Written here rather than pulled in as a dependency because it is thirty
/// lines of base64 between two markers, and because the alternative that also
/// supplies the public trust roots — `webpki-roots` — is CDLA-Permissive-2.0,
/// which is not on `deny.toml`'s allow list. The HEP sender reads the host's
/// own CA bundle instead (`hep_tls_roots` in the HEP module).
///
/// # Arguments
///
/// * `pem` — the file's bytes.
///
/// # Errors
///
/// A block whose base64 body does not decode. A stray `BEGIN` with no `END` is
/// discarded rather than refused: a CA bundle routinely carries comments and
/// human-readable certificate dumps between its blocks.
pub(crate) fn pem_blocks(pem: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    use base64::Engine;
    let text = String::from_utf8_lossy(pem);
    let mut out = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            label = rest.strip_suffix("-----").map(str::to_string);
            body.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----END ") {
            let ending = rest.strip_suffix("-----").unwrap_or_default();
            if let Some(open) = label.take()
                && open == ending
            {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(body.as_bytes())
                    .with_context(|| format!("PEM block '{open}' is not valid base64"))?;
                out.push((open, der));
            }
            body.clear();
            continue;
        }
        if label.is_some() {
            body.push_str(line);
        }
    }
    Ok(out)
}

/// The certificates in a PEM file, in file order.
///
/// # Errors
///
/// The file cannot be read, a block does not decode, or it holds no
/// certificate at all. The last is deliberately an error rather than an empty
/// list: an empty chain and an empty trust store both "work" and then refuse
/// every peer, which reads as a broken far end rather than a typo in a path.
pub(crate) fn pem_certificates(
    path: &std::path::Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    // Read before the privilege drop when this run drops; see
    // `crate::secret_files`.
    certificates_in(path, crate::secret_files::read(path))
}

/// [`pem_certificates`] of `pem`, what reading `path` gave.
///
/// # Errors
///
/// As [`pem_certificates`].
fn certificates_in(
    path: &std::path::Path,
    pem: std::io::Result<Vec<u8>>,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let pem = pem.with_context(|| format!("{}", path.display()))?;
    let certs: Vec<_> = pem_blocks(&pem)
        .with_context(|| format!("{}", path.display()))?
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE" || label == "X509 CERTIFICATE")
        .map(|(_, der)| rustls::pki_types::CertificateDer::from(der))
        .collect();
    ensure!(
        !certs.is_empty(),
        "{}: no certificate in this file",
        path.display()
    );
    Ok(certs)
}

/// The private keys in a PEM file, at least one, refusing a file every user
/// can read.
///
/// A key file the world can read is not a private key, and a tool that loads
/// it anyway lets the operator believe the listener is authenticated when any
/// local account can impersonate it. Group-readable is allowed on purpose:
/// `root:sipnab 0640` is how a key is normally handed to a service account.
///
/// # Arguments
///
/// * `path` — the key file.
/// * `surface` — the listener the key is for (`"HEP TLS"`, `"API TLS"`),
///   named in the world-readable refusal.
///
/// # Errors
///
/// The file cannot be read or stat'd, it is world-readable, it holds no
/// private key, or a block does not decode.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
pub(crate) fn pem_private_keys(
    path: &std::path::Path,
    surface: &str,
) -> Result<Vec<rustls::pki_types::PrivateKeyDer<'static>>> {
    // The owner, mode and bytes as the read before the privilege drop found
    // them, when this run drops: a root-only key is unreadable after it.
    // Judged by `privilege::secret_file_refusal`, the rule of every secret
    // file. See `crate::secret_files::read_private`.
    private_keys_in(path, surface, crate::secret_files::read_private(path))
}

/// [`pem_private_keys`] of `pem`, what reading `path` as a secret file gave.
///
/// # Errors
///
/// As [`pem_private_keys`].
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "metrics",
    feature = "vcon"
))]
fn private_keys_in(
    path: &std::path::Path,
    surface: &str,
    pem: std::io::Result<Vec<u8>>,
) -> Result<Vec<rustls::pki_types::PrivateKeyDer<'static>>> {
    let pem = pem.map_err(|e| {
        // A refusal by the rule (no OS error) names the key's role; an OS
        // error keeps the `path: reason` shape every reader gives.
        if e.kind() == std::io::ErrorKind::PermissionDenied && e.raw_os_error().is_none() {
            anyhow::anyhow!("{}: the {surface} private key: {e}", path.display())
        } else {
            anyhow::Error::new(e).context(format!("{}", path.display()))
        }
    })?;
    let mut keys = Vec::new();
    for (label, der) in pem_blocks(&pem).with_context(|| format!("{}", path.display()))? {
        keys.push(match label.as_str() {
            "PRIVATE KEY" => rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()),
            "RSA PRIVATE KEY" => rustls::pki_types::PrivateKeyDer::Pkcs1(der.into()),
            "EC PRIVATE KEY" => rustls::pki_types::PrivateKeyDer::Sec1(der.into()),
            _ => continue,
        });
    }
    ensure!(
        !keys.is_empty(),
        "{}: no PRIVATE KEY, RSA PRIVATE KEY or EC PRIVATE KEY block in this file",
        path.display()
    );
    Ok(keys)
}

/// A self-signed certificate and its key, written into `dir` as
/// `cert.pem` and `key.pem` (mode 0600), for tests that need a readable pair.
///
/// # Errors
///
/// The pair cannot be generated or written.
#[cfg(all(test, any(feature = "metrics", feature = "mcp-http")))]
pub(crate) fn self_signed_pair(
    dir: &std::path::Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| anyhow::anyhow!("self-signed pair: {e:?}"))?;
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, pair.cert.pem())?;
    std::fs::write(&key, pair.signing_key.serialize_pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((cert, key))
}

#[cfg(test)]
mod tests {
    /// A listener's start warns of a certificate that has expired, is not
    /// valid yet or expires within 14 days, and of no other.
    #[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
    #[test]
    fn the_start_warns_of_a_certificate_near_its_end() {
        const DAY: i64 = 86_400;
        let (from, until) = (1_800_000_000_i64, 1_800_000_000 + 365 * DAY);
        let notice = |now: i64| {
            super::expiry_notice(
                "API TLS",
                std::path::Path::new("tls/cert.pem"),
                (from.unsigned_abs(), until.unsigned_abs()),
                chrono::DateTime::from_timestamp(now, 0).unwrap_or_default(),
            )
        };
        for (now, said) in [
            (from - 1, Some("is not valid before 2027-01-15")),
            (from, None),
            (until - 14 * DAY - 1, None),
            (until - 14 * DAY, Some("expires at 2028-01-15")),
            (until, Some("expires at 2028-01-15")),
            (until + 1, Some("expired at 2028-01-15")),
        ] {
            let got = notice(now);
            match said {
                None => assert_eq!(got, None, "at {now}"),
                Some(said) => assert!(
                    got.as_deref().is_some_and(|line| {
                        line.starts_with("API TLS: the certificate tls/cert.pem ")
                            && line.contains(said)
                    }),
                    "at {now}: {got:?}"
                ),
            }
        }
    }

    /// After `--chroot`, the bundle found before it is the answer, though
    /// no candidate path exists inside the new root.
    #[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn a_pinned_bundle_answers_though_no_candidate_exists_any_more() {
        let pinned = Some(std::path::PathBuf::from(
            "/etc/ssl/certs/ca-certificates.crt",
        ));
        assert_eq!(
            super::bundle_from(None, Some(&pinned), |_| false),
            pinned,
            "the bundle found before the chroot must still answer"
        );
    }

    /// A pin wins over `$SSL_CERT_FILE` read later: the run uses the bundle
    /// it found while it could see the host's files.
    #[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn a_pinned_bundle_wins_over_a_later_lookup() {
        let pinned = Some(std::path::PathBuf::from("/etc/pki/tls/certs/ca-bundle.crt"));
        assert_eq!(
            super::bundle_from(Some("/other.pem".into()), Some(&pinned), |_| true),
            pinned,
            "the pinned bundle wins over SSL_CERT_FILE=/other.pem"
        );
    }

    /// A pin that found no bundle leaves the lookup to run then, so a bundle
    /// the operator placed inside the chroot is still found, as before.
    #[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn a_pin_that_found_nothing_falls_through_to_the_lookup() {
        let inside = std::path::Path::new("/etc/ssl/cert.pem");
        assert_eq!(
            super::bundle_from(None, Some(&None), |p| p == inside),
            Some(inside.to_path_buf()),
            "a pin that found nothing looks again and finds {}",
            inside.display()
        );
    }

    /// A chroot run on a host with no bundle, whose new root holds none
    /// either, has no bundle: the TLS client then refuses and names its CA
    /// setting, as it did before.
    #[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn with_no_bundle_outside_or_inside_the_root_there_is_none() {
        assert_eq!(
            super::bundle_from(None, Some(&None), |_| false),
            None,
            "no pinned bundle and no candidate in the root"
        );
    }

    /// Without a pin the rule is unchanged: `$SSL_CERT_FILE` when it names a
    /// file, else the first candidate that exists, else nothing.
    #[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn without_a_pin_ssl_cert_file_then_the_first_candidate_answers() {
        let env = std::path::Path::new("/run/bundle.pem");
        assert_eq!(
            super::bundle_from(Some(env.into()), None, |_| true),
            Some(env.to_path_buf()),
            "an SSL_CERT_FILE naming a file answers first"
        );
        assert_eq!(
            super::bundle_from(Some(env.into()), None, |p| p != env),
            Some(std::path::PathBuf::from(super::SYSTEM_CA_BUNDLES[0])),
            "an SSL_CERT_FILE naming no file falls back to the candidates"
        );
        assert_eq!(
            super::bundle_from(None, None, |_| false),
            None,
            "no SSL_CERT_FILE and no candidate exists: no bundle"
        );
    }
    use super::*;

    /// A CA file that cannot be read is refused naming the setting that
    /// named it, for both the trust-only file and the extra one, so the
    /// operator knows which flag or key to fix.
    #[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn an_unreadable_ca_file_names_its_setting() {
        let names = TrustNames {
            ca: "--example-ca",
            extra: "--example-extra-ca",
            issuer: "the example issuer",
        };
        let missing = std::path::Path::new("/nonexistent/sipnab-test-ca.pem");
        let got = trust_roots(Some(missing), None, None, &names).map(|_| ());
        assert!(
            got.as_ref()
                .is_err_and(|e| format!("{e:#}").contains("--example-ca")),
            "{got:?}"
        );
        let bundle = std::path::Path::new("/etc/ssl/certs/ca-certificates.crt");
        if bundle.exists() {
            let got = trust_roots(None, Some(missing), Some(bundle), &names).map(|_| ());
            assert!(
                got.as_ref()
                    .is_err_and(|e| format!("{e:#}").contains("--example-extra-ca")),
                "{got:?}"
            );
        }
    }

    type TestError = Box<dyn std::error::Error>;

    /// A PEM block whose body is not base64 is refused, and the error names
    /// the block, so an operator knows which part of the file is corrupt.
    #[test]
    fn a_pem_block_that_is_not_base64_is_refused_by_name() -> Result<(), TestError> {
        let pem = b"-----BEGIN CERTIFICATE-----\nnot*base64!\n-----END CERTIFICATE-----\n";
        let err = pem_blocks(pem)
            .err()
            .ok_or("an undecodable body must be refused")?;
        assert!(
            format!("{err:#}").contains("PEM block 'CERTIFICATE' is not valid base64"),
            "got: {err:#}"
        );
        Ok(())
    }

    /// A `BEGIN` with no matching `END` is dropped, not refused: CA bundles
    /// carry comments and text dumps between blocks. The valid block after it
    /// still comes through.
    #[test]
    fn a_stray_begin_is_dropped_and_the_next_block_still_parses() -> Result<(), TestError> {
        let pem = b"-----BEGIN NOTE-----\ntext\n-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n";
        let blocks = pem_blocks(pem)?;
        assert_eq!(blocks, vec![("CERTIFICATE".to_string(), vec![0, 1, 2])]);
        Ok(())
    }
}

/// The certificates the lib's handshake tests use (these post-quantum tests
/// and `tls_listener`'s): the private CA and the `127.0.0.1` leaf the
/// integration tests serve. Mounted here once; a second `#[path]` mount of
/// the same file is refused by clippy.
#[cfg(all(test, any(feature = "hep", feature = "api", feature = "metrics")))]
#[path = "../tests/support/tls_pki.rs"]
pub(crate) mod tls_pki;

#[cfg(all(test, any(feature = "hep", feature = "api", feature = "metrics")))]
mod cnsa2_tests;

#[cfg(all(test, any(feature = "hep", feature = "api", feature = "metrics")))]
mod approved_tests;
#[cfg(all(test, any(feature = "hep", feature = "api", feature = "metrics")))]
mod post_quantum_tests;

/// Post-quantum key exchange: every TLS configuration sipnab builds offers and
/// prefers the hybrid group X25519MLKEM768, and still agrees on a classical
/// group with a peer that lacks it.
///
/// Each test runs one handshake in memory, between a sipnab configuration and
/// a peer whose groups and protocol versions the test chooses, and reads what
/// each end agreed. The peer is a rustls endpoint on aws-lc-rs: the host's
/// OpenSSL (3.0) has no X25519MLKEM768, so it cannot be the peer.
#[cfg(all(test, any(feature = "hep", feature = "api", feature = "metrics")))]
pub(crate) mod post_quantum {
    use std::path::Path;
    use std::sync::Arc;

    use rustls::crypto::aws_lc_rs::kx_group;
    use rustls::crypto::{
        ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
    };
    use rustls::{
        ClientConfig, ClientConnection, Connection, HandshakeKind, NamedGroup, ProtocolVersion,
        ServerConfig, ServerConnection, SupportedProtocolVersion,
    };

    use super::tls_pki::{TestPki, test_pki};

    /// The error a fallible test returns.
    type TestError = Box<dyn std::error::Error>;

    /// The hybrid group every sipnab endpoint prefers.
    pub(crate) const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
    /// TLS 1.3 and TLS 1.2, as sipnab offers them.
    pub(crate) const BOTH: &[&SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];
    /// TLS 1.2 alone: a peer that cannot use the hybrid group.
    pub(crate) const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

    /// What one handshake agreed, as each end saw it.
    #[derive(Debug)]
    pub(crate) struct Agreed {
        /// The key-exchange group the server agreed.
        pub(crate) server: Option<NamedGroup>,
        /// The key-exchange group the client agreed.
        pub(crate) client: Option<NamedGroup>,
        /// The protocol version.
        pub(crate) version: Option<ProtocolVersion>,
        /// Full, full after a HelloRetryRequest, or resumed.
        pub(crate) kind: Option<HandshakeKind>,
    }

    /// Move every record `from` wants to write into `to`, and let `to`
    /// process them. `who` names `to` in an error. Whether anything moved.
    fn deliver(from: &mut Connection, to: &mut Connection, who: &str) -> Result<bool, String> {
        let mut wire = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut wire)
                .map_err(|e| format!("{who}'s peer, writing: {e}"))?;
        }
        let mut rest = &wire[..];
        while !rest.is_empty() {
            to.read_tls(&mut rest)
                .map_err(|e| format!("{who}, reading: {e}"))?;
            to.process_new_packets()
                .map_err(|e| format!("{who}: {e}"))?;
        }
        Ok(!wire.is_empty())
    }

    /// One handshake between `server` and `client`, in memory. The error
    /// names the end that refused: `server: ...` or `client: ...`.
    pub(crate) fn handshake(
        server: Arc<ServerConfig>,
        client: Arc<ClientConfig>,
    ) -> Result<Agreed, String> {
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1")
            .map_err(|e| format!("server name: {e}"))?;
        let mut client = Connection::Client(
            ClientConnection::new(client, name).map_err(|e| format!("client: {e}"))?,
        );
        let mut server =
            Connection::Server(ServerConnection::new(server).map_err(|e| format!("server: {e}"))?);
        for _ in 0..16 {
            let sent = deliver(&mut client, &mut server, "server")?;
            let answered = deliver(&mut server, &mut client, "client")?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(Agreed {
                    server: server.negotiated_key_exchange_group().map(|g| g.name()),
                    client: client.negotiated_key_exchange_group().map(|g| g.name()),
                    version: client.protocol_version(),
                    kind: client.handshake_kind(),
                });
            }
            if !sent && !answered {
                return Err("the handshake stalled with nothing to send".to_string());
            }
        }
        Err("the handshake did not finish in 16 rounds".to_string())
    }

    /// The aws-lc-rs provider, limited to `groups` in that order.
    pub(crate) fn peer_provider(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            kx_groups: groups.to_vec(),
            ..rustls::crypto::aws_lc_rs::default_provider()
        })
    }

    /// A peer client trusting `pki`'s CA, offering `groups` in that order.
    fn peer_client(
        pki: &TestPki,
        groups: &[&'static dyn SupportedKxGroup],
        versions: &[&'static SupportedProtocolVersion],
    ) -> Result<Arc<ClientConfig>, TestError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pki.ca.clone())?;
        Ok(Arc::new(
            ClientConfig::builder_with_provider(peer_provider(groups))
                .with_protocol_versions(versions)?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ))
    }

    /// A peer server with `pki`'s certificate, accepting `groups`: the far
    /// end of the client tests, which need a sipnab HTTPS client.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    fn peer_server(
        pki: &TestPki,
        groups: &[&'static dyn SupportedKxGroup],
        versions: &[&'static SupportedProtocolVersion],
    ) -> Result<Arc<ServerConfig>, TestError> {
        let chain = super::pem_certificates(Path::new(&pki.cert))?;
        let key = super::pem_private_keys(Path::new(&pki.key), "peer TLS")?.remove(0);
        Ok(Arc::new(
            ServerConfig::builder_with_provider(peer_provider(groups))
                .with_protocol_versions(versions)?
                .with_no_client_auth()
                .with_single_cert(chain, key)?,
        ))
    }

    /// The server configuration the REST API, MCP over HTTP and the fleet
    /// center build, asking for no client certificate.
    fn sipnab_server(pki: &TestPki) -> Result<Arc<ServerConfig>, TestError> {
        Ok(super::server_config_with_clients(
            Path::new(&pki.cert),
            Path::new(&pki.key),
            "test TLS",
            ("--test-tls-cert", "--test-tls-key"),
            Vec::new(),
            None,
        )?)
    }

    /// The client configuration every sipnab HTTPS client builds, trusting
    /// only `pki`'s CA.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    fn sipnab_client(pki: &TestPki) -> Result<Arc<ClientConfig>, TestError> {
        Ok(crate::app::https_client::client_config(
            Some(Path::new(&pki.ca_file)),
            None,
            &super::TrustNames {
                ca: "--test-ca",
                extra: "--test-extra-ca",
                issuer: "the test server's issuer",
            },
        )?
        .config())
    }

    /// Assert that both ends agreed on `group`.
    fn assert_group(agreed: &Agreed, group: NamedGroup, what: &str) {
        assert_eq!(
            agreed.server,
            Some(group),
            "{what}: the server's group, in {agreed:?}"
        );
        assert_eq!(
            agreed.client,
            Some(group),
            "{what}: the client's group, in {agreed:?}"
        );
    }

    /// A key-exchange group that only pretends: its key share is `share`
    /// whatever the peer sent, and its secret is all zeros. It stands for a
    /// group sipnab does not know (`UNKNOWN`) and for a peer that sends a
    /// malformed share under a real group's name.
    #[derive(Debug)]
    pub(crate) struct FakeGroup {
        /// The group's name on the wire.
        name: NamedGroup,
        /// The key share it sends.
        share: &'static [u8],
    }

    /// One exchange of a [`FakeGroup`].
    #[derive(Debug)]
    struct FakeShare {
        /// The group's name on the wire.
        name: NamedGroup,
        /// The key share it sends.
        share: &'static [u8],
    }

    impl SupportedKxGroup for FakeGroup {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
            Ok(Box::new(FakeShare {
                name: self.name,
                share: self.share,
            }))
        }

        fn start_and_complete(&self, _peer: &[u8]) -> Result<CompletedKeyExchange, rustls::Error> {
            Ok(CompletedKeyExchange {
                group: self.name,
                pub_key: self.share.to_vec(),
                secret: SharedSecret::from(&[0_u8; 32][..]),
            })
        }

        fn name(&self) -> NamedGroup {
            self.name
        }
    }

    impl ActiveKeyExchange for FakeShare {
        fn complete(self: Box<Self>, _peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
            Ok(SharedSecret::from(&[0_u8; 32][..]))
        }

        fn pub_key(&self) -> &[u8] {
            self.share
        }

        fn group(&self) -> NamedGroup {
            self.name
        }
    }

    /// A group no sipnab endpoint knows.
    static UNKNOWN: FakeGroup = FakeGroup {
        name: NamedGroup::Unknown(0x7777),
        share: &[0x42; 32],
    };
    /// X25519MLKEM768 by name, with a 32-byte share (a real one is 1216 bytes
    /// from a client, 1120 from a server).
    pub(crate) static SHORT_HYBRID: FakeGroup = FakeGroup {
        name: HYBRID,
        share: &[0x42; 32],
    };
    /// X25519 by name, one byte short of a real 32-byte share.
    static SHORT_X25519: FakeGroup = FakeGroup {
        name: NamedGroup::X25519,
        share: &[0x42; 31],
    };

    /// The groups of [`super::provider`], in its order.
    fn provider_groups() -> Vec<NamedGroup> {
        super::provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect()
    }

    // ---- The provider ----

    /// The one provider every surface uses lists X25519MLKEM768 first, so a
    /// sipnab client offers it first and sends its key share.
    #[test]
    fn the_provider_lists_the_hybrid_group_first() {
        let groups = provider_groups();
        assert_eq!(
            groups.first(),
            Some(&HYBRID),
            "X25519MLKEM768 must lead the key-exchange list: {groups:?}"
        );
    }

    /// After the hybrid group come the classical groups, X25519 first, so a
    /// peer without the hybrid group still meets sipnab on X25519.
    #[test]
    fn the_provider_lists_the_classical_groups_after_it_in_order() {
        let groups = provider_groups();
        assert_eq!(
            groups,
            vec![
                HYBRID,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ],
            "the key-exchange list, in order"
        );
    }

    /// rustls 0.23.48's aws-lc-rs default order: the hybrid group, then
    /// secp384r1 ahead of X25519 and secp256r1 (rustls PR 3491).
    const RUSTLS_0_23_48_ORDER: [&'static dyn SupportedKxGroup; 4] = [
        kx_group::X25519MLKEM768,
        kx_group::SECP384R1,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];

    /// The names of `groups`, in order.
    fn names(groups: &[&'static dyn SupportedKxGroup]) -> Vec<NamedGroup> {
        groups.iter().map(|g| g.name()).collect()
    }

    /// The groups are taken in the order sipnab names, whatever order the
    /// provider lists them in.
    #[test]
    fn ordered_kx_groups_follow_the_named_order() {
        let got = super::ordered_kx_groups(&RUSTLS_0_23_48_ORDER, &super::HYBRID_KX_ORDER);
        assert_eq!(
            got.as_deref().map(names),
            Ok(vec![
                HYBRID,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]),
            "the named order, not the provider's"
        );
    }

    /// A named group the provider lacks is named in the error, not dropped.
    #[test]
    fn ordered_kx_groups_name_a_missing_group() {
        let without_p256 = [
            kx_group::X25519MLKEM768,
            kx_group::SECP384R1,
            kx_group::X25519,
        ];
        let got = super::ordered_kx_groups(&without_p256, &super::HYBRID_KX_ORDER);
        assert_eq!(
            got.as_deref().map(names),
            Err(&NamedGroup::secp256r1),
            "the missing group must be named"
        );
    }

    /// An empty provider lacks the first named group, and that is the one named.
    #[test]
    fn ordered_kx_groups_of_an_empty_provider_name_the_first_group() {
        let got = super::ordered_kx_groups(&[], &super::HYBRID_KX_ORDER);
        assert_eq!(
            got.as_deref().map(names),
            Err(&HYBRID),
            "the first missing group must be named"
        );
    }

    /// A group the provider has but sipnab does not name is left out: the
    /// list is the named one exactly.
    #[test]
    fn ordered_kx_groups_leave_out_an_unnamed_group() {
        let with_extra = [
            kx_group::MLKEM1024,
            kx_group::SECP384R1,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::X25519MLKEM768,
        ];
        let got = super::ordered_kx_groups(&with_extra, &super::HYBRID_KX_ORDER);
        assert_eq!(
            got.as_deref().map(names),
            Ok(super::HYBRID_KX_ORDER.to_vec()),
            "only the named groups, in the named order"
        );
    }

    /// The aws-lc-rs default provider this rustls ships has every group
    /// sipnab names, so the hybrid profile never falls back to rustls's own
    /// order. A rustls that drops one turns this red.
    #[test]
    fn the_default_provider_has_every_named_group() {
        let base = rustls::crypto::aws_lc_rs::default_provider();
        let got = super::ordered_kx_groups(&base.kx_groups, &super::HYBRID_KX_ORDER);
        assert!(
            got.is_ok(),
            "rustls's aws-lc-rs default provider lacks {got:?} of {:?}; it lists {:?}",
            super::HYBRID_KX_ORDER,
            names(&base.kx_groups)
        );
    }

    /// The hybrid group is a TLS 1.3 group; TLS 1.2 keeps the classical ones.
    #[test]
    fn the_provider_offers_the_hybrid_group_for_tls13_only() {
        let provider = super::provider();
        let hybrid = provider.kx_groups.iter().find(|g| g.name() == HYBRID);
        assert!(
            hybrid.is_some(),
            "the provider must have X25519MLKEM768: {:?}",
            provider_groups()
        );
        if let Some(hybrid) = hybrid {
            assert!(
                hybrid.usable_for_version(ProtocolVersion::TLSv1_3),
                "the hybrid group is for TLS 1.3"
            );
            assert!(
                !hybrid.usable_for_version(ProtocolVersion::TLSv1_2),
                "the hybrid group is not for TLS 1.2"
            );
        }
    }

    // ---- sipnab as the server ----

    /// A peer that prefers the hybrid group gets it from a sipnab server.
    #[test]
    fn the_server_agrees_on_the_hybrid_group_with_a_peer_that_prefers_it() -> Result<(), TestError>
    {
        let pki = test_pki("pq-srv-1")?;
        let client = peer_client(&pki, &[kx_group::X25519MLKEM768, kx_group::X25519], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_eq!(
            agreed.server,
            Some(HYBRID),
            "the server's group, in {agreed:?}"
        );
        Ok(())
    }

    /// The peer sees the same hybrid group the server chose.
    #[test]
    fn the_peer_client_sees_the_hybrid_group_too() -> Result<(), TestError> {
        let pki = test_pki("pq-srv-2")?;
        let client = peer_client(&pki, &[kx_group::X25519MLKEM768, kx_group::X25519], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_eq!(
            agreed.client,
            Some(HYBRID),
            "the client's group, in {agreed:?}"
        );
        Ok(())
    }

    /// The client's first key share is for the hybrid group, so the server
    /// answers it at once, with no HelloRetryRequest.
    #[test]
    fn the_server_answers_a_hybrid_first_client_without_a_retry() -> Result<(), TestError> {
        let pki = test_pki("pq-srv-3")?;
        let client = peer_client(&pki, &[kx_group::X25519MLKEM768, kx_group::X25519], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, HYBRID, "a hybrid-first client");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::Full),
            "no HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// A client that offers nothing but the hybrid group is served.
    #[test]
    fn a_client_that_offers_only_the_hybrid_group_is_served() -> Result<(), TestError> {
        let pki = test_pki("pq-srv-4")?;
        let client = peer_client(&pki, &[kx_group::X25519MLKEM768], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, HYBRID, "a hybrid-only client");
        Ok(())
    }

    /// The hybrid handshake is TLS 1.3.
    #[test]
    fn the_hybrid_handshake_is_tls13() -> Result<(), TestError> {
        let pki = test_pki("pq-srv-5")?;
        let client = peer_client(&pki, &[kx_group::X25519MLKEM768, kx_group::X25519], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, HYBRID, "a hybrid-first client");
        assert_eq!(
            agreed.version,
            Some(ProtocolVersion::TLSv1_3),
            "the version, in {agreed:?}"
        );
        Ok(())
    }

    /// The HEP listener and the metrics endpoint build theirs with
    /// [`super::server_config`]: the same hybrid group.
    #[cfg(any(feature = "hep", feature = "metrics"))]
    #[test]
    fn the_hep_and_metrics_server_config_agrees_on_the_hybrid_group() -> Result<(), TestError> {
        let pki = test_pki("pq-srv-6")?;
        let server = super::server_config(
            Path::new(&pki.cert),
            Path::new(&pki.key),
            "test TLS",
            ("--test-tls-cert", "--test-tls-key"),
            Vec::new(),
        )?;
        let client = peer_client(&pki, &[kx_group::X25519MLKEM768, kx_group::X25519], BOTH)?;
        let agreed = handshake(server, client)?;
        assert_group(&agreed, HYBRID, "server_config");
        Ok(())
    }

    /// A listener that asks for client certificates (`--api-tls-client-ca`)
    /// agrees on the hybrid group with a client that presents one.
    #[cfg(feature = "api")]
    #[test]
    fn the_server_asking_for_client_certificates_agrees_on_the_hybrid_group()
    -> Result<(), TestError> {
        let pki = test_pki("pq-srv-7")?;
        let clients = super::tls_pki::client_ca("pq-srv-7-clients")?;
        let member = clients.issue("member-1", super::tls_pki::Validity::Current)?;
        let verifier = super::client_verifier(
            Path::new(&clients.ca_file),
            crate::config::ClientAuthMode::Required,
            "test TLS",
        )?;
        let server = super::server_config_with_clients(
            Path::new(&pki.cert),
            Path::new(&pki.key),
            "test TLS",
            ("--test-tls-cert", "--test-tls-key"),
            Vec::new(),
            verifier,
        )?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pki.ca.clone())?;
        let client = Arc::new(
            ClientConfig::builder_with_provider(peer_provider(&[
                kx_group::X25519MLKEM768,
                kx_group::X25519,
            ]))
            .with_protocol_versions(BOTH)?
            .with_root_certificates(roots)
            .with_client_auth_cert(member.chain.clone(), member.key())?,
        );
        let agreed = handshake(server, client)?;
        assert_group(&agreed, HYBRID, "a client with a certificate");
        Ok(())
    }

    // ---- sipnab as the server: classical peers ----

    /// A peer limited to X25519 (an OpenSSL before 3.5, say) gets X25519.
    #[test]
    fn a_client_with_only_x25519_gets_x25519() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-1")?;
        let client = peer_client(&pki, &[kx_group::X25519], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, NamedGroup::X25519, "an X25519-only client");
        Ok(())
    }

    /// A peer limited to secp256r1 gets secp256r1.
    #[test]
    fn a_client_with_only_secp256r1_gets_secp256r1() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-2")?;
        let client = peer_client(&pki, &[kx_group::SECP256R1], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, NamedGroup::secp256r1, "a secp256r1-only client");
        Ok(())
    }

    /// A peer limited to secp384r1 gets secp384r1.
    #[test]
    fn a_client_with_only_secp384r1_gets_secp384r1() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-3")?;
        let client = peer_client(&pki, &[kx_group::SECP384R1], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, NamedGroup::secp384r1, "a secp384r1-only client");
        Ok(())
    }

    /// A peer with the ring provider's list (sipnab before this change)
    /// gets X25519, with no HelloRetryRequest.
    #[test]
    fn a_client_with_the_classical_list_gets_x25519() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-4")?;
        let client = peer_client(
            &pki,
            &[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            BOTH,
        )?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, NamedGroup::X25519, "a classical client");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::Full),
            "no HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// The server follows the client's order: a client that lists the
    /// hybrid group last gets its first choice, X25519.
    #[test]
    fn the_server_follows_a_client_that_lists_the_hybrid_group_last() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-5")?;
        let client = peer_client(
            &pki,
            &[
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
                kx_group::X25519MLKEM768,
            ],
            BOTH,
        )?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, NamedGroup::X25519, "a hybrid-last client");
        Ok(())
    }

    /// A client whose only key share is for a group sipnab does not know is
    /// asked to retry, and the retry takes its next choice, the hybrid group.
    #[test]
    fn a_retry_request_moves_the_client_to_the_hybrid_group() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-6")?;
        let client = peer_client(
            &pki,
            &[&UNKNOWN, kx_group::X25519MLKEM768, kx_group::X25519],
            BOTH,
        )?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, HYBRID, "after a HelloRetryRequest");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::FullWithHelloRetryRequest),
            "a HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// The same retry, for a client whose next choice is X25519.
    #[test]
    fn a_retry_request_moves_a_classical_client_to_x25519() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-7")?;
        let client = peer_client(&pki, &[&UNKNOWN, kx_group::X25519], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, NamedGroup::X25519, "after a HelloRetryRequest");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::FullWithHelloRetryRequest),
            "a HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// A client that lists secp256r1 before the hybrid group and sends a
    /// share for secp256r1 only gets secp256r1, with no retry: the server
    /// does not ask for a group the client ranked lower.
    #[test]
    fn a_client_that_ranks_secp256r1_first_keeps_it() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-8")?;
        let client = peer_client(&pki, &[kx_group::SECP256R1, kx_group::X25519MLKEM768], BOTH)?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, NamedGroup::secp256r1, "a secp256r1-first client");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::Full),
            "no HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// A TLS 1.2 client gets a classical group: the hybrid group is TLS 1.3
    /// only.
    #[test]
    fn a_tls12_client_gets_a_classical_group() -> Result<(), TestError> {
        let pki = test_pki("pq-fb-9")?;
        let client = peer_client(
            &pki,
            &[kx_group::X25519MLKEM768, kx_group::X25519],
            TLS12_ONLY,
        )?;
        let agreed = handshake(sipnab_server(&pki)?, client)?;
        assert_group(&agreed, NamedGroup::X25519, "a TLS 1.2 client");
        assert_eq!(
            agreed.version,
            Some(ProtocolVersion::TLSv1_2),
            "the version, in {agreed:?}"
        );
        Ok(())
    }

    // ---- sipnab as the server: refusals ----

    /// A client with no group in common is refused, not served without a key
    /// exchange.
    #[test]
    fn a_client_with_no_group_in_common_is_refused() -> Result<(), TestError> {
        let pki = test_pki("pq-no-1")?;
        let client = peer_client(&pki, &[&UNKNOWN], BOTH)?;
        let refused = handshake(sipnab_server(&pki)?, client);
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("server:")),
            "the server must refuse: {refused:?}"
        );
        Ok(())
    }

    /// A TLS 1.2 client that offers only the hybrid group has no usable group
    /// and is refused.
    #[test]
    fn a_tls12_client_with_only_the_hybrid_group_is_refused() -> Result<(), TestError> {
        let pki = test_pki("pq-no-2")?;
        let client = peer_client(&pki, &[kx_group::X25519MLKEM768], TLS12_ONLY)?;
        let refused = handshake(sipnab_server(&pki)?, client);
        assert!(refused.is_err(), "no handshake is possible: {refused:?}");
        Ok(())
    }

    /// A hybrid key share of the wrong length is refused.
    #[test]
    fn a_short_hybrid_key_share_is_refused() -> Result<(), TestError> {
        let pki = test_pki("pq-no-3")?;
        let client = peer_client(&pki, &[&SHORT_HYBRID], BOTH)?;
        let refused = handshake(sipnab_server(&pki)?, client);
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("server:")),
            "the server must refuse a 32-byte X25519MLKEM768 share: {refused:?}"
        );
        Ok(())
    }

    /// An X25519 key share of the wrong length is refused.
    #[test]
    fn a_short_x25519_key_share_is_refused() -> Result<(), TestError> {
        let pki = test_pki("pq-no-4")?;
        let client = peer_client(&pki, &[&SHORT_X25519], BOTH)?;
        let refused = handshake(sipnab_server(&pki)?, client);
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("server:")),
            "the server must refuse a 31-byte X25519 share: {refused:?}"
        );
        Ok(())
    }

    /// The HEP and metrics configuration refuses a short hybrid share too.
    #[cfg(any(feature = "hep", feature = "metrics"))]
    #[test]
    fn the_hep_and_metrics_server_config_refuses_a_short_hybrid_share() -> Result<(), TestError> {
        let pki = test_pki("pq-no-5")?;
        let server = super::server_config(
            Path::new(&pki.cert),
            Path::new(&pki.key),
            "test TLS",
            ("--test-tls-cert", "--test-tls-key"),
            Vec::new(),
        )?;
        let client = peer_client(&pki, &[&SHORT_HYBRID], BOTH)?;
        let refused = handshake(server, client);
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("server:")),
            "the server must refuse a 32-byte X25519MLKEM768 share: {refused:?}"
        );
        Ok(())
    }

    /// The hybrid key exchange does not stand in for a client certificate:
    /// a listener that requires one still refuses a client without one.
    #[cfg(feature = "api")]
    #[test]
    fn a_required_client_certificate_is_still_required() -> Result<(), TestError> {
        let pki = test_pki("pq-no-6")?;
        let clients = super::tls_pki::client_ca("pq-no-6-clients")?;
        let verifier = super::client_verifier(
            Path::new(&clients.ca_file),
            crate::config::ClientAuthMode::Required,
            "test TLS",
        )?;
        let server = super::server_config_with_clients(
            Path::new(&pki.cert),
            Path::new(&pki.key),
            "test TLS",
            ("--test-tls-cert", "--test-tls-key"),
            Vec::new(),
            verifier,
        )?;
        let client = peer_client(&pki, &[kx_group::X25519MLKEM768, kx_group::X25519], BOTH)?;
        let refused = handshake(server, client);
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("server:")),
            "a client without a certificate must be refused: {refused:?}"
        );
        Ok(())
    }

    /// A client certificate from another CA is still refused.
    #[cfg(feature = "api")]
    #[test]
    fn a_client_certificate_from_another_ca_is_still_refused() -> Result<(), TestError> {
        let pki = test_pki("pq-no-7")?;
        let clients = super::tls_pki::client_ca("pq-no-7-clients")?;
        let stranger = super::tls_pki::self_signed_client("stranger")?;
        let verifier = super::client_verifier(
            Path::new(&clients.ca_file),
            crate::config::ClientAuthMode::Required,
            "test TLS",
        )?;
        let server = super::server_config_with_clients(
            Path::new(&pki.cert),
            Path::new(&pki.key),
            "test TLS",
            ("--test-tls-cert", "--test-tls-key"),
            Vec::new(),
            verifier,
        )?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pki.ca.clone())?;
        let client = Arc::new(
            ClientConfig::builder_with_provider(peer_provider(&[
                kx_group::X25519MLKEM768,
                kx_group::X25519,
            ]))
            .with_protocol_versions(BOTH)?
            .with_root_certificates(roots)
            .with_client_auth_cert(stranger.chain.clone(), stranger.key())?,
        );
        let refused = handshake(server, client);
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("server:")),
            "a certificate from another CA must be refused: {refused:?}"
        );
        Ok(())
    }

    // ---- sipnab as the client ----

    /// A sipnab client against a server with every group gets the hybrid
    /// group: the client ranks it first.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_agrees_on_the_hybrid_group() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-1")?;
        let server = peer_server(
            &pki,
            &[
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
                kx_group::X25519MLKEM768,
            ],
            BOTH,
        )?;
        let agreed = handshake(server, sipnab_client(&pki)?)?;
        assert_group(&agreed, HYBRID, "the HTTPS client");
        Ok(())
    }

    /// The vCon forwarder to NormB's vcon-server: a server with that
    /// listener's provider settings exactly (aws-lc-rs, groups named in this
    /// order: X25519MLKEM768, X25519, secp256r1, secp384r1). The link agrees
    /// on the hybrid group with no retry. A test across both real builds
    /// waits for both releases; this is the peer built with the other side's
    /// exact settings.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_agrees_on_the_hybrid_group_with_vcon_servers_settings()
    -> Result<(), TestError> {
        let pki = test_pki("pq-cli-vcon")?;
        let server = peer_server(
            &pki,
            &[
                kx_group::X25519MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ],
            BOTH,
        )?;
        let agreed = handshake(server, sipnab_client(&pki)?)?;
        assert_group(&agreed, HYBRID, "sipnab to vcon-server");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::Full),
            "no HelloRetryRequest: {agreed:?}"
        );
        assert_eq!(
            agreed.version,
            Some(ProtocolVersion::TLSv1_3),
            "the version, in {agreed:?}"
        );
        Ok(())
    }

    /// The first ClientHello carries a hybrid key share: a server with only
    /// the hybrid group needs no retry.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_sends_a_hybrid_share_in_its_first_hello() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-2")?;
        let server = peer_server(&pki, &[kx_group::X25519MLKEM768], BOTH)?;
        let agreed = handshake(server, sipnab_client(&pki)?)?;
        assert_group(&agreed, HYBRID, "a hybrid-only server");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::Full),
            "no HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// sipnab to sipnab (a fleet member and its center, a forwarder and a
    /// sipnab-served endpoint): the hybrid group on both ends, no retry.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn sipnab_to_sipnab_agrees_on_the_hybrid_group() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-3")?;
        let agreed = handshake(sipnab_server(&pki)?, sipnab_client(&pki)?)?;
        assert_group(&agreed, HYBRID, "sipnab to sipnab");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::Full),
            "no HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// A resumed session runs a fresh key exchange on the hybrid group.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn a_resumed_session_agrees_on_the_hybrid_group_again() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-4")?;
        let server = sipnab_server(&pki)?;
        let client = sipnab_client(&pki)?;
        let first = handshake(Arc::clone(&server), Arc::clone(&client))?;
        assert_group(&first, HYBRID, "the first session");
        let again = handshake(server, client)?;
        assert_eq!(
            again.kind,
            Some(HandshakeKind::Resumed),
            "the second session resumes: {again:?}"
        );
        assert_group(&again, HYBRID, "the resumed session");
        Ok(())
    }

    // ---- sipnab as the client: classical peers ----

    /// A server with only X25519 is met on X25519 with no retry: the first
    /// ClientHello carries an X25519 share beside the hybrid one.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_meets_an_x25519_only_server_without_a_retry() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-5")?;
        let server = peer_server(&pki, &[kx_group::X25519], BOTH)?;
        let agreed = handshake(server, sipnab_client(&pki)?)?;
        assert_group(&agreed, NamedGroup::X25519, "an X25519-only server");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::Full),
            "no HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// A server with only secp256r1 asks for a retry, and gets secp256r1.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_retries_for_a_secp256r1_only_server() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-6")?;
        let server = peer_server(&pki, &[kx_group::SECP256R1], BOTH)?;
        let agreed = handshake(server, sipnab_client(&pki)?)?;
        assert_group(&agreed, NamedGroup::secp256r1, "a secp256r1-only server");
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::FullWithHelloRetryRequest),
            "a HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// A server with only secp384r1 gets secp384r1.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_meets_a_secp384r1_only_server() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-7")?;
        let server = peer_server(&pki, &[kx_group::SECP384R1], BOTH)?;
        let agreed = handshake(server, sipnab_client(&pki)?)?;
        assert_group(&agreed, NamedGroup::secp384r1, "a secp384r1-only server");
        Ok(())
    }

    /// A server without the hybrid group that lists secp384r1 first, as a
    /// rustls 0.23.48 server with its defaults does, is met on X25519 with no
    /// retry: a TLS 1.3 server takes the first group in the CLIENT's list it
    /// supports, and sipnab lists X25519 before secp384r1.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_meets_a_p384_first_classical_server_on_x25519() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-9")?;
        let server = peer_server(
            &pki,
            &[kx_group::SECP384R1, kx_group::X25519, kx_group::SECP256R1],
            BOTH,
        )?;
        let agreed = handshake(server, sipnab_client(&pki)?)?;
        assert_group(
            &agreed,
            NamedGroup::X25519,
            "a P-384-first classical server",
        );
        assert_eq!(
            agreed.kind,
            Some(HandshakeKind::Full),
            "no HelloRetryRequest: {agreed:?}"
        );
        Ok(())
    }

    /// A TLS 1.2 server is met on TLS 1.2 with a classical group.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_meets_a_tls12_server_on_x25519() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-8")?;
        let server = peer_server(
            &pki,
            &[kx_group::X25519MLKEM768, kx_group::X25519],
            TLS12_ONLY,
        )?;
        let agreed = handshake(server, sipnab_client(&pki)?)?;
        assert_group(&agreed, NamedGroup::X25519, "a TLS 1.2 server");
        assert_eq!(
            agreed.version,
            Some(ProtocolVersion::TLSv1_2),
            "the version, in {agreed:?}"
        );
        Ok(())
    }

    // ---- sipnab as the client: refusals ----

    /// A server that answers the hybrid group with a share of the wrong
    /// length is refused by the client.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_refuses_a_short_hybrid_share_from_the_server() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-no-1")?;
        let server = peer_server(&pki, &[&SHORT_HYBRID], BOTH)?;
        let refused = handshake(server, sipnab_client(&pki)?);
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("client:")),
            "the client must refuse a 32-byte X25519MLKEM768 share: {refused:?}"
        );
        Ok(())
    }

    /// A server with no group in common is refused.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_has_no_handshake_without_a_common_group() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-no-2")?;
        let server = peer_server(&pki, &[&UNKNOWN], BOTH)?;
        let refused = handshake(server, sipnab_client(&pki)?);
        assert!(refused.is_err(), "no handshake is possible: {refused:?}");
        Ok(())
    }

    /// A TLS 1.2 server that has only the hybrid group has no usable group.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_has_no_handshake_with_a_hybrid_only_tls12_server() -> Result<(), TestError>
    {
        let pki = test_pki("pq-cli-no-3")?;
        let server = peer_server(&pki, &[kx_group::X25519MLKEM768], TLS12_ONLY)?;
        let refused = handshake(server, sipnab_client(&pki)?);
        assert!(refused.is_err(), "no handshake is possible: {refused:?}");
        Ok(())
    }

    /// The hybrid key exchange does not stand in for the server's
    /// certificate: one from another CA is still refused.
    #[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
    #[test]
    fn the_https_client_still_refuses_an_untrusted_certificate() -> Result<(), TestError> {
        let pki = test_pki("pq-cli-no-4")?;
        let other = test_pki("pq-cli-no-4-other")?;
        let server = peer_server(&other, &[kx_group::X25519MLKEM768], BOTH)?;
        let refused = handshake(server, sipnab_client(&pki)?);
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.starts_with("client:") && e.contains("certificate")),
            "the client must refuse the certificate: {refused:?}"
        );
        Ok(())
    }
}
