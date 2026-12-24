// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The CNSA 2.0 TLS profile (`--tls-profile cnsa2`, `[tls] profile`), as
//! draft-becker-cnsa2-tls-profile-06 states it for TLS 1.3:
//!
//! * TLS 1.3 only (section 6);
//! * the cipher suite TLS_AES_256_GCM_SHA384, 0x1302, only (7.1);
//! * the key-exchange group ML-KEM-1024, 0x0202, only (7.2);
//! * ML-DSA-87, 0x0906, for every certificate signature and every
//!   CertificateVerify, sent or accepted (8.1 to 8.5).
//!
//! Everything is expressed in one rustls [`CryptoProvider`]: the suites,
//! the groups, the signature algorithms its verifiers accept, and a key
//! provider that loads only ML-DSA-87 keys. A suite list of TLS 1.3 suites
//! only is what keeps TLS 1.2 off: rustls offers or accepts a version only
//! when the provider has a suite for it. Every sipnab client, listener and
//! client-certificate verifier is built from the provider
//! (`super::provider_for`), so no surface carries a copy of these rules.
//!
//! Two parts of the draft are met by rustls itself and not configured here:
//! a resumption offers psk_dhe_ke only (section 10), and no early data is
//! sent or accepted (section 12), because sipnab never enables it. The
//! certificate-status requirement (section 11, CRL or OCSP) is not
//! enforced: rustls's verifiers consult no revocation information unless
//! given CRLs, and sipnab gives them none.

use std::sync::{Arc, OnceLock};

use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;

/// How a refusal names the profile.
pub(super) const PROFILE: &str = "the CNSA 2.0 TLS profile (cnsa2)";

/// The DER content of ML-DSA-87's AlgorithmIdentifier: its OID,
/// 2.16.840.1.101.3.4.3.19, and no parameters ([RFC 9881 section 2](https://www.rfc-editor.org/rfc/rfc9881.html#section-2)).
/// Used by [`check_chain`], which only an end that presents a certificate
/// needs.
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "metrics",
    feature = "vcon"
))]
const MLDSA87_ALGID: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
];

/// The profile's provider.
pub(super) fn provider() -> CryptoProvider {
    use rustls::crypto::aws_lc_rs;
    let base = aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::MLKEM1024],
        signature_verification_algorithms: verify_algorithms(&base),
        secure_random: base.secure_random,
        key_provider: &MLDSA87_KEYS,
    }
}

/// The signature algorithms the profile's verifiers accept: ML-DSA-87,
/// taken from `base` (aws-lc-rs), for certificates and handshakes alike.
///
/// rustls wants `'static` lists; they are built once. When `base` has no
/// ML-DSA-87 the lists are empty and every certificate is refused.
fn verify_algorithms(base: &CryptoProvider) -> WebPkiSupportedAlgorithms {
    type Algs = &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm];
    static MAPPING: OnceLock<Vec<(SignatureScheme, Algs)>> = OnceLock::new();
    let mapping = MAPPING.get_or_init(|| {
        base.signature_verification_algorithms
            .mapping
            .iter()
            .filter(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_87)
            .copied()
            .collect()
    });
    WebPkiSupportedAlgorithms {
        all: mapping.first().map_or(&[], |(_, algs)| *algs),
        mapping: mapping.as_slice(),
    }
}

/// The profile's key provider: aws-lc-rs's loader, then a refusal of any
/// key that cannot sign ML-DSA-87.
#[derive(Debug)]
struct MlDsa87Keys;

/// The one [`MlDsa87Keys`].
static MLDSA87_KEYS: MlDsa87Keys = MlDsa87Keys;

impl KeyProvider for MlDsa87Keys {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        let form = match &key_der {
            PrivateKeyDer::Pkcs8(_) => None,
            PrivateKeyDer::Pkcs1(_) => Some("an RSA key (PKCS#1)"),
            PrivateKeyDer::Sec1(_) => Some("an EC key (SEC1)"),
            _ => Some("not PKCS#8"),
        };
        if let Some(form) = form {
            return Err(rustls::Error::General(format!(
                "{PROFILE} accepts only an ML-DSA-87 private key (PKCS#8); this key is {form}"
            )));
        }
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)?;
        if key.choose_scheme(&[SignatureScheme::ML_DSA_87]).is_none() {
            let found = key
                .public_key()
                .and_then(|spki| spki_algorithm(spki.as_ref()).map(algorithm_name))
                .unwrap_or_else(|| "of an unknown type".to_string());
            return Err(rustls::Error::General(format!(
                "{PROFILE} accepts only an ML-DSA-87 private key; this key is {found}"
            )));
        }
        Ok(key)
    }
}

// ---- Refusal reasons ----

/// Key exchange.
const KX: &str = "the CNSA 2.0 TLS profile (cnsa2) allows only ML-KEM-1024 key exchange \
                  (group 0x0202), and the two ends have none in common";
/// Cipher suite.
const SUITE: &str = "the CNSA 2.0 TLS profile (cnsa2) allows only the cipher suite \
                     TLS_AES_256_GCM_SHA384 (0x1302), and the two ends have none in common";
/// Protocol version.
const VERSION: &str = "the CNSA 2.0 TLS profile (cnsa2) allows only TLS 1.3, and the peer \
                       does not offer it";
/// Signatures.
const SIGNATURE: &str = "the CNSA 2.0 TLS profile (cnsa2) allows only ML-DSA-87 certificates \
                         and handshake signatures (0x0906), and the peer's certificate or \
                         signature uses another algorithm";
/// A refusal by the peer that does not say why.
const PEER: &str = "the peer refused the handshake; under the CNSA 2.0 TLS profile (cnsa2) \
                    sipnab offers only TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024 and \
                    ML-DSA-87, so the peer may not support the profile";

/// The profile requirement a rustls error `e` is the refusal of, if any.
#[allow(deprecated)] // `UnsupportedSignatureAlgorithm` is what older paths still raise.
pub(super) fn reason(e: &rustls::Error) -> Option<&'static str> {
    use rustls::{AlertDescription as A, CertificateError as C, Error as E, PeerIncompatible as P};
    match e {
        E::PeerIncompatible(
            P::NoKxGroupsInCommon | P::KeyShareExtensionRequired | P::NamedGroupsExtensionRequired,
        ) => Some(KX),
        E::PeerIncompatible(P::NoCipherSuitesInCommon) => Some(SUITE),
        E::PeerIncompatible(
            P::SupportedVersionsExtensionRequired
            | P::Tls12NotOffered
            | P::Tls12NotOfferedOrEnabled
            | P::ServerTlsVersionIsDisabledByOurConfig
            | P::ServerDoesNotSupportTls12Or13,
        )
        | E::AlertReceived(A::ProtocolVersion) => Some(VERSION),
        E::PeerIncompatible(
            P::NoSignatureSchemesInCommon
            | P::NoCertificateRequestSignatureSchemesInCommon
            | P::SignatureAlgorithmsExtensionRequired,
        )
        | E::InvalidCertificate(
            C::UnsupportedSignatureAlgorithm
            | C::UnsupportedSignatureAlgorithmContext { .. }
            | C::UnsupportedSignatureAlgorithmForPublicKeyContext { .. },
        )
        | E::PeerMisbehaved(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme) => {
            Some(SIGNATURE)
        }
        E::AlertReceived(A::HandshakeFailure | A::InsufficientSecurity) => Some(PEER),
        _ => None,
    }
}

/// The first rustls error in `e`'s source chain, looking inside an
/// `std::io::Error` too (its `source()` skips the error it wraps).
pub(super) fn find_rustls<'a>(
    e: &'a (dyn std::error::Error + 'static),
) -> Option<&'a rustls::Error> {
    let mut current = Some(e);
    while let Some(err) = current {
        if let Some(found) = err.downcast_ref::<rustls::Error>() {
            return Some(found);
        }
        if let Some(inner) = err
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            && let Some(found) = inner.downcast_ref::<rustls::Error>()
        {
            return Some(found);
        }
        current = err.source();
    }
    None
}

// ---- Own certificates ----

/// Check every certificate of `chain`: an ML-DSA-87 public key, signed
/// with ML-DSA-87.
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "metrics",
    feature = "vcon"
))]
pub(super) fn check_chain(chain: &[rustls::pki_types::CertificateDer<'_>]) -> anyhow::Result<()> {
    anyhow::ensure!(!chain.is_empty(), "no certificate in the chain");
    for (i, cert) in chain.iter().enumerate() {
        let which = if i == 0 {
            "the certificate".to_string()
        } else {
            format!("certificate {} of the chain", i + 1)
        };
        let (key, signature) = certificate_algorithms(cert.as_ref())
            .ok_or_else(|| anyhow::anyhow!("{which} cannot be parsed as an X.509 certificate"))?;
        anyhow::ensure!(
            key == MLDSA87_ALGID,
            "{PROFILE} needs an ML-DSA-87 certificate: {which} has {} public key",
            with_article(&algorithm_name(key))
        );
        anyhow::ensure!(
            signature == MLDSA87_ALGID,
            "{PROFILE} needs an ML-DSA-87 certificate: {which} is signed with {}",
            algorithm_name(signature)
        );
    }
    Ok(())
}

/// "an ECDSA P-256", "an RSA": the name with its article, for a message.
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "metrics",
    feature = "vcon"
))]
fn with_article(name: &str) -> String {
    let vowel_sound = name.starts_with(['E', 'R', 'M', 'a', 'e', 'i', 'o', 'u']);
    format!("{} {name}", if vowel_sound { "an" } else { "a" })
}

/// The DER contents of a certificate's public-key AlgorithmIdentifier and
/// of its signatureAlgorithm, or `None` when `der` is not a certificate.
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "metrics",
    feature = "vcon"
))]
fn certificate_algorithms(der: &[u8]) -> Option<(&[u8], &[u8])> {
    use super::der_tlv;
    let (0x30, cert, _) = der_tlv(der)? else {
        return None;
    };
    let (0x30, tbs, rest) = der_tlv(cert)? else {
        return None;
    };
    let (0x30, signature, _) = der_tlv(rest)? else {
        return None;
    };
    let mut field = tbs;
    // version [0], optional
    if field.first() == Some(&0xa0) {
        field = der_tlv(field)?.2;
    }
    // serialNumber, signature, issuer, validity, subject
    for want in [0x02, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, rest) = der_tlv(field)?;
        if tag != want {
            return None;
        }
        field = rest;
    }
    let (0x30, spki, _) = der_tlv(field)? else {
        return None;
    };
    Some((spki_algorithm(spki)?, signature))
}

/// The DER contents of the AlgorithmIdentifier at the start of a
/// SubjectPublicKeyInfo's contents (or of a whole SubjectPublicKeyInfo).
fn spki_algorithm(spki: &[u8]) -> Option<&[u8]> {
    use super::der_tlv;
    let body = match der_tlv(spki)? {
        // A whole SubjectPublicKeyInfo: step inside it.
        (0x30, inner, []) => inner,
        _ => spki,
    };
    match der_tlv(body)? {
        (0x30, algid, _) => Some(algid),
        _ => None,
    }
}

/// A readable name for an AlgorithmIdentifier's DER contents: "ML-DSA-65",
/// "ECDSA P-256", "ECDSA with SHA-384", "RSA", or its dotted OID.
pub(super) fn algorithm_name(algid: &[u8]) -> String {
    use super::der_tlv;
    let Some((0x06, oid, params)) = der_tlv(algid) else {
        return "an unreadable algorithm".to_string();
    };
    let curve = || match der_tlv(params) {
        Some((0x06, [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], _)) => " P-256",
        Some((0x06, [0x2b, 0x81, 0x04, 0x00, 0x22], _)) => " P-384",
        Some((0x06, [0x2b, 0x81, 0x04, 0x00, 0x23], _)) => " P-521",
        _ => "",
    };
    let named = match oid {
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11] => "ML-DSA-44",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12] => "ML-DSA-65",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13] if params.is_empty() => "ML-DSA-87",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13] => "ML-DSA-87 with parameters",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => return format!("ECDSA{}", curve()),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => "ECDSA with SHA-256",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => "ECDSA with SHA-384",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04] => "ECDSA with SHA-512",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => "RSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] => "RSA-PSS",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] => "RSA with SHA-256",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] => "RSA with SHA-384",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] => "RSA with SHA-512",
        [0x2b, 0x65, 0x70] => "Ed25519",
        [0x2b, 0x65, 0x71] => "Ed448",
        _ => return format!("algorithm {}", dotted(oid)),
    };
    named.to_string()
}

/// An OID's DER contents as dotted decimal.
fn dotted(oid: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for &b in oid {
        value = value
            .saturating_mul(128)
            .saturating_add(u64::from(b & 0x7f));
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = value.min(80) / 40;
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    arcs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}
