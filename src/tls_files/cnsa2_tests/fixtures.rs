// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The CNSA 2.0 profile with certificates made by other tools, not by rcgen:
//! the chains in `tests/fixtures/cnsa2/`, which `scripts/cnsa2-fixtures.sh`
//! regenerates in pinned containers.
//!
//! * `openssl/`: OpenSSL 3.5.10 made every key and certificate, plus an
//!   ML-DSA-65 server certificate from the same CA.
//! * `wolfclu/`: wolfCLU 0.2.0 (wolfSSL 5.9.4) made the self-signed CA
//!   certificate and the certificate requests; OpenSSL 3.5.10 made the keys
//!   and issued the leaves, because wolfCLU 0.2.0 cannot (see
//!   `scripts/cnsa2/wolfclu-chain.sh`). `expanded-only.key` is a key from
//!   `wolfssl genkey ml-dsa -level 5`.
//!
//! Counts: success 12, failure 5, edge 7.

use std::path::{Path, PathBuf};

use rustls::pki_types::CertificateDer;

use super::{
    Pki, TestError, TlsProfile, assert_profile, cnsa_peer, handshake, peer_client, sipnab_server,
    start_refusal,
};

/// One tool's fixture directory.
fn dir(tool: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cnsa2")
        .join(tool)
}

/// The certificates of one PEM fixture.
fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TestError> {
    Ok(crate::tls_files::pem_certificates(path)?)
}

/// The PKCS#8 DER of one PEM key fixture.
fn key_der(path: &Path) -> Result<Vec<u8>, TestError> {
    let pem = std::fs::read(path)?;
    let blocks = crate::tls_files::pem_blocks(&pem)?;
    let (_, der) = blocks
        .into_iter()
        .find(|(label, _)| label == "PRIVATE KEY")
        .ok_or("no PRIVATE KEY block")?;
    Ok(der)
}

/// A [`Pki`] from `tool`'s fixtures, the server leaf being `server` (a
/// `.pem` and `.key` pair). The files are copied into a new directory with
/// the key at mode 0600: a checkout leaves it 0644, which sipnab refuses.
fn fixture_pki(tool: &str, server: &str) -> Result<Pki, TestError> {
    let from = dir(tool);
    let out = tempfile::tempdir()?;
    let leaf = certs(&from.join(format!("{server}.pem")))?;
    let ca = certs(&from.join("ca.pem"))?;
    let ca_der = ca.first().ok_or("no CA certificate")?.clone();
    let cert = out.path().join("server.pem");
    let key = out.path().join("server.key");
    let ca_file = out.path().join("ca.pem");
    let mut chain_pem = std::fs::read(from.join(format!("{server}.pem")))?;
    chain_pem.extend(std::fs::read(from.join("ca.pem"))?);
    std::fs::write(&cert, chain_pem)?;
    std::fs::copy(from.join(format!("{server}.key")), &key)?;
    std::fs::copy(from.join("ca.pem"), &ca_file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    }
    let client = certs(&from.join("client.pem"))?;
    let mut chain = leaf;
    chain.push(ca_der.clone());
    let mut client_chain = client;
    client_chain.push(ca_der.clone());
    Ok(Pki {
        ca: ca_der,
        ca_file,
        cert,
        key,
        chain,
        key_der: key_der(&from.join(format!("{server}.key")))?,
        client_chain,
        #[cfg(feature = "api")]
        client_key: key_der(&from.join("client.key"))?,
        dir: out,
    })
}

/// The tools whose ML-DSA-87 chains the profile must take.
const TOOLS: [&str; 2] = ["openssl", "wolfclu"];

// ---- Success ----

/// FS1. A cnsa2 listener starts from the OpenSSL chain.
#[test]
fn s_a_listener_starts_from_the_openssl_chain() -> Result<(), TestError> {
    let pki = fixture_pki("openssl", "server")?;
    assert_eq!(
        start_refusal(&pki),
        "started",
        "a cnsa2 listener takes the OpenSSL 3.5 ML-DSA-87 chain"
    );
    Ok(())
}

/// FS2. A cnsa2 listener starts from the wolfCLU chain.
#[test]
fn s_a_listener_starts_from_the_wolfclu_chain() -> Result<(), TestError> {
    let pki = fixture_pki("wolfclu", "server")?;
    assert_eq!(
        start_refusal(&pki),
        "started",
        "a cnsa2 listener takes the wolfCLU-made ML-DSA-87 chain"
    );
    Ok(())
}

/// FS3. A profile peer completes the handshake with the OpenSSL chain:
/// ML-KEM-1024, TLS_AES_256_GCM_SHA384, TLS 1.3.
#[test]
fn s_the_openssl_chain_agrees_the_profile() -> Result<(), TestError> {
    let pki = fixture_pki("openssl", "server")?;
    let agreed = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(cnsa_peer(), super::TLS13, &pki)?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "OpenSSL chain");
    Ok(())
}

/// FS4. The same with the wolfCLU chain.
#[test]
fn s_the_wolfclu_chain_agrees_the_profile() -> Result<(), TestError> {
    let pki = fixture_pki("wolfclu", "server")?;
    let agreed = handshake(
        sipnab_server(TlsProfile::Cnsa2, &pki)?,
        peer_client(cnsa_peer(), super::TLS13, &pki)?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "wolfCLU chain");
    Ok(())
}

/// FS5. sipnab's own HTTPS client, trusting each tool's CA, completes the
/// handshake with a sipnab cnsa2 server on that tool's chain.
#[cfg(any(feature = "vcon", feature = "g729", feature = "api"))]
#[test]
fn s_sipnab_to_sipnab_on_each_tools_chain() -> Result<(), TestError> {
    for tool in TOOLS {
        let pki = fixture_pki(tool, "server")?;
        let agreed = handshake(
            sipnab_server(TlsProfile::Cnsa2, &pki)?,
            super::sipnab_client(TlsProfile::Cnsa2, &pki)?,
        )
        .map_err(|(end, e)| format!("{tool}: {end:?}: {e}"))?;
        assert_profile(&agreed, tool);
    }
    Ok(())
}

/// FS6. A cnsa2 listener that requires a client certificate takes the
/// OpenSSL client certificate.
#[cfg(feature = "api")]
#[test]
fn s_the_openssl_client_certificate_is_accepted() -> Result<(), TestError> {
    let pki = fixture_pki("openssl", "server")?;
    let agreed = handshake(
        super::sipnab_mtls_server(&pki)?,
        super::peer_client_with_cert(
            cnsa_peer(),
            &pki,
            pki.client_chain.clone(),
            pki.client_key(),
        )?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "OpenSSL client certificate");
    assert!(agreed.client_cert, "the server saw the client certificate");
    Ok(())
}

/// FS7. The same with the wolfCLU client certificate.
#[cfg(feature = "api")]
#[test]
fn s_the_wolfclu_client_certificate_is_accepted() -> Result<(), TestError> {
    let pki = fixture_pki("wolfclu", "server")?;
    let agreed = handshake(
        super::sipnab_mtls_server(&pki)?,
        super::peer_client_with_cert(
            cnsa_peer(),
            &pki,
            pki.client_chain.clone(),
            pki.client_key(),
        )?,
    )
    .map_err(|(end, e)| format!("{end:?}: {e}"))?;
    assert_profile(&agreed, "wolfCLU client certificate");
    assert!(agreed.client_cert, "the server saw the client certificate");
    Ok(())
}

/// FS8. The profile's key provider loads the OpenSSL keys (seed and
/// expanded key together).
#[test]
fn s_the_openssl_keys_load() -> Result<(), TestError> {
    let provider = super::super::provider_for(TlsProfile::Cnsa2);
    for name in ["server.key", "client.key", "ca.key"] {
        let der = key_der(&dir("openssl").join(name))?;
        provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()))
            .map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}

/// FS9. Each tool's server chain passes the own-chain check.
#[test]
fn s_each_tools_chain_passes_the_own_chain_check() -> Result<(), TestError> {
    for tool in TOOLS {
        let pki = fixture_pki(tool, "server")?;
        super::super::check_own_chain(TlsProfile::Cnsa2, &pki.chain)
            .map_err(|e| format!("{tool}: {e:#}"))?;
    }
    Ok(())
}

/// FS10. Each tool's client chain passes the same check.
#[test]
fn s_each_tools_client_chain_passes_the_own_chain_check() -> Result<(), TestError> {
    for tool in TOOLS {
        let pki = fixture_pki(tool, "server")?;
        super::super::check_own_chain(TlsProfile::Cnsa2, &pki.client_chain)
            .map_err(|e| format!("{tool}: {e:#}"))?;
    }
    Ok(())
}

/// FS11. A leaf from the wolfCLU chain verifies against the wolfCLU CA
/// alone under the profile. A trust anchor's basicConstraints is not read
/// here (rustls-webpki keeps only its subject, key and name constraints), so
/// FE7 checks that the CA says CA:TRUE.
#[test]
fn s_a_wolfclu_leaf_verifies_against_its_ca() -> Result<(), TestError> {
    use rustls::client::danger::ServerCertVerifier as _;
    let pki = fixture_pki("wolfclu", "server")?;
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        std::sync::Arc::new(pki.roots()?),
        super::super::provider_for(TlsProfile::Cnsa2),
    )
    .build()?;
    let leaf = pki.chain.first().ok_or("no leaf")?;
    verifier.verify_server_cert(
        leaf,
        &[],
        &rustls::pki_types::ServerName::try_from("localhost")?,
        &[],
        rustls::pki_types::UnixTime::now(),
    )?;
    Ok(())
}

/// FS12. A hybrid listener also starts from the OpenSSL ML-DSA-87 chain:
/// the profile adds refusals, it is not needed to serve ML-DSA.
#[test]
fn s_a_hybrid_listener_starts_from_the_openssl_chain() -> Result<(), TestError> {
    let pki = fixture_pki("openssl", "server")?;
    sipnab_server(TlsProfile::Hybrid, &pki)?;
    Ok(())
}

// ---- Failure ----

/// FF1. A cnsa2 listener refuses to start from the OpenSSL ML-DSA-65 server
/// certificate, naming ML-DSA-65.
#[test]
fn f_the_openssl_mldsa65_certificate_is_refused_at_start() -> Result<(), TestError> {
    let pki = fixture_pki("openssl", "mldsa65")?;
    let refusal = start_refusal(&pki);
    assert!(
        refusal.contains("ML-DSA-87") && refusal.contains("ML-DSA-65"),
        "names the requirement and the algorithm found: {refusal}"
    );
    Ok(())
}

/// FF2. The profile's key provider refuses the OpenSSL ML-DSA-65 key.
#[test]
fn f_the_openssl_mldsa65_key_is_refused() -> Result<(), TestError> {
    let der = key_der(&dir("openssl").join("mldsa65.key"))?;
    let err = super::super::provider_for(TlsProfile::Cnsa2)
        .key_provider
        .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()))
        .err()
        .ok_or("an ML-DSA-65 key must be refused")?
        .to_string();
    assert!(err.contains("ML-DSA-87"), "names the requirement: {err}");
    Ok(())
}

/// FF5. A cnsa2 listener with the ML-DSA-87 chain and the ML-DSA-65 key
/// refuses to start, naming the key and what it is, in the profile's own
/// words: no "unexpected error" from rustls's wrapping of the refusal.
#[test]
fn f_a_listener_with_the_mldsa65_key_names_it() -> Result<(), TestError> {
    let pki = fixture_pki("openssl", "server")?;
    // fs::copy carries the source's mode, 0644 from a git checkout; the
    // key must be 0600 to reach the profile's check.
    std::fs::copy(dir("openssl").join("mldsa65.key"), &pki.key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pki.key, std::fs::Permissions::from_mode(0o600))?;
    }
    let err = start_refusal(&pki);
    let want = format!(
        "{}: the CNSA 2.0 TLS profile (cnsa2) accepts only an ML-DSA-87 private key; \
         this key is ML-DSA-65",
        pki.key.display()
    );
    assert!(err.ends_with(&want), "the refusal is {want:?}, got {err:?}");
    assert!(
        !err.contains("unexpected error"),
        "the refusal is expected: {err}"
    );
    Ok(())
}

/// FF3. A client trusting the wolfCLU CA refuses the OpenSSL server chain:
/// the two fixture sets are separate PKIs, so each test above checks its own.
#[test]
fn f_the_wolfclu_ca_does_not_vouch_for_the_openssl_server() -> Result<(), TestError> {
    let openssl = fixture_pki("openssl", "server")?;
    let wolfclu = fixture_pki("wolfclu", "server")?;
    let result = handshake(
        sipnab_server(TlsProfile::Cnsa2, &openssl)?,
        peer_client(cnsa_peer(), super::TLS13, &wolfclu)?,
    );
    let Err((end, error)) = result else {
        return Err("a server from another CA must be refused".into());
    };
    assert_eq!(end, super::End::Client, "the client refuses: {error}");
    assert!(
        matches!(
            error,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        ),
        "unknown issuer: {error:?}"
    );
    Ok(())
}

/// FF4. A key file left at its checkout mode (world-readable) is refused
/// before it is read as a key.
#[cfg(unix)]
#[test]
fn f_a_world_readable_fixture_key_is_refused() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let pki = fixture_pki("openssl", "server")?;
    std::fs::set_permissions(&pki.key, std::fs::Permissions::from_mode(0o644))?;
    let refusal = start_refusal(&pki);
    assert!(refusal.contains("can be read by every user"), "{refusal}");
    Ok(())
}

// ---- Edge ----

/// FE1. The OpenSSL keys hold the seed and the expanded key (RFC 9881
/// "both"): an OCTET STRING of 32 bytes inside the privateKey SEQUENCE.
#[test]
fn e_the_openssl_key_holds_the_seed() -> Result<(), TestError> {
    let der = key_der(&dir("openssl").join("server.key"))?;
    let private = pkcs8_private_key(&der)?;
    let (tag, inner, _) = crate::tls_files::der_tlv(private).ok_or("privateKey")?;
    assert_eq!(tag, 0x30, "the 'both' form is a SEQUENCE");
    let (tag, seed, _) = crate::tls_files::der_tlv(inner).ok_or("seed")?;
    assert_eq!((tag, seed.len()), (0x04, 32), "a 32-byte seed first");
    Ok(())
}

/// FE2. The wolfCLU genkey key holds the expanded key alone (RFC 9881
/// expandedKey): a 4896-byte OCTET STRING, no seed.
#[test]
fn e_the_wolfclu_genkey_key_is_expanded_only() -> Result<(), TestError> {
    let der = key_der(&dir("wolfclu").join("expanded-only.key"))?;
    let private = pkcs8_private_key(&der)?;
    let (tag, expanded, _) = crate::tls_files::der_tlv(private).ok_or("privateKey")?;
    assert_eq!((tag, expanded.len()), (0x04, 4896), "expandedKey alone");
    Ok(())
}

/// FE3. The profile's key provider loads that expanded-only key (wolfSSL
/// itself cannot use it), and an ML-DSA-87 signature it makes verifies
/// under the public key aws-lc-rs derives from it.
#[test]
fn e_the_wolfclu_genkey_key_loads_and_signs() -> Result<(), TestError> {
    use rustls::SignatureScheme;
    let der = key_der(&dir("wolfclu").join("expanded-only.key"))?;
    let key = super::super::provider_for(TlsProfile::Cnsa2)
        .key_provider
        .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()))?;
    let signer = key
        .choose_scheme(&[SignatureScheme::ML_DSA_87])
        .ok_or("no ML-DSA-87 signer")?;
    let message = b"sipnab cnsa2 expanded-only key";
    let signature = signer.sign(message)?;
    let spki = key.public_key().ok_or("no public key")?;
    // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }.
    let (_, info, _) = crate::tls_files::der_tlv(spki.as_ref()).ok_or("SPKI")?;
    let (_, _, rest) = crate::tls_files::der_tlv(info).ok_or("algorithm")?;
    let (tag, bits, _) = crate::tls_files::der_tlv(rest).ok_or("subjectPublicKey")?;
    assert_eq!(tag, 0x03, "a BIT STRING");
    let public = bits.get(1..).ok_or("empty BIT STRING")?;
    assert_eq!(public.len(), 2592, "an ML-DSA-87 public key is 2592 bytes");
    let base = rustls::crypto::aws_lc_rs::default_provider();
    let (_, algs) = base
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_87)
        .ok_or("aws-lc-rs has ML-DSA-87")?;
    let alg = algs.first().ok_or("an ML-DSA-87 verifier")?;
    alg.verify_signature(public, message, &signature)
        .map_err(|_| "the signature must verify under the derived public key")?;
    let mut tampered = signature.clone();
    if let Some(b) = tampered.first_mut() {
        *b ^= 1;
    }
    assert!(
        alg.verify_signature(public, message, &tampered).is_err(),
        "a changed signature must not verify"
    );
    Ok(())
}

/// FE4. The wolfCLU CA certificate carries no subject key identifier
/// (wolfCLU 0.2.0 cannot compute one for ML-DSA) and is still taken (FS2).
#[test]
fn e_the_wolfclu_ca_has_no_subject_key_identifier() -> Result<(), TestError> {
    let ca = certs(&dir("wolfclu").join("ca.pem"))?;
    let der = ca.first().ok_or("no CA")?;
    // id-ce-subjectKeyIdentifier, 2.5.29.14.
    let ski = [0x06, 0x03, 0x55, 0x1d, 0x0e];
    assert!(
        !der.windows(ski.len()).any(|w| w == ski),
        "the wolfCLU CA has no subjectKeyIdentifier"
    );
    Ok(())
}

/// FE5. Both tools' CA certificates are self-signed ML-DSA-87: the
/// own-chain check passes on the CA alone.
#[test]
fn e_each_tools_ca_alone_passes() -> Result<(), TestError> {
    for tool in TOOLS {
        let ca = certs(&dir(tool).join("ca.pem"))?;
        super::super::check_own_chain(TlsProfile::Cnsa2, &ca)
            .map_err(|e| format!("{tool}: {e:#}"))?;
    }
    Ok(())
}

/// FE6. The ML-DSA-65 leaf under the ML-DSA-87 CA is refused for the leaf,
/// not the CA: the refusal names the server certificate.
#[test]
fn e_the_mldsa65_refusal_names_the_leaf() -> Result<(), TestError> {
    let pki = fixture_pki("openssl", "mldsa65")?;
    let err = super::super::check_own_chain(TlsProfile::Cnsa2, &pki.chain)
        .err()
        .ok_or("must be refused")?;
    let text = format!("{err:#}");
    assert!(
        text.contains("the certificate has an ML-DSA-65 public key"),
        "names the leaf, not a chain position: {text}"
    );
    Ok(())
}

/// FE7. Each tool's CA certificate says CA:TRUE in its basicConstraints,
/// and each leaf says CA:FALSE. wolfCLU 0.2.0 writes CA:FALSE for
/// "CA:TRUE,pathlen:0", so this reads the extension itself rather than
/// relying on a verifier's path building (FS11).
#[test]
fn e_each_ca_says_ca_true_and_each_leaf_ca_false() -> Result<(), TestError> {
    for tool in TOOLS {
        for (file, want) in [
            ("ca.pem", true),
            ("server.pem", false),
            ("client.pem", false),
        ] {
            let certs = certs(&dir(tool).join(file))?;
            let der = certs.first().ok_or("no certificate")?;
            assert_eq!(
                basic_constraints_ca(der)?,
                want,
                "{tool}/{file}: basicConstraints cA"
            );
        }
    }
    Ok(())
}

/// The cA field of a certificate's basicConstraints extension: false
/// when the extension is absent or the field is left at its default.
fn basic_constraints_ca(cert: &[u8]) -> Result<bool, TestError> {
    use crate::tls_files::der_tlv;
    // id-ce-basicConstraints, 2.5.29.19.
    const OID: &[u8] = &[0x55, 0x1d, 0x13];
    let (_, certificate, _) = der_tlv(cert).ok_or("Certificate")?;
    let (_, mut tbs, _) = der_tlv(certificate).ok_or("tbsCertificate")?;
    // The extensions are the [3] EXPLICIT field, the last of tbsCertificate.
    let mut wrapped = None;
    while let Some((tag, contents, rest)) = der_tlv(tbs) {
        if tag == 0xa3 {
            wrapped = Some(contents);
        }
        tbs = rest;
    }
    let Some(wrapped) = wrapped else {
        return Ok(false);
    };
    let (_, mut extensions, _) = der_tlv(wrapped).ok_or("Extensions")?;
    while let Some((_, extension, rest)) = der_tlv(extensions) {
        extensions = rest;
        let (_, oid, mut fields) = der_tlv(extension).ok_or("extnID")?;
        if oid != OID {
            continue;
        }
        // An optional critical BOOLEAN, then the extnValue OCTET STRING.
        let (mut tag, mut value, after) = der_tlv(fields).ok_or("extnValue")?;
        if tag == 0x01 {
            fields = after;
            (tag, value, _) = der_tlv(fields).ok_or("extnValue")?;
        }
        if tag != 0x04 {
            return Err("extnValue is not an OCTET STRING".into());
        }
        let (_, constraints, _) = der_tlv(value).ok_or("BasicConstraints")?;
        // cA BOOLEAN DEFAULT FALSE: DER omits it when false.
        return Ok(matches!(der_tlv(constraints), Some((0x01, [v], _)) if *v != 0));
    }
    Ok(false)
}

/// The privateKey OCTET STRING's contents of a PKCS#8 key.
fn pkcs8_private_key(der: &[u8]) -> Result<&[u8], TestError> {
    let (_, info, _) = crate::tls_files::der_tlv(der).ok_or("PrivateKeyInfo")?;
    let (_, _, rest) = crate::tls_files::der_tlv(info).ok_or("version")?;
    let (_, _, rest) = crate::tls_files::der_tlv(rest).ok_or("algorithm")?;
    let (tag, private, _) = crate::tls_files::der_tlv(rest).ok_or("privateKey")?;
    if tag != 0x04 {
        return Err("privateKey is not an OCTET STRING".into());
    }
    Ok(private)
}
