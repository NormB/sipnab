// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `--no-classical-tls`, `[tls] allow_classical_tls = false`: only a key
//! exchange with ML-KEM (FIPS 203), as a listener and as a client. And a
//! listener with two certificates, one with an ML-DSA key (FIPS 204).

use std::path::PathBuf;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{DEFAULT_CIPHER_SUITES, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, Connection, NamedGroup, ServerConfig};

use super::cnsa2_tests::{
    BOTH, End, Pki, TLS12, deliver, handshake, peer_client, peer_provider, peer_server, pki,
    profile_client, sipnab_server,
};
use super::{TlsProfile, TlsRules, describe_for, provider_for, refusal_reason};

/// The error a fallible test returns.
type TestError = Box<dyn std::error::Error>;

/// `profile` without a classical key exchange.
fn strict(profile: TlsProfile) -> TlsRules {
    TlsRules {
        profile,
        allow_classical: false,
    }
}

/// The two profiles the setting changes.
const PROFILES: [TlsProfile; 2] = [TlsProfile::Hybrid, TlsProfile::Approved];

/// The classical groups sipnab offers under `hybrid`.
const CLASSICAL: &[&dyn SupportedKxGroup] =
    &[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];

fn ecdsa() -> Result<Pki, TestError> {
    pki(
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
}

// ---- The key exchange ----

/// What is left: the two groups with ML-KEM and TLS 1.3 suites, which are
/// the profile's own. `cnsa2` stays as it is.
#[test]
fn only_ml_kem_groups_and_tls_13_suites_are_left() {
    for profile in PROFILES {
        let (all, left) = (provider_for(profile), provider_for(strict(profile)));
        let groups: Vec<NamedGroup> = left.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            [NamedGroup::X25519MLKEM768, NamedGroup::secp256r1MLKEM768,],
            "{profile}: the groups, in order"
        );
        let suites = |p: &CryptoProvider| -> Vec<_> {
            p.cipher_suites
                .iter()
                .filter(|s| s.tls13().is_some())
                .map(|s| s.suite())
                .collect()
        };
        assert_eq!(suites(&left), suites(&all), "{profile}: the suites");
        assert_eq!(
            suites(&left).len(),
            left.cipher_suites.len(),
            "{profile}: no suite of TLS 1.2"
        );
    }
    let groups = |rules: TlsRules| -> Vec<NamedGroup> {
        provider_for(rules)
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect()
    };
    assert_eq!(
        groups(strict(TlsProfile::Cnsa2)),
        groups(TlsProfile::Cnsa2.into()),
        "cnsa2 has no classical group to leave out"
    );
}

/// A peer whose one group with ML-KEM is SecP256r1MLKEM768 agrees on it,
/// not on the classical group it has too, while classical peers may still
/// connect: as the listener's client and as sipnab's server.
#[test]
fn a_peer_with_the_p256_hybrid_alone_agrees_on_it() -> Result<(), TestError> {
    let pki = ecdsa()?;
    let peer = || {
        peer_provider(
            &[kx_group::SECP256R1MLKEM768, kx_group::SECP256R1],
            DEFAULT_CIPHER_SUITES,
        )
    };
    let group = Some(u16::from(NamedGroup::secp256r1MLKEM768));
    for profile in PROFILES {
        for (side, agreed) in [
            (
                "listener",
                handshake(
                    sipnab_server(profile, &pki)?,
                    peer_client(peer(), BOTH, &pki)?,
                ),
            ),
            (
                "client",
                handshake(
                    peer_server(peer(), BOTH, &pki)?,
                    profile_client(profile, &pki)?,
                ),
            ),
        ] {
            let agreed = agreed.map_err(|(end, e)| format!("{profile}, {side}: {end:?}: {e}"))?;
            assert_eq!(
                agreed.groups,
                (group, group),
                "{profile}, sipnab as the {side}"
            );
        }
    }
    Ok(())
}

/// A listener refuses a client that has only classical groups, over TLS 1.3
/// and 1.2, and one that has TLS 1.2 alone; the reason names the setting and
/// what it requires.
#[test]
fn a_listener_refuses_a_client_without_ml_kem() -> Result<(), TestError> {
    let pki = ecdsa()?;
    for profile in PROFILES {
        for (groups, versions) in [(CLASSICAL, BOTH), (CLASSICAL, TLS12)] {
            let refused = handshake(
                sipnab_server(strict(profile), &pki)?,
                peer_client(peer_provider(groups, DEFAULT_CIPHER_SUITES), versions, &pki)?,
            );
            let (end, e) = refused.err().ok_or("a classical client was let in")?;
            assert_eq!(end, End::Server, "the listener refuses");
            let said = describe_for(strict(profile), &e);
            assert!(
                said.contains("--no-classical-tls")
                    && said.contains("allow_classical_tls = false")
                    && said.contains("SecP256r1MLKEM768"),
                "{profile}: {said}"
            );
            assert_eq!(
                refusal_reason(TlsProfile::Hybrid, &e),
                None,
                "without the setting it is no reason"
            );
        }
    }
    Ok(())
}

/// A client refuses a server that has only classical groups or only TLS 1.2,
/// and names the setting.
#[test]
fn a_client_refuses_a_server_without_ml_kem() -> Result<(), TestError> {
    let pki = ecdsa()?;
    for profile in PROFILES {
        for versions in [BOTH, TLS12] {
            let refused = handshake(
                peer_server(
                    peer_provider(CLASSICAL, DEFAULT_CIPHER_SUITES),
                    versions,
                    &pki,
                )?,
                profile_client(strict(profile), &pki)?,
            );
            assert!(refused.is_err(), "a classical server was taken");
            // The server ends it, so the client has its alert.
            for alert in [
                rustls::AlertDescription::HandshakeFailure,
                rustls::AlertDescription::ProtocolVersion,
            ] {
                let said = refusal_reason(strict(profile), &rustls::Error::AlertReceived(alert));
                assert!(
                    said.is_some_and(|r| r.contains("--no-classical-tls")),
                    "{profile}, {alert:?}: {said:?}"
                );
            }
        }
    }
    Ok(())
}

/// Each of the two groups alone is enough, as a listener and as a client.
#[test]
fn a_peer_with_any_ml_kem_group_connects() -> Result<(), TestError> {
    let pki = ecdsa()?;
    let groups: [&'static dyn SupportedKxGroup; 2] =
        [kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768];
    for profile in PROFILES {
        for group in groups {
            let peer = || peer_provider(&[group], DEFAULT_CIPHER_SUITES);
            for agreed in [
                handshake(
                    sipnab_server(strict(profile), &pki)?,
                    peer_client(peer(), BOTH, &pki)?,
                ),
                handshake(
                    peer_server(peer(), BOTH, &pki)?,
                    profile_client(strict(profile), &pki)?,
                ),
            ] {
                let agreed = agreed.map_err(|(end, e)| format!("{end:?}: {e}"))?;
                assert_eq!(
                    agreed.groups.0,
                    Some(group.name().into()),
                    "{profile}: the group"
                );
            }
        }
    }
    Ok(())
}

// ---- Two certificates ----

/// The files of two pairs, one certificate and key after the other.
fn files_of(pairs: &[&Pki]) -> Result<(tempfile::TempDir, PathBuf, PathBuf), TestError> {
    let dir = tempfile::tempdir()?;
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    let all = |of: fn(&Pki) -> &PathBuf| -> Result<String, TestError> {
        Ok(pairs
            .iter()
            .map(|pki| std::fs::read_to_string(of(pki)))
            .collect::<Result<String, _>>()?)
    };
    std::fs::write(&cert, all(|pki| &pki.cert)?)?;
    std::fs::write(&key, all(|pki| &pki.key)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((dir, cert, key))
}

/// A listener's configuration from the files of `pairs`.
fn server_of(rules: impl Into<TlsRules>, pairs: &[&Pki]) -> Result<Arc<ServerConfig>, TestError> {
    let (_dir, cert, key) = files_of(pairs)?;
    Ok(super::server_config_for(
        rules,
        &cert,
        &key,
        "test TLS",
        ("--test-tls-cert", "--test-tls-key"),
        Vec::new(),
        None,
    )?)
}

/// The chain that `server` presents to `client`.
fn presented(
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
) -> Result<Vec<CertificateDer<'static>>, TestError> {
    let mut server = Connection::Server(rustls::ServerConnection::new(server)?);
    let mut client = Connection::Client(ClientConnection::new(
        client,
        ServerName::try_from("127.0.0.1")?,
    )?);
    while client.is_handshaking() || server.is_handshaking() {
        let sent = deliver(&mut client, &mut server)?;
        let answered = deliver(&mut server, &mut client)?;
        if !sent && !answered {
            return Err("the handshake stalled".into());
        }
    }
    Ok(client
        .peer_certificates()
        .ok_or("no certificate")?
        .iter()
        .map(|c| c.clone().into_owned())
        .collect())
}

/// A client that checks ML-DSA gets that certificate; one that does not, or
/// that has TLS 1.2 alone, gets the classical one. The order in the files
/// does not matter, and each gets its own chain whole.
#[test]
fn each_client_gets_the_certificate_it_can_check() -> Result<(), TestError> {
    let (new, old) = (
        pki(&rcgen::PKCS_ML_DSA_65, &rcgen::PKCS_ML_DSA_65)?,
        ecdsa()?,
    );
    let every = || {
        let base = rustls::crypto::aws_lc_rs::default_provider();
        peer_provider(&base.kx_groups, &base.cipher_suites)
    };
    let no_ml_dsa = || {
        // rustls takes a `'static` list; a test may leak one.
        let mut algorithms = every().signature_verification_algorithms;
        algorithms.mapping = Box::leak(
            algorithms
                .mapping
                .iter()
                .filter(|(scheme, _)| {
                    use rustls::SignatureScheme as S;
                    ![S::ML_DSA_44, S::ML_DSA_65, S::ML_DSA_87].contains(scheme)
                })
                .copied()
                .collect::<Box<[_]>>(),
        );
        Arc::new(CryptoProvider {
            signature_verification_algorithms: algorithms,
            ..(*every()).clone()
        })
    };
    for pairs in [[&new, &old], [&old, &new]] {
        for rules in PROFILES
            .map(TlsRules::from)
            .into_iter()
            .chain([strict(TlsProfile::Hybrid)])
        {
            let server = server_of(rules, &pairs)?;
            assert_eq!(
                presented(Arc::clone(&server), peer_client(every(), BOTH, &new)?)?,
                new.chain,
                "{rules}: a client with ML-DSA"
            );
            assert_eq!(
                presented(Arc::clone(&server), peer_client(no_ml_dsa(), BOTH, &old)?)?,
                old.chain,
                "{rules}: a client without ML-DSA"
            );
            if rules.allow_classical {
                let old_suites: Vec<_> = DEFAULT_CIPHER_SUITES
                    .iter()
                    .filter(|s| s.tls13().is_none())
                    .copied()
                    .collect();
                let tls12 = peer_provider(&every().kx_groups, &old_suites);
                assert_eq!(
                    presented(server, peer_client(tls12, TLS12, &old)?)?,
                    old.chain,
                    "{rules}: a client with TLS 1.2 alone"
                );
            }
        }
    }
    Ok(())
}

/// The start warns of either certificate that has run out, by its kind, in
/// either order in the file: an expired one is not hidden by the other.
#[test]
fn the_start_warns_of_either_certificate_that_has_run_out() -> Result<(), TestError> {
    let made = |alg: &'static rcgen::SignatureAlgorithm, until: i32| {
        let key = rcgen::KeyPair::generate_for(alg)?;
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])?;
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(until, 1, 1);
        let cert = params.self_signed(&key)?.pem();
        Ok::<_, TestError>((cert, key.serialize_pem()))
    };
    const ML_DSA: &str = "the ML-DSA certificate in";
    const CLASSICAL: &str = "the classical certificate in";
    for (new_until, old_until) in [(2021, 4000), (4000, 2021), (2021, 2021), (4000, 4000)] {
        let new = made(&rcgen::PKCS_ML_DSA_65, new_until)?;
        let old = made(&rcgen::PKCS_ECDSA_P256_SHA256, old_until)?;
        for [one, two] in [[&new, &old], [&old, &new]] {
            let dir = tempfile::tempdir()?;
            let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
            std::fs::write(&cert, format!("{}{}", one.0, two.0))?;
            std::fs::write(&key, format!("{}{}", one.1, two.1))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
            }
            let mut built = None;
            let said = crate::test_utils::capture_logs(tracing::Level::WARN, || {
                built = Some(super::server_config_for(
                    TlsProfile::Hybrid,
                    &cert,
                    &key,
                    "test TLS",
                    ("--test-tls-cert", "--test-tls-key"),
                    Vec::new(),
                    None,
                ));
            });
            built.ok_or("not run")??;
            for (which, until) in [(ML_DSA, new_until), (CLASSICAL, old_until)] {
                assert_eq!(
                    said.contains(which),
                    until == 2021,
                    "{which}, until {until}: {said}"
                );
            }
        }
    }
    Ok(())
}

/// What is not one certificate of each kind with its key stops the listener,
/// and the message names the setting and what is wrong.
#[test]
fn two_pairs_that_are_not_one_of_each_kind_are_refused() -> Result<(), TestError> {
    let (new, old, other) = (
        pki(&rcgen::PKCS_ML_DSA_65, &rcgen::PKCS_ML_DSA_65)?,
        ecdsa()?,
        ecdsa()?,
    );
    let new87 = pki(&rcgen::PKCS_ML_DSA_87, &rcgen::PKCS_ML_DSA_87)?;
    let refused = |rules: TlsRules, pairs: &[&Pki]| -> Result<String, TestError> {
        Ok(server_of(rules, pairs)
            .err()
            .ok_or("the listener was built")?
            .to_string())
    };
    for (pairs, why) in [
        (&[&old, &other][..], "both private keys are classical"),
        (&[&new, &new87], "both private keys are for ML-DSA"),
        (&[&old, &new, &other], "there are 3 private keys"),
    ] {
        let said = refused(TlsProfile::Hybrid.into(), pairs)?;
        assert!(
            said.contains(why) && said.contains("--test-tls-cert"),
            "{why}: {said}"
        );
    }
    let said = refused(TlsProfile::Cnsa2.into(), &[&new87, &old])?;
    assert!(
        said.contains("ML-DSA-87 certificate"),
        "cnsa2 takes no classical certificate beside the other: {said}"
    );

    // A key whose certificate is not in the file.
    let (_dir, cert, key) = files_of(&[&new, &old])?;
    std::fs::copy(&new.cert, &cert)?;
    let said = super::server_config_for(
        TlsProfile::Hybrid,
        &cert,
        &key,
        "test TLS",
        ("--test-tls-cert", "--test-tls-key"),
        Vec::new(),
        None,
    )
    .err()
    .ok_or("a key without its certificate was taken")?
    .to_string();
    assert!(said.contains("is no certificate's in the file"), "{said}");
    Ok(())
}
