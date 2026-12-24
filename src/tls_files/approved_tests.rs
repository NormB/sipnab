// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `--tls-profile approved`: what it offers, that a real handshake refuses
//! plain X25519 and ChaCha20-Poly1305, and how the peers that still use one
//! of the two under `hybrid` are named before the default changes.

use std::sync::Arc;

use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::{DEFAULT_CIPHER_SUITES, cipher_suite, kx_group};
use rustls::pki_types::ServerName;
use rustls::{CipherSuite, ClientConnection, Connection, NamedGroup, SupportedCipherSuite};

use super::cnsa2_tests::{
    Agreed, BOTH, End, Pki, TLS12, deliver, handshake, peer_client, peer_provider, peer_server,
    pki, profile_client, sipnab_server,
};
use super::unapproved::Seen;
use super::{TlsProfile, provider_for, refusal_reason};
use crate::test_utils::capture_logs;

/// The error a fallible test returns.
type TestError = Box<dyn std::error::Error>;

/// Every group sipnab offers under `hybrid`.
const EVERY_GROUP: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519,
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];
/// The ChaCha20-Poly1305 suites a peer with an ECDSA certificate can use.
const CHACHA: &[SupportedCipherSuite] = &[
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// A CA and certificates on ECDSA P-256.
fn ecdsa() -> Result<Pki, TestError> {
    pki(
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
}

/// The end that refused, and the requirement of `approved` it names.
fn requirement(
    refused: Result<Agreed, (End, rustls::Error)>,
) -> Result<(End, Option<&'static str>), TestError> {
    match refused {
        Ok(agreed) => Err(format!("the handshake must be refused, but agreed {agreed:?}").into()),
        Err((end, e)) => Ok((end, refusal_reason(TlsProfile::Approved, &e))),
    }
}

// ---- What the profile offers ----

/// Every algorithm of the profile, so that a new one is a decision: each is
/// in a NIST standard (SP 800-38D, FIPS 203, SP 800-56A).
#[test]
fn the_profile_offers_approved_algorithms_alone() {
    let provider = provider_for(TlsProfile::Approved);
    let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        groups,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ],
        "the key-exchange groups, in order"
    );
    let suites: Vec<CipherSuite> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(
        suites,
        [
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        "the cipher suites, in order"
    );
}

/// `approved` is `hybrid` without the two, and nothing else: a peer that has
/// any other algorithm of `hybrid` keeps its connection.
#[test]
fn the_profile_is_hybrid_without_the_two_algorithms() {
    let (hybrid, approved) = (
        provider_for(TlsProfile::Hybrid),
        provider_for(TlsProfile::Approved),
    );
    let gone: Vec<NamedGroup> = hybrid
        .kx_groups
        .iter()
        .map(|g| g.name())
        .filter(|g| !approved.kx_groups.iter().any(|a| a.name() == *g))
        .collect();
    assert_eq!(gone, [NamedGroup::X25519], "the groups that go");
    let gone: Vec<CipherSuite> = hybrid
        .cipher_suites
        .iter()
        .map(|s| s.suite())
        .filter(|s| !approved.cipher_suites.iter().any(|a| a.suite() == *s))
        .collect();
    assert_eq!(
        gone,
        [
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ],
        "the cipher suites that go"
    );
}

// ---- Real handshakes ----

/// A listener refuses a client with X25519 alone, over TLS 1.3 and 1.2, and
/// the reason names the groups it needs.
#[test]
fn the_listener_refuses_a_client_with_x25519_alone() -> Result<(), TestError> {
    let pki = ecdsa()?;
    for versions in [BOTH, TLS12] {
        let peer = peer_provider(&[kx_group::X25519], DEFAULT_CIPHER_SUITES);
        let (end, reason) = requirement(handshake(
            sipnab_server(TlsProfile::Approved, &pki)?,
            peer_client(peer, versions, &pki)?,
        ))?;
        assert_eq!(end, End::Server, "the listener refuses");
        assert!(
            reason.is_some_and(|r| {
                r.contains("X25519MLKEM768, SecP256r1MLKEM768, secp256r1 or secp384r1")
            }),
            "the groups are what it needs: {reason:?}"
        );
    }
    Ok(())
}

/// A listener refuses a client with ChaCha20-Poly1305 alone, over TLS 1.3
/// and 1.2, and the reason names AES-GCM.
#[test]
fn the_listener_refuses_a_client_with_chacha20_alone() -> Result<(), TestError> {
    let pki = ecdsa()?;
    for versions in [BOTH, TLS12] {
        let (end, reason) = requirement(handshake(
            sipnab_server(TlsProfile::Approved, &pki)?,
            peer_client(peer_provider(EVERY_GROUP, CHACHA), versions, &pki)?,
        ))?;
        assert_eq!(end, End::Server, "the listener refuses");
        assert!(
            reason.is_some_and(|r| r.contains("a cipher suite with AES-GCM")),
            "the suite is what it needs: {reason:?}"
        );
    }
    Ok(())
}

/// A client that prefers the two but has others changes over by itself.
#[test]
fn a_client_that_has_more_changes_over_by_itself() -> Result<(), TestError> {
    let pki = ecdsa()?;
    let mut suites = CHACHA.to_vec();
    suites.push(cipher_suite::TLS13_AES_128_GCM_SHA256);
    let peer = peer_client(
        peer_provider(&[kx_group::X25519, kx_group::SECP256R1], &suites),
        BOTH,
        &pki,
    )?;
    let agreed = |profile| -> Result<_, TestError> {
        let agreed = handshake(sipnab_server(profile, &pki)?, Arc::clone(&peer))
            .map_err(|(end, e)| format!("{end:?}: {e}"))?;
        Ok((agreed.groups.0, agreed.suites.0))
    };
    assert_eq!(
        agreed(TlsProfile::Hybrid)?,
        (
            Some(NamedGroup::X25519.into()),
            Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256.into())
        ),
        "the client's own choice under hybrid"
    );
    assert_eq!(
        agreed(TlsProfile::Approved)?,
        (
            Some(NamedGroup::secp256r1.into()),
            Some(CipherSuite::TLS13_AES_128_GCM_SHA256.into())
        ),
        "an approved one under approved"
    );
    Ok(())
}

/// The X25519 half of the hybrid group is not offered alone: a sipnab client
/// meets no server that has nothing else.
#[test]
fn a_client_of_the_profile_meets_no_server_with_x25519_alone() -> Result<(), TestError> {
    let pki = ecdsa()?;
    let refused = handshake(
        peer_server(
            peer_provider(&[kx_group::X25519], DEFAULT_CIPHER_SUITES),
            BOTH,
            &pki,
        )?,
        profile_client(TlsProfile::Approved, &pki)?,
    );
    assert!(refused.is_err(), "nothing in common: {refused:?}");
    Ok(())
}

/// What a peer's `handshake_failure` alert is explained with; another alert
/// has another cause.
#[test]
fn a_refusal_by_the_peer_names_both_requirements() {
    let reason = |alert| refusal_reason(TlsProfile::Approved, &rustls::Error::AlertReceived(alert));
    let both = reason(rustls::AlertDescription::HandshakeFailure);
    assert!(
        both.is_some_and(|r| r.contains("AES-GCM") && r.contains("secp256r1")),
        "both requirements: {both:?}"
    );
    assert_eq!(
        reason(rustls::AlertDescription::UnknownCA),
        None,
        "an unknown CA is no matter of the profile"
    );
}

// ---- The peers named before the default changes ----

/// What the scrape would say: direction, algorithm, last use.
fn uses(seen: &Seen) -> Vec<(&'static str, &'static str, i64)> {
    seen.uses()
        .iter()
        .map(|u| (u.direction, u.algorithm, u.last_use))
        .collect()
}

/// One line for a peer and algorithm, however often it comes back; the gauge
/// has the last time of any peer.
#[test]
fn a_peer_is_logged_once_and_the_last_use_is_kept() {
    let seen = Seen::new();
    let log = capture_logs(tracing::Level::WARN, || {
        seen.note("inbound", "192.0.2.7", "X25519", 10);
        seen.note("inbound", "192.0.2.7", "X25519", 30);
        seen.note("inbound", "192.0.2.8", "X25519", 20);
        seen.note("outbound", "store.example.com", "ChaCha20-Poly1305", 40);
    });
    assert_eq!(log.matches("WARN").count(), 3, "one line each: {log}");
    assert!(
        log.contains("peer=192.0.2.7") && log.contains("--tls-profile approved"),
        "the line names the peer and the setting: {log}"
    );
    assert_eq!(
        uses(&seen),
        [
            ("inbound", "X25519", 30),
            ("outbound", "ChaCha20-Poly1305", 40)
        ],
        "the gauge"
    );
}

/// Strangers cannot fill the log or the memory: past 100, one line stands
/// for all of them.
#[test]
fn peers_past_the_bound_are_one() {
    let seen = Seen::new();
    let log = capture_logs(tracing::Level::WARN, || {
        for n in 0..300 {
            seen.note("inbound", &format!("2001:db8::{n:x}"), "X25519", n);
        }
    });
    assert_eq!(
        log.matches("WARN").count(),
        101,
        "100 named and the others: {log}"
    );
    assert!(log.contains("peer=other"), "the others' line: {log}");
    assert_eq!(uses(&seen), [("inbound", "X25519", 299)], "the last use");
}

/// Each finished handshake is read for the two algorithms: the X25519 half
/// of the hybrid group is not plain X25519, and TLS 1.2 is read too.
#[test]
fn a_handshake_that_used_either_is_noted() -> Result<(), TestError> {
    let pki = ecdsa()?;
    let noted = |groups: &[&'static dyn SupportedKxGroup],
                 suites: &[SupportedCipherSuite],
                 versions|
     -> Result<Vec<&'static str>, TestError> {
        let server = peer_server(peer_provider(groups, suites), versions, &pki)?;
        let mut server = Connection::Server(rustls::ServerConnection::new(server)?);
        let mut client = Connection::Client(ClientConnection::new(
            profile_client(TlsProfile::Hybrid, &pki)?,
            ServerName::try_from("127.0.0.1")?,
        )?);
        while client.is_handshaking() || server.is_handshaking() {
            let sent = deliver(&mut client, &mut server)?;
            let answered = deliver(&mut server, &mut client)?;
            if !sent && !answered {
                return Err("the handshake stalled".into());
            }
        }
        let seen = Seen::new();
        seen.agreed("outbound", || "127.0.0.1".to_owned(), &client);
        Ok(seen.uses().iter().map(|u| u.algorithm).collect())
    };
    let aes = &[
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    ];
    assert_eq!(
        noted(&[kx_group::X25519], aes, BOTH)?,
        ["X25519"],
        "TLS 1.3"
    );
    assert_eq!(
        noted(&[kx_group::X25519], CHACHA, TLS12)?,
        ["ChaCha20-Poly1305", "X25519"],
        "TLS 1.2, both"
    );
    assert_eq!(
        noted(&[kx_group::X25519MLKEM768], CHACHA, BOTH)?,
        ["ChaCha20-Poly1305"],
        "the cipher, and not the hybrid group's half"
    );
    assert!(
        noted(&[kx_group::X25519MLKEM768], aes, BOTH)?.is_empty(),
        "neither"
    );
    Ok(())
}
