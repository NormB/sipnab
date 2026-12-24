// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The peers whose connections used plain X25519 or ChaCha20-Poly1305.
//!
//! `--tls-profile hybrid` offers both and the coming default, `approved`,
//! neither. Until the default changes, an operator reads here which peers to
//! look at first: one line in the log for each peer and algorithm. A gauge in
//! the scrape says when either was last seen. It names no peer, because a
//! `metrics`-scoped token must not read the addresses of the estate.
//!
//! Every endpoint reads its connection once the handshake is done: the
//! listeners through [`accepted`], the clients through [`connected`]. What
//! another process of the run uses (the vCon forwarder, a subcommand) is in
//! that process's log only.

use std::collections::BTreeMap;

use parking_lot::Mutex;
use rustls::{CipherSuite, NamedGroup};

use crate::output::prometheus::TlsUnapprovedUse;

/// The most pairs of peer and algorithm that get a line of their own. Anyone
/// who can reach a listener can finish a handshake, so without a bound a
/// stranger could fill the memory and the log.
const NAMED: usize = 100;

/// What stands for every peer after the first [`NAMED`].
const OTHERS: &str = "other";

/// The name of `group` when `approved` does not offer it but `hybrid` does.
fn group_name(group: NamedGroup) -> Option<&'static str> {
    (group == NamedGroup::X25519).then_some("X25519")
}

/// The name of `suite`'s cipher when `approved` does not offer it but
/// `hybrid` does.
fn cipher_name(suite: CipherSuite) -> Option<&'static str> {
    matches!(
        suite,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    )
    .then_some("ChaCha20-Poly1305")
}

/// Each direction, peer and algorithm seen, and when last, in seconds since
/// 1970.
#[derive(Debug)]
pub(super) struct Seen(Mutex<BTreeMap<(&'static str, String, &'static str), i64>>);

/// What this process has seen.
static SEEN: Seen = Seen::new();

impl Seen {
    /// Nothing seen yet.
    pub(super) const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// Notes that a connection with `peer` used `algorithm` at `now`.
    /// Whether this is the first time for the pair, which is then logged.
    pub(super) fn note(
        &self,
        direction: &'static str,
        peer: &str,
        algorithm: &'static str,
        now: i64,
    ) -> bool {
        let mut key = (direction, peer.to_owned(), algorithm);
        let peer = {
            let mut seen = self.0.lock();
            if seen.len() >= NAMED && !seen.contains_key(&key) {
                OTHERS.clone_into(&mut key.1);
            }
            if let Some(at) = seen.get_mut(&key) {
                *at = now;
                return false;
            }
            let peer = key.1.clone();
            seen.insert(key, now);
            peer
        };
        tracing::warn!(
            %peer,
            direction,
            algorithm,
            "a TLS connection used an algorithm that --tls-profile approved, the default of a \
             coming release, does not offer: see \
             https://sipnab.com/docs/post-quantum-tls/#the-coming-default"
        );
        true
    }

    /// [`Self::note`] for what one finished handshake agreed.
    pub(super) fn agreed(
        &self,
        direction: &'static str,
        peer: impl FnOnce() -> String,
        connection: &rustls::CommonState,
    ) {
        let group = connection
            .negotiated_key_exchange_group()
            .and_then(|g| group_name(g.name()));
        let cipher = connection
            .negotiated_cipher_suite()
            .and_then(|s| cipher_name(s.suite()));
        if group.is_none() && cipher.is_none() {
            return;
        }
        let peer = peer();
        let now = chrono::Utc::now().timestamp();
        for algorithm in [group, cipher].into_iter().flatten() {
            self.note(direction, &peer, algorithm, now);
        }
    }

    /// When each algorithm was last used in each direction, for the scrape.
    pub(super) fn uses(&self) -> Vec<TlsUnapprovedUse> {
        let mut uses: Vec<TlsUnapprovedUse> = Vec::new();
        for (&(direction, _, algorithm), &last_use) in self.0.lock().iter() {
            match uses
                .iter_mut()
                .find(|u| u.direction == direction && u.algorithm == algorithm)
            {
                Some(u) => u.last_use = u.last_use.max(last_use),
                None => uses.push(TlsUnapprovedUse {
                    direction,
                    algorithm,
                    last_use,
                }),
            }
        }
        uses
    }
}

/// Notes what a connection a listener took agreed with `peer`.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
pub(crate) fn accepted(peer: Option<std::net::IpAddr>, connection: &rustls::ServerConnection) {
    SEEN.agreed(
        "inbound",
        || {
            peer.map_or_else(
                || "unknown".to_owned(),
                |peer| peer.to_canonical().to_string(),
            )
        },
        connection,
    );
}

/// Notes what a connection sipnab made to `server` agreed.
#[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
pub(crate) fn connected(
    server: &rustls::pki_types::ServerName<'_>,
    connection: &rustls::ClientConnection,
) {
    SEEN.agreed("outbound", || server.to_str().into_owned(), connection);
}

/// What this process has seen, for the scrape.
pub(crate) fn uses() -> Vec<TlsUnapprovedUse> {
    SEEN.uses()
}
