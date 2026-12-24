// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which ApplicationData records of each TLS connection stayed unread.
//!
//! "Records offered minus records opened" is not that number. TLS 1.3 sends
//! the rest of its handshake (EncryptedExtensions, Certificate, Finished) in
//! ApplicationData framing under keys sipnab does not load, so a capture read
//! in full leaves several records unopened, and a capture that lost its first
//! message leaves one more. The record number tells the two apart: nothing on
//! the wire carries it, but the AEAD tag proves it, so the first application
//! record that opens says how many were sent before it.

use std::net::SocketAddr;

use indexmap::IndexMap;

/// Handshake records one direction of a TLS 1.3 connection sends in
/// ApplicationData framing, at most: EncryptedExtensions, CertificateRequest,
/// Certificate, CertificateVerify and Finished, with room for a certificate
/// chain that spans records.
const MAX_HANDSHAKE_RECORDS: u64 = 8;

/// Connections tracked at once. The oldest is given up past this, and what it
/// left unread stays in the total.
const MAX_CONNECTIONS: usize = 16_384;

/// A connection, whichever way its packets go: the lower endpoint first.
type Connection = (SocketAddr, SocketAddr);

/// What an opened record says about its direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OpenedRecord {
    /// The record number the tag proved.
    pub(super) sequence: u64,
    /// Whether the record belongs to a TLS 1.3 session.
    pub(super) tls13: bool,
    /// Whether it was a TLS 1.3 KeyUpdate, after which the direction counts
    /// from zero again.
    pub(super) key_update: bool,
}

/// One direction of one connection.
#[derive(Debug, Default, Clone, Copy)]
struct Flow {
    /// ApplicationData records that have not opened.
    failed: u64,
    /// Those of `failed` that arrived after the last record that opened.
    trailing: u64,
    /// Whether any record opened.
    opened: bool,
    /// Whether the session that opened one is TLS 1.3.
    tls13: bool,
    /// Records opened since the direction last began counting from zero.
    opened_in_epoch: u64,
    /// One past the highest record number opened in this epoch.
    next_sequence: u64,
    /// Record numbers earlier epochs passed over without an open.
    passed_over: u64,
}

impl Flow {
    /// Records of this direction that hold application data nobody read.
    ///
    /// `peer` is the other direction: once either opened a record, the keys of
    /// the connection are proven, and a direction that opened nothing sent
    /// nothing but its handshake.
    fn unread(&self, peer: &Self) -> u64 {
        if !self.opened {
            let handshake_only = peer.opened && peer.tls13 && self.failed <= MAX_HANDSHAKE_RECORDS;
            return if handshake_only { 0 } else { self.failed };
        }
        if !self.tls13 {
            // TLS 1.2 frames its handshake as Handshake records, so every
            // ApplicationData record that did not open is application data.
            return self.failed;
        }
        let passed_over =
            self.passed_over + self.next_sequence.saturating_sub(self.opened_in_epoch);
        (self.failed - self.trailing).min(passed_over) + self.trailing
    }
}

/// One connection's two directions and what its ServerHello chose.
#[derive(Debug, Default)]
struct ConnectionState {
    /// Lower endpoint to higher, then the reverse.
    flows: [Flow; 2],
    /// The suite, when sipnab does not decrypt it.
    undecryptable_suite: Option<u16>,
    /// Records earlier connections on the same endpoints left unread.
    earlier: u64,
}

impl ConnectionState {
    /// Unread records of the connection now on these endpoints.
    fn current(&self) -> u64 {
        self.flows[0].unread(&self.flows[1]) + self.flows[1].unread(&self.flows[0])
    }

    /// Unread records of every connection seen on these endpoints.
    fn unread(&self) -> u64 {
        self.earlier + self.current()
    }
}

/// Records left unread because their suite is one sipnab does not decrypt.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct UndecryptableSuites {
    /// The suite that left the most records unread.
    pub(super) busiest: Option<u16>,
    /// Connections that chose such a suite and left records unread.
    pub(super) connections: u64,
    /// The records those connections left unread.
    pub(super) records: u64,
}

/// The unread ApplicationData records of a run, by connection.
#[derive(Debug, Default)]
pub(super) struct UnreadRecords {
    /// State per connection, oldest first until one is given up.
    connections: IndexMap<Connection, ConnectionState, ahash::RandomState>,
    /// The run's total, kept in step so reading it costs nothing.
    total: u64,
}

impl UnreadRecords {
    /// Records of this run that hold application data nobody read.
    pub(super) fn total(&self) -> u64 {
        self.total
    }

    /// Unread records of the direction `src` to `dst`.
    pub(super) fn of_direction(&self, src: SocketAddr, dst: SocketAddr) -> u64 {
        let (key, way) = direction(src, dst);
        self.connections
            .get(&key)
            .map_or(0, |c| c.flows[way].unread(&c.flows[1 - way]))
    }

    /// The suites in this capture that sipnab does not decrypt.
    pub(super) fn undecryptable_suites(&self) -> UndecryptableSuites {
        let mut by_suite: IndexMap<u16, u64> = IndexMap::new();
        let mut found = UndecryptableSuites::default();
        for connection in self.connections.values() {
            let records = connection.current();
            if let Some(suite) = connection.undecryptable_suite
                && records > 0
            {
                found.connections += 1;
                found.records += records;
                *by_suite.entry(suite).or_default() += records;
            }
        }
        found.busiest = by_suite
            .iter()
            .max_by_key(|&(suite, records)| (*records, std::cmp::Reverse(*suite)))
            .map(|(suite, _)| *suite);
        found
    }

    /// A ServerHello went from `src` to `dst`: a new connection begins on
    /// these endpoints, on a suite sipnab does not decrypt when
    /// `undecryptable_suite` names it.
    pub(super) fn begin(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        undecryptable_suite: Option<u16>,
    ) {
        self.change(src, dst, |state, _| {
            *state = ConnectionState {
                flows: [Flow::default(); 2],
                undecryptable_suite,
                earlier: state.unread(),
            };
        });
    }

    /// A record from `src` to `dst` did not open.
    pub(super) fn failed(&mut self, src: SocketAddr, dst: SocketAddr) {
        self.change(src, dst, |state, way| {
            state.flows[way].failed += 1;
            state.flows[way].trailing += 1;
        });
    }

    /// A record from `src` to `dst` opened; `held` when it had failed before
    /// and opened on a replay.
    pub(super) fn opened(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        record: OpenedRecord,
        held: bool,
    ) {
        self.change(src, dst, |state, way| {
            let flow = &mut state.flows[way];
            if held {
                flow.failed = flow.failed.saturating_sub(1);
            }
            flow.trailing = 0;
            flow.opened = true;
            flow.tls13 = record.tls13;
            flow.opened_in_epoch += 1;
            flow.next_sequence = flow.next_sequence.max(record.sequence + 1);
            if record.key_update {
                flow.passed_over += flow.next_sequence.saturating_sub(flow.opened_in_epoch);
                flow.opened_in_epoch = 0;
                flow.next_sequence = 0;
            }
        });
    }

    /// Change the connection between `src` and `dst`, and move the total by
    /// what the change moved.
    fn change(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        apply: impl FnOnce(&mut ConnectionState, usize),
    ) {
        let (key, way) = direction(src, dst);
        if self.connections.len() >= MAX_CONNECTIONS && !self.connections.contains_key(&key) {
            // Swapped out rather than shifted: a shift moves every entry.
            self.connections.swap_remove_index(0);
        }
        let state = self.connections.entry(key).or_default();
        let before = state.unread();
        apply(state, way);
        let after = state.unread();
        self.total = (self.total + after).saturating_sub(before);
        crate::capture::note_tls_records_unread(before, after);
    }
}

/// The connection between `src` and `dst`, and which of its two flows goes
/// from `src` to `dst`.
fn direction(src: SocketAddr, dst: SocketAddr) -> (Connection, usize) {
    if src <= dst {
        ((src, dst), 0)
    } else {
        ((dst, src), 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The client and the server of the connection under test.
    fn ends() -> Result<(SocketAddr, SocketAddr), TestError> {
        Ok(("192.0.2.1:40111".parse()?, "192.0.2.2:5061".parse()?))
    }

    /// A TLS 1.3 record that opened at `sequence`.
    fn at(sequence: u64) -> OpenedRecord {
        OpenedRecord {
            sequence,
            tls13: true,
            key_update: false,
        }
    }

    /// A TLS 1.3 connection read in full leaves its handshake flights
    /// unopened, and none of them counts as unread.
    #[test]
    fn the_encrypted_handshake_of_a_read_connection_is_not_unread() -> Result<(), TestError> {
        let (client, server) = ends()?;
        let mut unread = UnreadRecords::default();
        for _ in 0..4 {
            unread.failed(server, client);
        }
        unread.failed(client, server);
        assert_eq!(unread.total(), 5, "nothing opened yet: all of it is unread");
        unread.opened(server, client, at(0), false);
        assert_eq!(unread.total(), 0, "the keys work, so both were handshakes");
        unread.opened(client, server, at(0), false);
        assert_eq!(
            unread.total(),
            0,
            "and the first message of each side opened"
        );
        Ok(())
    }

    /// The record number proves a loss: the first record to open is number 1,
    /// so number 0 went by, and one of the two that failed was it.
    #[test]
    fn a_first_record_that_opens_past_zero_leaves_the_ones_before_it_unread()
    -> Result<(), TestError> {
        let (client, server) = ends()?;
        let mut unread = UnreadRecords::default();
        unread.failed(client, server);
        unread.failed(client, server);
        unread.opened(client, server, at(1), false);
        assert_eq!(unread.total(), 1, "one application record, one Finished");
        unread.failed(client, server);
        assert_eq!(
            unread.total(),
            2,
            "a failure after the keys worked is a loss"
        );
        Ok(())
    }

    /// A capture that joined a running connection never held the records
    /// before its start, so a high first number alone counts nothing.
    #[test]
    fn records_from_before_the_capture_are_not_unread() -> Result<(), TestError> {
        let (client, server) = ends()?;
        let mut unread = UnreadRecords::default();
        unread.opened(client, server, at(5_000), false);
        assert_eq!(unread.total(), 0, "no captured record failed");
        Ok(())
    }

    /// A record held for its key stops counting once the replay opens it.
    #[test]
    fn a_held_record_that_opens_is_no_longer_unread() -> Result<(), TestError> {
        let (client, server) = ends()?;
        let mut unread = UnreadRecords::default();
        unread.failed(client, server);
        unread.failed(client, server);
        unread.opened(client, server, at(0), true);
        assert_eq!(unread.total(), 0, "the Finished is what is left");
        Ok(())
    }

    /// Every TLS 1.2 ApplicationData record is application data.
    #[test]
    fn a_tls12_record_that_fails_is_always_unread() -> Result<(), TestError> {
        let (client, server) = ends()?;
        let mut unread = UnreadRecords::default();
        let opened = OpenedRecord {
            sequence: 1,
            tls13: false,
            key_update: false,
        };
        unread.failed(client, server);
        unread.opened(client, server, opened, false);
        assert_eq!(unread.total(), 1, "TLS 1.2 hides no handshake in it");
        Ok(())
    }

    /// A KeyUpdate restarts the numbers; it neither hides an earlier loss nor
    /// invents one.
    #[test]
    fn a_key_update_keeps_the_count() -> Result<(), TestError> {
        let (client, server) = ends()?;
        let mut unread = UnreadRecords::default();
        unread.failed(client, server);
        unread.opened(client, server, at(1), false);
        let update = OpenedRecord {
            key_update: true,
            ..at(2)
        };
        unread.opened(client, server, update, false);
        unread.opened(client, server, at(0), false);
        assert_eq!(
            unread.total(),
            1,
            "the loss before the update, and no other"
        );
        Ok(())
    }

    /// A second connection on the same endpoints starts clean and keeps what
    /// the first left; the suite named is the one that left the most.
    #[test]
    fn a_reused_port_keeps_the_first_connections_records() -> Result<(), TestError> {
        let (client, server) = ends()?;
        let mut unread = UnreadRecords::default();
        unread.begin(server, client, None);
        unread.failed(client, server);
        unread.begin(server, client, Some(0x1303));
        unread.failed(client, server);
        unread.failed(server, client);
        assert_eq!(unread.total(), 3, "one of the first, two of the second");
        assert_eq!(
            unread.undecryptable_suites(),
            UndecryptableSuites {
                busiest: Some(0x1303),
                connections: 1,
                records: 2,
            },
            "only the second connection chose the suite"
        );
        Ok(())
    }

    /// The table is bounded, and a connection given up stays in the total.
    #[test]
    fn a_connection_given_up_stays_counted() -> Result<(), TestError> {
        let (_, server) = ends()?;
        let mut unread = UnreadRecords::default();
        for n in 0..=MAX_CONNECTIONS {
            let ip = std::net::Ipv4Addr::from(0xC633_6400 + u32::try_from(n / 60_000)?);
            let client = SocketAddr::from((ip, u16::try_from(n % 60_000)? + 1));
            unread.failed(client, server);
        }
        assert_eq!(unread.connections.len(), MAX_CONNECTIONS, "bounded");
        assert_eq!(
            unread.total(),
            MAX_CONNECTIONS as u64 + 1,
            "the connection given up still counts"
        );
        Ok(())
    }
}
