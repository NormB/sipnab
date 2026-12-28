// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What sipnab refused, dropped or gave up because the input reached one of
//! its fixed limits.
//!
//! Whoever can send a packet past the capture point chooses how deep it
//! nests, how many parts it comes in and how many keys, tags and offers it
//! names. Each of those has a limit, a named constant beside the code that
//! applies it. A limit that is reached in silence reads as a quiet network, so
//! every one is counted here, and the counts have two readers:
//! `sipnab_input_limit_drops_total{limit}` on `/metrics`, and, for the limits
//! whose drops leave something out of the analysis, the account in
//! `crate::capture::unread`.
//!
//! None of these is an operator setting. Ordinary traffic does not come near
//! them, except that a busy site with SRTP may learn more keys in a few hours
//! than are held; what goes then is the key longest without use.

use std::sync::atomic::{AtomicU64, Ordering};

/// One fixed limit on what the input can make sipnab hold or do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum InputLimit {
    /// TURN ChannelData directly inside ChannelData.
    NestedChannelData,
    /// Data held behind a hole in a TCP stream when its buffer was full.
    HeldTcpData,
    /// An SDES key past `crate::rtp::srtp::MAX_LEARNED_SRTP_KEYS`.
    SrtpKeys,
    /// An SDES key dropped before its call had the time to use it, or past
    /// `crate::rtp::srtp::MAX_KEYS_PER_SDP`. [`Self::SrtpKeys`] counts it too.
    SrtpKeysUnused,
    /// A packet that came before `crate::rtp::srtp::SrtpContext` could afford
    /// to try the key that opens its stream.
    SrtpKeyTries,
    /// Bytes after a TLS record that begin no record.
    TlsRemainder,
    /// An exchange that left a timeline at
    /// `crate::sip::sdp_timeline::MAX_SDP_EXCHANGES_PER_DIALOG`.
    SdpExchanges,
    /// A fork past `crate::sip::dialog::MAX_FORKED_ANSWERS_PER_DIALOG`.
    ForkedAnswers,
    /// A datagram past `super::reassembly::MAX_FRAGMENTS_PER_DATAGRAM`.
    IpFragments,
    /// An IP fragment that carries no data.
    EmptyIpFragments,
    /// An address pair past the ones a TLS session remembers.
    TlsLockonPairs,
    /// A HEP connection refused, or closed while it was quiet to make room.
    HepConnections,
    /// A clock rate in SDP that the format it names cannot have.
    RtpClockRates,
    /// A manager-interface sighting past `crate::security::ami::MAX_AMI_SIGHTINGS`.
    AmiSightings,
    /// An event whose exec hook got a shortened value, by the bound of
    /// `crate::security::hook_env`.
    HookValues,
}

/// Drops by limit, indexed by [`InputLimit::index`].
///
/// Process-global for the reason `super::reassembly::reassembly_timeouts` is:
/// every capture thread and every `--cores` worker meets these limits, and a
/// scrape asks about the run.
static DROPPED: [AtomicU64; InputLimit::COUNT] = [const { AtomicU64::new(0) }; InputLimit::COUNT];

impl InputLimit {
    /// How many limits there are.
    pub const COUNT: usize = Self::ALL.len();

    /// Every limit, in the order of [`Self::index`].
    pub const ALL: [Self; 15] = [
        Self::NestedChannelData,
        Self::HeldTcpData,
        Self::SrtpKeys,
        Self::SrtpKeysUnused,
        Self::SrtpKeyTries,
        Self::TlsRemainder,
        Self::SdpExchanges,
        Self::ForkedAnswers,
        Self::IpFragments,
        Self::EmptyIpFragments,
        Self::TlsLockonPairs,
        Self::HepConnections,
        Self::RtpClockRates,
        Self::AmiSightings,
        Self::HookValues,
    ];

    /// The limit's place in [`Self::ALL`] and in a table of counts.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The value of the `limit` label on `/metrics`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NestedChannelData => "nested_channel_data",
            Self::HeldTcpData => "held_tcp_data",
            Self::SrtpKeys => "srtp_keys",
            Self::SrtpKeysUnused => "srtp_keys_unused",
            Self::SrtpKeyTries => "srtp_key_tries",
            Self::TlsRemainder => "tls_remainder",
            Self::SdpExchanges => "sdp_exchanges",
            Self::ForkedAnswers => "forked_answers",
            Self::IpFragments => "ip_fragments",
            Self::EmptyIpFragments => "empty_ip_fragments",
            Self::TlsLockonPairs => "tls_lockon_pairs",
            Self::HepConnections => "hep_connections",
            Self::RtpClockRates => "rtp_clock_rates",
            Self::AmiSightings => "ami_sightings",
            Self::HookValues => "hook_values",
        }
    }

    /// What `count` drops at this limit left out of the analysis, or `None`
    /// for a limit whose drops leave nothing out, or that another line of the
    /// same account already says.
    #[must_use]
    pub fn missing(self, count: u64) -> Option<String> {
        match self {
            Self::NestedChannelData => Some(format!(
                "{count} datagram(s) held TURN ChannelData inside ChannelData, which no relay \
                 sends, and were not read further"
            )),
            Self::SrtpKeysUnused => Some(format!(
                "{count} SRTP key(s) from SDP were dropped before a packet had used them, so the \
                 audio of their calls may not be decrypted"
            )),
            Self::SrtpKeyTries => Some(format!(
                "{count} SRTP packet(s) came before sipnab had tried the key that opens their \
                 stream, so their audio was not decrypted"
            )),
            Self::TlsRemainder => Some(format!(
                "{count} time(s) the bytes after a TLS record began no record and were dropped, \
                 so what they held was not decrypted"
            )),
            Self::SdpExchanges => Some(format!(
                "{count} SDP offer(s), answer(s) or transfer(s) are not on the timeline of their \
                 dialog, which was full and keeps the first and the newest"
            )),
            Self::ForkedAnswers => Some(format!(
                "{count} answer(s) from further forks of a call came after its list of forks \
                 was full and are not on it"
            )),
            Self::IpFragments => Some(format!(
                "{count} IP datagram(s) came in more fragments than sipnab holds for one and \
                 were dropped"
            )),
            // Beside the line that counts every hole, which says reading
            // resumed at the next message. For these it did not wait for one.
            Self::HeldTcpData => Some(format!(
                "{count} hole(s) in TCP streams were given up because the data held behind them \
                 was at its limit, and reading resumed where that data begins"
            )),
            Self::AmiSightings => Some(format!(
                "{count} sighting(s) of an Asterisk manager interface were between address \
                 pairs past the most sipnab lists, and are not in its findings"
            )),
            // The SRTP key dropped is the one longest without use, so as a rule
            // that of a call that ended, and no media is known to be lost with
            // it. A TLS record that never opens is counted as one, an empty
            // fragment held nothing, a HEP connection is no part of the
            // captured traffic, a stream whose offered clock rate was not
            // taken is analyzed at its codec's own, and a value is whole
            // everywhere but in its hook.
            Self::SrtpKeys
            | Self::EmptyIpFragments
            | Self::TlsLockonPairs
            | Self::HepConnections
            | Self::RtpClockRates
            | Self::HookValues => None,
        }
    }

    /// Count `n` drops at this limit.
    pub(crate) fn note(self, n: u64) {
        super::tally(&DROPPED[self.index()], n);
    }

    /// Count one drop, and return the run's total when it is due a WARN line,
    /// by the rule of `super::tally_warning_due`.
    pub(crate) fn note_warning_due(self) -> Option<u64> {
        super::tally_warning_due(&DROPPED[self.index()], 1)
    }

    /// What `work` adds to this limit's count on this thread.
    #[cfg(test)]
    pub(crate) fn counted_during(self, work: impl FnOnce()) -> u64 {
        let ((), ledger) = super::test_ledger::counting(work);
        ledger.of(&DROPPED[self.index()])
    }
}

/// Drops by limit since the process started, indexed by [`InputLimit::index`].
#[must_use]
pub fn input_limit_drops() -> [u64; InputLimit::COUNT] {
    std::array::from_fn(|i| DROPPED[i].load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each limit sits where its index says, under a label of its own.
    #[test]
    fn every_limit_has_its_own_place_and_label() {
        let mut labels = std::collections::HashSet::new();
        for (place, limit) in InputLimit::ALL.into_iter().enumerate() {
            assert_eq!(limit.index(), place, "{limit:?}");
            assert!(labels.insert(limit.label()), "{} twice", limit.label());
        }
    }
}
