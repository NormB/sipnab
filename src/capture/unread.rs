// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What the input held and no answer of this run covers.
//!
//! One account, read by every surface that says whether an analysis covers the
//! whole input: the capture-quality line, `--analyze` and its two JSON forms,
//! MCP `get_capture_report`, `GET /v1/report`, a vCon's completeness note and
//! the exit status. Each used to keep its own list, and a capture that one of
//! them called incomplete was "a statement about the capture" on the next.
//!
//! Frames no decoder could read are the one part kept elsewhere, in
//! [`super::undecodable_report`], because they carry a reason each.

use super::input_limits::{InputLimit, input_limit_drops};
use super::reassembly;

/// The counters when the loaded capture last replaced another.
static REPLACED: parking_lot::Mutex<Option<UnreadInput>> = parking_lot::Mutex::new(None);

/// How much of the input was lost or left unread, by cause.
///
/// Separate counts and never a sum: each has its own remedy, which
/// [`Self::causes`] states.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnreadInput {
    /// Packets the kernel's capture buffer dropped.
    pub kernel_dropped: u64,
    /// Packets the interface or its driver dropped.
    pub interface_dropped: u64,
    /// Captured packets a stop left behind or a failed write lost.
    pub unwritten: u64,
    /// Frames the capture cut short.
    pub snapped: u64,
    /// Those of `snapped` that were cut too short to decode.
    pub snapped_undecodable: u64,
    /// Holes in TCP streams that no captured packet filled.
    pub tcp_holes: u64,
    /// The sequence space those holes spanned.
    pub tcp_hole_bytes: u64,
    /// SIP messages over TCP past the reassembly ceiling.
    pub oversize_messages: u64,
    /// WebSocket frames past the frame limit.
    pub oversize_websocket_frames: u64,
    /// IP datagrams whose later fragments never arrived.
    pub incomplete_datagrams: u64,
    /// What reached one of the fixed limits, indexed by [`InputLimit::index`].
    pub input_limits: [u64; InputLimit::COUNT],
    /// Whether a capture file or an archive was not read to its end.
    pub input_cut_short: bool,
    /// TLS records of application data that no key opened.
    pub tls_records: u64,
    /// Whether the run had a TLS key to try.
    pub tls_key_given: bool,
}

/// One cause: how many it counts, and the sentence that says what is missing
/// and what to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadCause {
    /// How many packets, frames, messages, holes or files.
    pub count: u64,
    /// The sentence, without a final stop.
    pub sentence: String,
}

impl UnreadInput {
    /// What the loaded capture lost and left unread.
    ///
    /// Final once the input has ended: reassembly gives up a datagram or a
    /// hole only then.
    #[must_use]
    pub fn observed() -> Self {
        let counted = Self::counted();
        REPLACED
            .lock()
            .map_or(counted, |before| counted.since(&before))
    }

    /// The captures read so far are replaced by another, as MCP `open_capture`
    /// does: what they lost is no part of the next one.
    pub fn capture_replaced() {
        *REPLACED.lock() = Some(Self::counted());
    }

    /// This account less an `earlier` one of the same process.
    fn since(&self, earlier: &Self) -> Self {
        Self {
            kernel_dropped: self.kernel_dropped.saturating_sub(earlier.kernel_dropped),
            interface_dropped: self
                .interface_dropped
                .saturating_sub(earlier.interface_dropped),
            unwritten: self.unwritten.saturating_sub(earlier.unwritten),
            snapped: self.snapped.saturating_sub(earlier.snapped),
            snapped_undecodable: self
                .snapped_undecodable
                .saturating_sub(earlier.snapped_undecodable),
            tcp_holes: self.tcp_holes.saturating_sub(earlier.tcp_holes),
            tcp_hole_bytes: self.tcp_hole_bytes.saturating_sub(earlier.tcp_hole_bytes),
            oversize_messages: self
                .oversize_messages
                .saturating_sub(earlier.oversize_messages),
            oversize_websocket_frames: self
                .oversize_websocket_frames
                .saturating_sub(earlier.oversize_websocket_frames),
            incomplete_datagrams: self
                .incomplete_datagrams
                .saturating_sub(earlier.incomplete_datagrams),
            input_limits: std::array::from_fn(|i| {
                self.input_limits[i].saturating_sub(earlier.input_limits[i])
            }),
            input_cut_short: self.input_cut_short && !earlier.input_cut_short,
            tls_records: self.tls_records.saturating_sub(earlier.tls_records),
            tls_key_given: self.tls_key_given,
        }
    }

    /// This process's counters, for every capture it read.
    fn counted() -> Self {
        let (kernel_dropped, interface_dropped) = super::live::kernel_drop_counts();
        let (tcp_holes, tcp_hole_bytes) = reassembly::tcp_gaps_skipped();
        let run = crate::output::run_integrity::snapshot();
        Self {
            kernel_dropped,
            interface_dropped,
            unwritten: super::unwritten_packets(),
            snapped: super::snapped_frames(),
            snapped_undecodable: super::snapped_undecodable_frames(),
            tcp_holes,
            tcp_hole_bytes,
            oversize_messages: super::sip_oversize_dropped(),
            oversize_websocket_frames: crate::pipeline::ws_oversize_frames(),
            incomplete_datagrams: reassembly::incomplete_ip_datagrams(),
            input_limits: input_limit_drops(),
            input_cut_short: run.input_lost || run.archives_cut_short,
            tls_records: super::unread_tls_records(),
            tls_key_given: super::published_tls_decrypt().is_some(),
        }
    }

    /// Every cause but the encrypted records, in the order a reader should
    /// look at them.
    ///
    /// The count is the packets, frames or messages the sentence names, so a
    /// caller can carry it as a number beside the words.
    #[must_use]
    pub fn causes(&self) -> Vec<UnreadCause> {
        let mut causes = Vec::new();
        let mut add = |count: u64, sentence: String| {
            if count > 0 {
                causes.push(UnreadCause { count, sentence });
            }
        };
        add(
            u64::from(self.input_cut_short),
            "a capture file was not read to its end, so what follows in it is in no count"
                .to_string(),
        );
        let dropped = self.kernel_dropped;
        add(
            dropped,
            format!(
                "{dropped} packet(s) dropped by the kernel capture buffer \
                 (raise -B/--buffer, narrow the BPF filter, or lower --snaplen)"
            ),
        );
        let if_dropped = self.interface_dropped;
        add(
            if_dropped,
            format!(
                "{if_dropped} packet(s) dropped by the interface or its driver \
                 (a bigger buffer cannot recover these — check the NIC and its offloads)"
            ),
        );
        let unwritten = self.unwritten;
        add(
            unwritten,
            format!(
                "{unwritten} captured packet(s) were left behind when the run stopped, or \
                 could not be written"
            ),
        );
        let (snapped, snapped_undecodable) = (self.snapped, self.snapped_undecodable);
        add(
            snapped,
            if snapped_undecodable == 0 {
                // Named as truncation, not loss: the frames arrived and
                // decoded. What is missing is payload, which is why the remedy
                // is a snaplen and not a buffer.
                format!(
                    "{snapped} frame(s) arrived truncated by the capture's snaplen \
                     (headers kept, payload cut short — raise --snaplen if you need RTP \
                     payload, audio export or a faithful -O re-emit)"
                )
            } else {
                // "Headers kept" would be false of the ones cut too short to
                // decode, and those are in no analysis.
                format!(
                    "{snapped} frame(s) arrived truncated by the capture's snaplen and \
                     {snapped_undecodable} of them were cut too short to decode at all, so \
                     nothing in those was analyzed (raise --snaplen)"
                )
            },
        );
        let (holes, hole_bytes) = (self.tcp_holes, self.tcp_hole_bytes);
        add(
            holes,
            format!(
                "{holes} hole(s) in TCP streams, {hole_bytes} byte(s) of sequence space the \
                 capture never held, were skipped: reading resumed at the next SIP message \
                 or TLS record behind each, and a message the hole cut is lost (packets the \
                 capture point missed)"
            ),
        );
        let messages = self.oversize_messages;
        add(
            messages,
            format!(
                "{messages} SIP/TCP message(s) longer than the reassembly ceiling were \
                 dropped (raise --max-tcp-buffer to keep them)"
            ),
        );
        let frames = self.oversize_websocket_frames;
        add(
            frames,
            format!(
                "{frames} WebSocket frame(s) longer than the 65536-byte frame limit were \
                 dropped, so the SIP in them was not analyzed"
            ),
        );
        // The most common cause is a capture filter that tests ports (issue
        // #926): only the first fragment of a datagram carries them, so the
        // filter passed it and dropped the rest in the kernel, which counts no
        // drop. The sentence names that cause and the clause that fixes a
        // filter of one's own.
        let datagrams = self.incomplete_datagrams;
        add(
            datagrams,
            format!(
                "{datagrams} IP datagram(s) arrived as a first fragment whose later fragments \
                 never did, so a SIP message in them is missing (a capture filter that tests \
                 ports passes only first fragments: append \"or {}\" to it, or capture without \
                 a filter)",
                super::fragment_filter::OPERATOR_FRAGMENT_CLAUSE
            ),
        );
        for limit in InputLimit::ALL {
            let dropped = self.input_limits[limit.index()];
            if let Some(sentence) = limit.missing(dropped) {
                add(dropped, sentence);
            }
        }
        causes
    }

    /// The sentence for the TLS records nobody read, or `None` when there are
    /// none.
    #[must_use]
    pub fn encrypted(&self) -> Option<UnreadCause> {
        let count = self.tls_records;
        (count > 0).then(|| UnreadCause {
            count,
            sentence: if self.tls_key_given {
                format!(
                    "{count} TLS application-data record(s) could not be decrypted with the \
                     keys this run was given, so the SIP in them was not analyzed"
                )
            } else {
                format!(
                    "at least {count} TLS application-data record(s) were not decrypted because \
                     this run was given no TLS key, so SIP in them was not analyzed (--keylog, \
                     --keylog-fd or --tls-key)"
                )
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every loss has a sentence with its own number, and none is said when
    /// nothing was lost.
    #[test]
    fn each_cause_has_one_sentence_with_its_count() {
        assert!(
            UnreadInput::default().causes().is_empty(),
            "nothing lost, nothing said"
        );
        let lost = UnreadInput {
            kernel_dropped: 101,
            interface_dropped: 102,
            unwritten: 108,
            snapped: 103,
            tcp_holes: 104,
            tcp_hole_bytes: 999,
            oversize_messages: 105,
            oversize_websocket_frames: 106,
            incomplete_datagrams: 107,
            input_limits: std::array::from_fn(|i| 201 + i as u64),
            input_cut_short: true,
            ..UnreadInput::default()
        };
        let causes = lost.causes();
        assert_eq!(
            causes.iter().map(|c| c.count).collect::<Vec<_>>(),
            [
                1, 101, 102, 108, 103, 104, 105, 106, 107, 201, 202, 204, 205, 206, 207, 208, 209,
                214
            ],
            "one cause per loss, each with its own count"
        );
        for cause in &causes[1..] {
            assert!(
                cause.sentence.starts_with(&cause.count.to_string()),
                "{cause:?}"
            );
        }
    }

    /// A capture that replaces another starts with nothing lost, and keeps what
    /// it loses itself.
    #[test]
    fn a_replaced_captures_losses_stay_behind() {
        let first = UnreadInput {
            tls_records: 9,
            tcp_holes: 2,
            input_limits: [3; InputLimit::COUNT],
            input_cut_short: true,
            ..UnreadInput::default()
        };
        assert_eq!(
            first.since(&first),
            UnreadInput::default(),
            "a new capture lost nothing yet"
        );
        let second = UnreadInput {
            tls_records: 12,
            ..first
        };
        let own = second.since(&first);
        assert_eq!(
            (own.tls_records, own.tcp_holes),
            (3, 0),
            "only what the second one left unread"
        );
        assert!(own.causes().is_empty(), "{:?}", own.causes());
    }

    /// A run with a key and a run without one name different remedies.
    #[test]
    fn unread_tls_says_whether_a_key_was_tried() {
        let unread = |tls_key_given| {
            UnreadInput {
                tls_records: 9,
                tls_key_given,
                ..UnreadInput::default()
            }
            .encrypted()
            .map(|c| c.sentence)
        };
        let keyless = unread(false).unwrap_or_default();
        assert!(
            keyless.contains("at least 9") && keyless.contains("--keylog"),
            "{keyless}"
        );
        let keyed = unread(true).unwrap_or_default();
        assert!(
            keyed.contains("9 TLS") && !keyed.contains("no TLS key"),
            "{keyed}"
        );
        assert_eq!(UnreadInput::default().encrypted(), None, "no records");
    }
}
