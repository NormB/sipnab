// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The terms of the `problems` filter, and the reason each gives for a call.
//!
//! `--problems` selects a call when one of the terms here is true for it, and
//! [`reasons`] says which: one sentence for each true term, with the figure,
//! the limit it passed and the packet it was read from. A term's filter text
//! and its sentence stand in one place, so a call cannot be listed for a
//! reason that nothing names.

use super::dialog::{DialogState, SipDialog};
use super::dsl::AliasThresholds;
use super::message::SipMessage;
use crate::capture::packet::FrameRef;
use crate::rtp::bands::AudioLimits;
use crate::rtp::diagnosis::MediaDiagnosis;
use crate::rtp::stream::RtpStream;

/// One condition of the `problems` filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Term {
    /// The dialog's state is `Failed`.
    Failed,
    /// Audio in one direction only.
    OneWay,
    /// A stream's loss is bad.
    Loss,
    /// A stream's jitter is bad.
    Jitter,
    /// Audio from an address no SDP named.
    NatMismatch,
    /// Too many retransmissions.
    Retransmits,
    /// A slow first ring.
    Pdd,
    /// Another codec each way.
    Codec,
    /// Another packet length each way.
    Ptime,
    /// Another payload type each way, for one codec.
    PayloadType,
    /// One direction much shorter than the other.
    Duration,
    /// Audio long after the answer.
    LateMedia,
}

/// Why a call is listed, for one term of the filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    /// What is wrong, with its figure and the limit it reached.
    pub fact: String,
    /// What stands behind it: the stream or header, and the packet. It
    /// follows `fact` as it is; empty when there is nothing to name.
    pub source: String,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.fact)?;
        f.write_str(&self.source)
    }
}

impl From<String> for Reason {
    /// A reason with nothing behind it to name.
    fn from(fact: String) -> Self {
        Self {
            fact,
            source: String::new(),
        }
    }
}

impl Term {
    /// Every term, in the order of the filter text and of the reasons.
    const ALL: [Self; 12] = [
        Self::Failed,
        Self::OneWay,
        Self::Loss,
        Self::Jitter,
        Self::NatMismatch,
        Self::Retransmits,
        Self::Pdd,
        Self::Codec,
        Self::Ptime,
        Self::PayloadType,
        Self::Duration,
        Self::LateMedia,
    ];

    /// The term as filter text.
    fn filter(self, t: &AliasThresholds) -> String {
        match self {
            Self::Failed => "state == 'Failed'".to_string(),
            Self::OneWay => "one_way == true".to_string(),
            Self::Loss => format!("rtp.loss {}", from_limit(t.loss_pct)),
            Self::Jitter => format!("rtp.jitter {}", from_limit(t.jitter_ms)),
            Self::NatMismatch => "nat_mismatch == true".to_string(),
            Self::Retransmits => format!("retransmits > {}", t.retransmits),
            Self::Pdd => format!("pdd > {:?}", t.pdd_secs),
            Self::Codec => "codec_asymmetry == true".to_string(),
            Self::Ptime => "ptime_asymmetry == true".to_string(),
            Self::PayloadType => "payload_asymmetry == true".to_string(),
            Self::Duration => "duration_asymmetry == true".to_string(),
            Self::LateMedia => "late_media == true".to_string(),
        }
    }

    /// Why `call` is listed under this term, or `None` when the term is not
    /// true for it.
    fn reason(self, call: &Call<'_>, t: &AliasThresholds) -> Option<Reason> {
        let Call {
            dialog,
            streams,
            diag,
        } = call;
        match self {
            Self::Failed => (*dialog.state() == DialogState::Failed).then(|| failure(dialog)),
            Self::OneWay => diag.one_way_audio.then(|| {
                let packets: u64 = streams.iter().map(|s| s.packet_count).sum();
                Reason {
                    fact: "Audio in one direction only".to_string(),
                    source: streams.first().map_or_else(String::new, |s| {
                        format!(
                            ": {}, {packets} packets, none came back{}",
                            path(s),
                            first_packet(s)
                        )
                    }),
                }
            }),
            Self::Loss => {
                let s = worst(streams, RtpStream::loss_percent)?;
                let mut reason = bad_loss(s, t.audio())?;
                reason.source.push_str(&first_packet(s));
                Some(reason)
            }
            Self::Jitter => {
                let s = worst(streams, |s| s.jitter)?;
                let mut reason = bad_jitter(s, t.audio())?;
                reason.source.push_str(&first_packet(s));
                Some(reason)
            }
            Self::NatMismatch => diag.nat_mismatch.then(|| {
                let came = diag.actual_media.as_deref().unwrap_or("another address");
                let Some(said) = diag.sdp_media.as_deref() else {
                    return format!("Audio came from {came}, which no SDP names").into();
                };
                let offer = dialog.messages.iter().find(|m| {
                    m.carries_sdp()
                        && std::str::from_utf8(&m.body).is_ok_and(|b| {
                            b.lines()
                                .any(|l| l.starts_with("c=") && l.split(' ').any(|w| w == said))
                        })
                });
                Reason {
                    fact: format!("Audio came from {came}, the SDP says {said} in c="),
                    source: packet_of(offer),
                }
            }),
            Self::Retransmits => {
                let count = dialog.timing.total_retransmits();
                (count > t.retransmits).then(|| {
                    let repeated = dialog.messages.iter().find(|m| m.is_retransmission);
                    Reason {
                        fact: format!("{count} retransmissions, too many above {}", t.retransmits),
                        source: format!(
                            ": {}{}",
                            retransmitted_methods(dialog),
                            packet_as(repeated.and_then(|m| m.frame.as_ref()), "first packet")
                        ),
                    }
                })
            }
            Self::Pdd => {
                let secs = dialog.timing.pdd_ms()? as f64 / 1000.0;
                (secs > t.pdd_secs).then(|| {
                    let ringing = dialog
                        .messages
                        .iter()
                        .find(|m| Some(m.timestamp) == dialog.timing.ringing_at && !m.is_request);
                    Reason {
                        fact: format!(
                            "Slow setup: {secs:.1} s to the first {}, slow above {} s",
                            ringing.and_then(|m| m.status_code).unwrap_or(180),
                            t.pdd_secs
                        ),
                        source: packet_of(ringing),
                    }
                })
            }
            Self::Codec => diag.codec_asymmetry.as_ref().map(|c| {
                format!(
                    "Different codecs: {} one way, {} the other",
                    c.a_codec, c.b_codec
                )
                .into()
            }),
            Self::Ptime => diag.ptime_asymmetry.as_ref().map(|p| {
                format!(
                    "Different packet lengths: {} ms one way, {} ms the other",
                    p.a_ptime_ms, p.b_ptime_ms
                )
                .into()
            }),
            Self::PayloadType => diag.payload_type_asymmetry.as_ref().map(|p| {
                format!(
                    "Different payload types for one codec: {} one way, {} the other",
                    p.a_pt, p.b_pt
                )
                .into()
            }),
            Self::Duration => diag.duration_asymmetry.as_ref().map(|d| {
                format!(
                    "One direction is shorter: {:.1} s and {:.1} s of audio",
                    d.a_duration_sec, d.b_duration_sec
                )
                .into()
            }),
            Self::LateMedia => diag.late_media.as_ref().map(|l| {
                let answer = dialog
                    .messages
                    .iter()
                    .find(|m| Some(m.timestamp) == dialog.timing.answered_at && !m.is_request);
                Reason {
                    fact: format!(
                        "Audio began {:.1} s after the 200 OK",
                        l.delay_after_200_ok_ms as f64 / 1000.0
                    ),
                    source: packet_of(answer),
                }
            }),
        }
    }
}

/// What the terms of one call are read from.
struct Call<'a> {
    /// The call.
    dialog: &'a SipDialog,
    /// Its audio.
    streams: &'a [&'a RtpStream],
    /// The diagnosis of that audio, the one the filter reads.
    diag: &'a MediaDiagnosis,
}

/// The `problems` filter: every term, joined with `OR`.
pub(super) fn filter_text(t: &AliasThresholds) -> String {
    Term::ALL.map(|term| term.filter(t)).join(" OR ")
}

/// The comparison of [`crate::rtp::bands::AudioLimits`] as filter text: bad
/// from the limit on, and with a limit of 0 anything above it.
fn from_limit(limit: f64) -> String {
    if limit > 0.0 {
        format!(">= {limit:?}")
    } else {
        "> 0.0".to_string()
    }
}

/// Why `--problems` lists a call: one reason for each term of the filter
/// that is true for it, in the order of the filter, or nothing for a call the
/// filter does not select.
///
/// `diag` is [`crate::rtp::diagnosis::diagnose_call`] of the same call, which
/// is what the filter reads.
#[must_use]
pub fn reasons(
    dialog: &SipDialog,
    streams: &[&RtpStream],
    diag: &MediaDiagnosis,
    t: &AliasThresholds,
) -> Vec<Reason> {
    let call = Call {
        dialog,
        streams,
        diag,
    };
    Term::ALL
        .iter()
        .filter_map(|term| term.reason(&call, t))
        .collect()
}

/// What is bad about the audio of `stream`: a sentence for its loss and one
/// for its jitter, each only from its limit on.
#[must_use]
pub fn audio_faults(stream: &RtpStream, limits: AudioLimits) -> Vec<String> {
    bad_loss(stream, limits)
        .into_iter()
        .chain(bad_jitter(stream, limits))
        .map(|reason| reason.to_string())
        .collect()
}

/// The sentence for a loss that is bad.
fn bad_loss(stream: &RtpStream, limits: AudioLimits) -> Option<Reason> {
    Some(Reason {
        fact: limits.bad_loss(stream.loss_percent())?,
        source: format!(
            ": {}, {} of {} packets missing",
            path(stream),
            stream.lost_packets,
            stream.packet_count + stream.lost_packets,
        ),
    })
}

/// The sentence for a jitter that is bad.
fn bad_jitter(stream: &RtpStream, limits: AudioLimits) -> Option<Reason> {
    Some(Reason {
        fact: limits.bad_jitter(stream.jitter)?,
        source: format!(": {}, {} packets", path(stream), stream.packet_count),
    })
}

/// The stream with the highest `value`.
fn worst<'a>(streams: &[&'a RtpStream], value: fn(&RtpStream) -> f64) -> Option<&'a RtpStream> {
    streams
        .iter()
        .copied()
        .max_by(|a, b| value(a).total_cmp(&value(b)))
}

/// What a failed call was answered with, and the header that explains it.
fn failure(dialog: &SipDialog) -> Reason {
    let what = if dialog.method == super::SipMethod::Invite {
        "The call".to_string()
    } else {
        format!("The {}", dialog.method.as_str())
    };
    let answer = dialog
        .final_status_code()
        .and_then(|code| dialog.messages.iter().find(|m| m.status_code == Some(code)));
    let Some(answer) = answer else {
        return format!("{what} failed").into();
    };
    let header = answer
        .header("Reason")
        .map_or_else(String::new, |reason| format!(", Reason: {reason}"));
    Reason {
        fact: format!("{what} failed: {}", answer.label()),
        source: header + &packet_of(Some(answer)),
    }
}

/// The methods sent again, the most frequent first: `INVITE 3, BYE 1`.
fn retransmitted_methods(dialog: &SipDialog) -> String {
    let mut counts: std::collections::BTreeMap<&str, u32> = std::collections::BTreeMap::new();
    for (transaction, count) in &dialog.timing.retransmit_counts {
        let method = transaction.rsplit(' ').next().unwrap_or(transaction);
        *counts.entry(method).or_default() += count;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    counts
        .iter()
        .map(|(method, count)| format!("{method} {count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `RTP <source> -> <destination>`.
fn path(stream: &RtpStream) -> String {
    format!("RTP {} -> {}", stream.key.src, stream.key.dst)
}

/// ` (first packet FILE#N)` of a stream, or nothing without a frame.
fn first_packet(stream: &RtpStream) -> String {
    packet_as(stream.first_frame.as_ref(), "first packet")
}

/// ` (packet FILE#N)` of a message, or nothing without a frame.
fn packet_of(message: Option<&SipMessage>) -> String {
    packet_as(message.and_then(|m| m.frame.as_ref()), "packet")
}

/// ` (<name> FILE#N)`, the short form `--show-frame` takes.
fn packet_as(frame: Option<&FrameRef>, name: &str) -> String {
    frame.map_or_else(String::new, |f| {
        format!(" ({name} {}#{})", f.source, f.origin.ordinal)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::packet::{FrameOrigin, FrameSource};
    use crate::rtp::diagnosis::{CaptureMedia, diagnose_call};
    use crate::rtp::parser::RtpHeader;
    use crate::rtp::quality::MosDelay;
    use crate::rtp::stream::StreamKey;
    use crate::sip::dsl::FilterExpr;
    use chrono::TimeDelta;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Packet `ordinal` of `calls.pcap`.
    fn frame(ordinal: u64) -> Option<FrameRef> {
        Some(FrameRef {
            source: "calls.pcap".into(),
            origin: FrameOrigin {
                ordinal,
                digest: None,
                verifiable: true,
            },
            kind: FrameSource::Wire,
            bytes: None,
        })
    }

    /// A call and its audio.
    struct Fixture {
        dialog: SipDialog,
        streams: Vec<RtpStream>,
    }

    impl Fixture {
        /// The reasons at the limits `t`.
        fn reasons_at(&self, t: &AliasThresholds) -> Vec<String> {
            let streams: Vec<_> = self.streams.iter().collect();
            let diag = diagnose_call(&self.dialog, &streams, CaptureMedia::Observed);
            let found = reasons(&self.dialog, &streams, &diag, t);
            found.iter().map(ToString::to_string).collect()
        }

        /// The reasons at the built-in limits.
        fn reasons(&self) -> Vec<String> {
            self.reasons_at(&AliasThresholds::default())
        }

        /// Whether the filter text `filter` selects the call.
        fn matches(&self, filter: &str) -> Result<bool, TestError> {
            let streams: Vec<_> = self.streams.iter().collect();
            Ok(FilterExpr::parse(filter)?.matches_dialog(
                &self.dialog,
                &streams,
                CaptureMedia::Observed,
                MosDelay::unknown(),
            ))
        }
    }

    /// 100 PCMU packets of 20 ms from `src` to `dst`, begun with the answer.
    fn stream(
        src: &str,
        dst: &str,
        begun: chrono::DateTime<chrono::Utc>,
    ) -> Result<RtpStream, TestError> {
        let key = StreamKey {
            ssrc: 7,
            src: src.parse()?,
            dst: dst.parse()?,
            session: 0,
        };
        let header = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 0,
            ssrc: 7,
            payload_offset: 12,
        };
        let mut s = RtpStream::new(key, &header, begun);
        s.codec = Some("PCMU".to_string());
        s.clock_rate = 8000;
        s.packet_count = 100;
        s.last_seen = begun + TimeDelta::milliseconds(20 * 99);
        s.first_frame = frame(40);
        Ok(s)
    }

    /// An answered call without a fault: 192.0.2.1 calls 192.0.2.2, with
    /// audio both ways from the answer on. Message N is packet N.
    fn healthy() -> Result<Fixture, TestError> {
        let mut messages = crate::test_utils::sdp_call("reasons@example.com")?;
        for (n, m) in (0u64..).zip(messages.iter_mut()) {
            m.frame = frame(n);
        }
        let mut messages = messages.into_iter();
        let invite = messages.next().ok_or("an INVITE")?;
        let mut dialog = SipDialog::new(&invite).ok_or("a dialog")?;
        let method = dialog.method.clone();
        crate::sip::timing::update_timing(&mut dialog.timing, &invite, &method);
        for m in messages {
            crate::sip::dialog::update_state(&mut dialog, &m);
            crate::sip::timing::update_timing(&mut dialog.timing, &m, &method);
            dialog.messages.push(m);
        }
        let begun = dialog.timing.answered_at.ok_or("an answer")?;
        let streams = vec![
            stream("192.0.2.1:16384", "192.0.2.2:20000", begun)?,
            stream("192.0.2.2:20000", "192.0.2.1:16384", begun)?,
        ];
        Ok(Fixture { dialog, streams })
    }

    /// An INVITE answered with 503 and a `Reason` header.
    fn refused() -> Result<Fixture, TestError> {
        let mut fixture = healthy()?;
        let invite = fixture.dialog.messages.first().ok_or("an INVITE")?.clone();
        let mut dialog = SipDialog::new(&invite).ok_or("a dialog")?;
        let raw = crate::test_utils::build_sip_message(
            "SIP/2.0 503 Service Unavailable",
            &[
                "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-i",
                "From: <sip:a@example.com>;tag=1",
                "To: <sip:b@example.com>;tag=2",
                "Call-ID: reasons@example.com",
                "CSeq: 1 INVITE",
                "Reason: Q.850;cause=34",
            ],
            b"",
        );
        let mut answer = crate::sip::parser::parse_sip(
            &raw,
            invite.timestamp,
            invite.dst_addr,
            invite.src_addr,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )?;
        answer.frame = frame(19);
        crate::sip::dialog::update_state(&mut dialog, &answer);
        dialog.messages.push(answer);
        fixture.dialog = dialog;
        fixture.streams.clear();
        Ok(fixture)
    }

    /// A fixture with `change` made to the healthy call.
    fn with(change: impl FnOnce(&mut Fixture)) -> Result<Fixture, TestError> {
        let mut fixture = healthy()?;
        change(&mut fixture);
        Ok(fixture)
    }

    /// One call for each term, with the sentence it gets.
    fn one_call_per_term() -> Result<Vec<(Term, Fixture, &'static str)>, TestError> {
        let nat = {
            let mut fixture = healthy()?;
            let begun = fixture.streams[0].first_seen;
            fixture.streams[1] = stream("203.0.113.9:20000", "192.0.2.1:16384", begun)?;
            fixture
                .streams
                .push(stream("192.0.2.1:16384", "203.0.113.9:20000", begun)?);
            fixture
        };
        Ok(vec![
            (
                Term::Failed,
                refused()?,
                "The call failed: 503 Service Unavailable, Reason: Q.850;cause=34 \
                 (packet calls.pcap#19)",
            ),
            (
                Term::OneWay,
                with(|f| f.streams.truncate(1))?,
                "Audio in one direction only: RTP 192.0.2.1:16384 -> 192.0.2.2:20000, 100 \
                 packets, none came back (first packet calls.pcap#40)",
            ),
            (
                Term::Loss,
                with(|f| f.streams[1].lost_packets = 25)?,
                "Loss 20.0 %, bad from 5 %: RTP 192.0.2.2:20000 -> 192.0.2.1:16384, 25 of 125 \
                 packets missing (first packet calls.pcap#40)",
            ),
            (
                Term::Jitter,
                with(|f| f.streams[0].jitter = 62.0)?,
                "Jitter 62.0 ms, bad from 50 ms: RTP 192.0.2.1:16384 -> 192.0.2.2:20000, 100 \
                 packets (first packet calls.pcap#40)",
            ),
            (
                Term::NatMismatch,
                nat,
                "Audio came from 203.0.113.9, the SDP says 192.0.2.2 in c= (packet calls.pcap#3)",
            ),
            (
                Term::Retransmits,
                with(|f| {
                    let counts = &mut f.dialog.timing.retransmit_counts;
                    counts.insert("1 INVITE".to_string(), 3);
                    counts.insert("2 BYE".to_string(), 1);
                    f.dialog.messages[5].is_retransmission = true;
                })?,
                "4 retransmissions, too many above 3: INVITE 3, BYE 1 (first packet calls.pcap#5)",
            ),
            (
                Term::Pdd,
                with(|f| {
                    let late = f.dialog.messages[2].timestamp + TimeDelta::milliseconds(12_200);
                    f.dialog.messages[2].timestamp = late;
                    f.dialog.timing.ringing_at = Some(late);
                })?,
                "Slow setup: 12.4 s to the first 180, slow above 11 s (packet calls.pcap#2)",
            ),
            (
                Term::Codec,
                with(|f| f.streams[1].codec = Some("G729".to_string()))?,
                "Different codecs: PCMU one way, G729 the other",
            ),
            (
                Term::Ptime,
                with(|f| {
                    let s = &mut f.streams[1];
                    s.packet_count = 67;
                    s.last_seen = s.first_seen + TimeDelta::milliseconds(30 * 66);
                })?,
                "Different packet lengths: 20 ms one way, 30 ms the other",
            ),
            (
                Term::PayloadType,
                with(|f| f.streams[1].payload_type = 96)?,
                "Different payload types for one codec: 0 one way, 96 the other",
            ),
            (
                Term::Duration,
                with(|f| {
                    let s = &mut f.streams[0];
                    s.packet_count = 500;
                    s.last_seen = s.first_seen + TimeDelta::milliseconds(20 * 499);
                })?,
                "One direction is shorter: 10.0 s and 2.0 s of audio",
            ),
            (
                Term::LateMedia,
                with(|f| {
                    for s in &mut f.streams {
                        s.first_seen += TimeDelta::milliseconds(4_200);
                        s.last_seen += TimeDelta::milliseconds(4_200);
                    }
                })?,
                "Audio began 4.2 s after the 200 OK (packet calls.pcap#3)",
            ),
        ])
    }

    /// Each fault has its sentence, and no other one: the figure, the limit
    /// and the packet a reader can look at.
    #[test]
    fn each_fault_is_said_with_its_figure_and_its_packet() -> Result<(), TestError> {
        assert_eq!(
            healthy()?.reasons(),
            Vec::<String>::new(),
            "a healthy call has no reason"
        );
        let calls = one_call_per_term()?;
        let terms: Vec<_> = calls.iter().map(|(term, _, _)| *term).collect();
        assert_eq!(terms, Term::ALL, "a term without a call here is untested");
        for (term, fixture, sentence) in calls {
            assert_eq!(fixture.reasons(), [sentence], "{term:?}");
        }
        Ok(())
    }

    /// A reason stands exactly when its term of the filter is true, for every
    /// call and every term: the list never explains a call by something the
    /// filter did not look at, nor lists one in silence.
    #[test]
    fn a_reason_stands_when_and_only_when_its_term_matches() -> Result<(), TestError> {
        let t = AliasThresholds::default();
        for (fault, fixture, _) in one_call_per_term()? {
            let streams: Vec<_> = fixture.streams.iter().collect();
            let diag = diagnose_call(&fixture.dialog, &streams, CaptureMedia::Observed);
            let call = Call {
                dialog: &fixture.dialog,
                streams: &streams,
                diag: &diag,
            };
            for term in Term::ALL {
                assert_eq!(
                    term.reason(&call, &t).is_some(),
                    fixture.matches(&term.filter(&t))?,
                    "{term:?} on the call with the fault {fault:?}"
                );
            }
            assert!(
                fixture.matches("problems").is_err(),
                "an alias is no expression"
            );
            assert!(fixture.matches(&filter_text(&t))?, "{fault:?}");
        }
        assert!(
            !healthy()?.matches(&filter_text(&t))?,
            "the filter leaves a healthy call out"
        );
        Ok(())
    }

    /// A figure at the limit is bad, on the list and in the filter, and with a
    /// limit of 0 a call without loss stays out.
    #[test]
    fn a_figure_at_the_limit_is_listed() -> Result<(), TestError> {
        let at = with(|f| f.streams[0].lost_packets = 25)?;
        for (limit, listed) in [(20.0, true), (20.1, false), (0.0, true)] {
            let t = AliasThresholds {
                loss_pct: limit,
                ..AliasThresholds::default()
            };
            assert_eq!(!at.reasons_at(&t).is_empty(), listed, "limit {limit}");
            assert_eq!(at.matches(&filter_text(&t))?, listed, "limit {limit}");
            assert!(healthy()?.reasons_at(&t).is_empty(), "limit {limit}");
            assert!(!healthy()?.matches(&filter_text(&t))?, "limit {limit}");
        }
        Ok(())
    }

    /// A failure names the request it answered when that is not a call, and a
    /// message without a frame names no packet.
    #[test]
    fn a_failed_registration_is_not_called_a_call() -> Result<(), TestError> {
        let mut fixture = refused()?;
        fixture.dialog.method = crate::sip::SipMethod::Register;
        for m in &mut fixture.dialog.messages {
            m.frame = None;
        }
        let reasons = fixture.reasons();
        let first = reasons.first().ok_or("a reason")?;
        assert!(
            first.starts_with("The REGISTER failed") && !first.contains("packet"),
            "{first}"
        );
        Ok(())
    }
}
