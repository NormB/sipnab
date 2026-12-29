// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Saving whole calls, signaling and audio: the packets of the chosen calls,
//! copied out of the capture files the run read. `--save-calls`, the TUI's
//! save dialog and MCP's `export_capture` write their files here.
//!
//! Which calls a filter chooses is known only once every packet is read, so
//! the packets cannot be written on the way past, as `-O` writes them. The
//! run reads its files a second time instead and copies the frames the first
//! read put into the chosen calls:
//!
//! - a SIP message by the pointer to its frame,
//! - RTP, telephone events included, by the stream it was counted in,
//! - RTCP by the addresses and the SSRC of such a stream, unless the packet
//!   also names a stream of another call.
//!
//! A frame is copied only when it holds that message and nothing else. A UDP
//! packet can hold a second message behind the first, a TCP segment can end
//! one call's message and begin another's, a TLS record needs keys that open
//! every call, and a fragment is not a message, so a message from one of those
//! is rebuilt as one UDP packet
//! ([`build_synthetic_packet`](crate::output::synthetic::build_synthetic_packet)).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, TimeDelta, Utc};
use crossbeam_channel::RecvTimeoutError;

use crate::annotate::Notes;
use crate::annotate::pcapng::EpbComment;
use crate::capture::channel::{PacketRx, packet_channel_batched};
use crate::capture::file::SecondRead;
use crate::capture::parse::{ParsedPacket, TransportProto, parse_packet};
use crate::capture::{Packet, PcapExportMode, PcapWriter, PcapWriterOptions};
use crate::rtp::stream::{RtpStream, StreamKey};
use crate::rtp::stream_store::StreamStore;
use crate::sip::SipMessage;
use crate::sip::dialog::SipDialog;

/// The interface name rebuilt packets carry in the file, so a reader can tell
/// them from copied ones (`frame.interface_name` in Wireshark).
const REBUILT: &str = "rebuilt by sipnab";

/// How long before a stream's first packet and after its last an RTCP packet
/// still belongs to it: a report follows the media by up to one interval.
const RTCP_MARGIN: TimeDelta = TimeDelta::seconds(10);

/// From the first packet of something to its last.
type Span = (DateTime<Utc>, DateTime<Utc>);

/// The codecs an SDP bound to a stream's payload types: number, name, rate.
type Rtpmap<'a> = &'a [(u8, String, u32)];

/// Where the packets go.
#[derive(Debug)]
pub(crate) struct Target<'a> {
    /// The file, always pcapng: one file can then hold frames of several link
    /// types, and say what it is.
    pub(crate) path: &'a Path,
    /// What wrote it, for the file's own comment.
    pub(crate) via: &'a str,
    /// Whether a file already there is replaced.
    pub(crate) create: crate::new_file::CreateMode,
    /// The operator's notes, each written on the packet of its message.
    pub(crate) notes: Option<&'a Notes>,
}

/// What a save wrote, and what it could not.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Saved {
    /// The file.
    path: PathBuf,
    /// Calls chosen.
    pub(crate) calls: usize,
    /// SIP messages, the rebuilt ones included.
    pub(crate) messages: u64,
    /// SIP messages written as a rebuilt packet.
    pub(crate) rebuilt: u64,
    /// RTP packets, telephone events included.
    pub(crate) rtp: u64,
    /// RTP packets that carry a telephone event (a DTMF digit).
    pub(crate) events: u64,
    /// RTCP packets.
    pub(crate) rtcp: u64,
    /// RTCP packets about a chosen call left out, because they also name a
    /// stream of another one.
    pub(crate) shared_rtcp: u64,
    /// RTP packets the first read counted in the chosen calls and the second
    /// did not find.
    pub(crate) missing_rtp: u64,
    /// RTP streams of the capture that no call claims, so no save holds them.
    pub(crate) unlinked_streams: usize,
    /// RTP packets of those streams.
    pub(crate) unlinked_rtp: u64,
}

impl Saved {
    /// What the file lacks, as one sentence, or `None` when it lacks nothing.
    pub(crate) fn gap(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.missing_rtp > 0 {
            parts.push(format!(
                "{} RTP packet(s) of the saved calls were not found again in the capture",
                self.missing_rtp
            ));
        }
        if self.shared_rtcp > 0 {
            parts.push(format!(
                "{} RTCP packet(s) also report on a stream that is not of the saved calls, so \
                 they are not in the file",
                self.shared_rtcp
            ));
        }
        if self.unlinked_streams > 0 {
            parts.push(format!(
                "{} RTP stream(s) with {} packet(s) belong to no call sipnab knows, so they are \
                 not in the file",
                self.unlinked_streams, self.unlinked_rtp
            ));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

impl std::fmt::Display for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Saved {} call(s) to '{}': {} SIP message(s), {} RTP packet(s) ({} telephone-event), \
             {} RTCP packet(s)",
            self.calls,
            self.path.display(),
            self.messages,
            self.rtp,
            self.events,
            self.rtcp
        )?;
        if self.rebuilt > 0 {
            write!(f, "; {} message(s) rebuilt as UDP packets", self.rebuilt)?;
        }
        Ok(())
    }
}

/// What to do with one packet of the second read.
#[derive(Debug)]
enum Part<'a> {
    /// It is not of a chosen call.
    None,
    /// The one SIP message in it is.
    Message(Vec<&'a SipMessage>),
    /// These messages are, and the frame is not theirs alone.
    Rebuild(Vec<&'a SipMessage>),
    /// Media of a chosen call.
    Rtp {
        /// It carries a telephone event.
        event: bool,
    },
    /// A report about media of a chosen call.
    Rtcp,
    /// A report about media of a chosen call and of another one.
    SharedRtcp,
}

/// A stream whose reports can travel between two sockets.
#[derive(Debug)]
struct Reported {
    /// The stream's own SSRC, which a report about it names.
    ssrc: u32,
    /// When such a report can travel.
    span: Span,
    /// It is of a chosen call.
    chosen: bool,
}

/// The chosen calls, by what names their packets.
#[derive(Debug, Default)]
struct Wanted<'a> {
    /// Messages by the source and the ordinal of their frame. Taken out as
    /// they are written.
    messages: HashMap<&'a str, HashMap<u64, Vec<&'a SipMessage>>>,
    /// Messages of no frame, from a stored vCon container.
    frameless: Vec<&'a SipMessage>,
    /// Streams by SSRC and socket pair. Several calls can use one key in
    /// turn, each in its own span.
    rtp: HashMap<StreamKey, Vec<(Span, Option<Rtpmap<'a>>)>>,
    /// The streams whose reports travel between two sockets, for each pair of
    /// sockets a chosen stream uses.
    rtcp: HashMap<(SocketAddr, SocketAddr), Vec<Reported>>,
    /// RTP packets the first read counted in these streams.
    rtp_packets: u64,
}

impl<'a> Wanted<'a> {
    /// The index of the packets of `chosen`; `store` holds their streams and
    /// those of every other call.
    fn new(chosen: &[(&'a SipDialog, Vec<&'a RtpStream>)], store: &'a StreamStore) -> Self {
        let mut wanted = Self::default();
        for (dialog, streams) in chosen {
            for msg in &dialog.messages {
                match &msg.frame {
                    Some(frame) => wanted
                        .messages
                        .entry(&frame.source)
                        .or_default()
                        .entry(frame.origin.ordinal)
                        .or_default()
                        .push(msg),
                    None => wanted.frameless.push(msg),
                }
            }
            for stream in streams {
                wanted.add_stream(stream, store.negotiated_rtpmap(&stream.key));
            }
        }
        let keys: HashSet<&StreamKey> = chosen
            .iter()
            .flat_map(|(_, streams)| streams.iter().map(|s| &s.key))
            .collect();
        for stream in store.iter().filter(|s| !keys.contains(&s.key)) {
            for pair in report_paths(stream) {
                if let Some(reported) = wanted.rtcp.get_mut(&pair) {
                    reported.push(Reported {
                        ssrc: stream.key.ssrc,
                        span: report_span(stream),
                        chosen: false,
                    });
                }
            }
        }
        wanted
    }

    /// Take in a stream of a chosen call, with the codecs its SDP bound.
    fn add_stream(&mut self, stream: &RtpStream, rtpmap: Option<Rtpmap<'a>>) {
        let StreamKey { ssrc, src, dst, .. } = stream.key;
        self.rtp
            .entry(StreamKey::new(ssrc, src, dst))
            .or_default()
            .push((span_of(stream), rtpmap));
        self.rtp_packets += stream.packet_count;
        for pair in report_paths(stream) {
            self.rtcp.entry(pair).or_default().push(Reported {
                ssrc,
                span: report_span(stream),
                chosen: true,
            });
        }
    }

    /// What of the chosen calls `packet` holds.
    fn part_of(&mut self, packet: &Packet) -> Part<'a> {
        let messages = packet
            .frame_locator()
            .and_then(|at| self.messages.get_mut(at.source)?.remove(&at.origin.ordinal));
        // The parser reads a packet with addresses of its own from those, and
        // its bytes are no frame.
        let datagram = parse_packet(packet)
            .ok()
            .filter(|p| p.transport == TransportProto::Udp && packet.pre_parsed.is_none());
        if let Some(messages) = messages {
            return match datagram {
                Some(p) if messages.iter().all(|m| is_alone(&p.payload, m)) => {
                    Part::Message(messages)
                }
                _ => Part::Rebuild(messages),
            };
        }
        datagram.map_or(Part::None, |p| self.media(&p))
    }

    /// Whether `p` is RTP or RTCP of a chosen call.
    fn media(&self, p: &ParsedPacket) -> Part<'a> {
        let within = |(first, last): &Span| (*first..=*last).contains(&p.timestamp);
        let src = SocketAddr::new(p.src_addr, p.src_port);
        let dst = SocketAddr::new(p.dst_addr, p.dst_port);
        if let Some(streams) = self.rtcp.get(&(src, dst))
            && crate::pipeline::is_rtcp_packet(&p.payload, p.dst_port)
        {
            // Every SSRC in RTCP, of whatever packet type, is one aligned word.
            let named = |chosen: bool| {
                streams.iter().filter(move |r| {
                    r.chosen == chosen
                        && within(&r.span)
                        && p.payload.as_chunks::<4>().0.contains(&r.ssrc.to_be_bytes())
                })
            };
            // Two calls can use one SSRC, and then no packet tells them apart.
            let shared = || named(false).any(|r| named(true).all(|ours| ours.ssrc != r.ssrc));
            return match named(true).next() {
                None => Part::None,
                Some(_) if shared() => Part::SharedRtcp,
                Some(_) => Part::Rtcp,
            };
        }
        let Ok(header) = crate::rtp::parser::parse_rtp_header(&p.payload) else {
            return Part::None;
        };
        self.rtp
            .get(&StreamKey::new(header.ssrc, src, dst))
            .and_then(|uses| uses.iter().find(|(span, _)| within(span)))
            .map_or(Part::None, |(_, rtpmap)| Part::Rtp {
                event: crate::rtp::dtmf::telephone_event_format(*rtpmap, header.payload_type)
                    .is_some(),
            })
    }

    /// The messages no packet of the second read held, oldest first.
    fn left(self) -> Vec<&'a SipMessage> {
        let mut left = self.frameless;
        left.extend(
            self.messages
                .into_values()
                .flat_map(HashMap::into_values)
                .flatten(),
        );
        left.sort_by_key(|m| m.timestamp);
        left
    }
}

/// When `stream` ran. Files of a set can overlap in time, so the last packet
/// read is not always the newest.
fn span_of(stream: &RtpStream) -> Span {
    (
        stream.first_seen.min(stream.last_seen),
        stream.first_seen.max(stream.last_seen),
    )
}

/// When reports about `stream` can travel.
fn report_span(stream: &RtpStream) -> Span {
    let (first, last) = span_of(stream);
    (
        first.checked_sub_signed(RTCP_MARGIN).unwrap_or(first),
        last.checked_add_signed(RTCP_MARGIN).unwrap_or(last),
    )
}

/// The sockets reports about `stream` travel between: the RTP ports themselves
/// (RFC 5761) or the next ones up (RFC 3550), from the sender and from the
/// receiver.
fn report_paths(stream: &RtpStream) -> impl Iterator<Item = (SocketAddr, SocketAddr)> {
    let next = |a: SocketAddr| Some(SocketAddr::new(a.ip(), a.port().checked_add(1)?));
    let (src, dst) = (stream.key.src, stream.key.dst);
    [Some((src, dst)), next(src).zip(next(dst))]
        .into_iter()
        .flatten()
        .flat_map(|(a, b)| [(a, b), (b, a)])
}

/// Whether `payload` holds `msg` and nothing behind it but line ends and zero
/// bytes, which carry nothing.
fn is_alone(payload: &[u8], msg: &SipMessage) -> bool {
    payload
        .strip_prefix(msg.own_bytes())
        .is_some_and(|rest| rest.iter().all(|b| matches!(b, b'\r' | b'\n' | 0)))
}

/// The comment the file carries for whoever opens it.
fn note(via: &str, calls: usize) -> String {
    format!(
        "Produced by sipnab {} via {via}.\n\
         \n\
         THIS FILE HOLDS {calls} CHOSEN CALL(S), NOT THE WHOLE CAPTURE: their SIP messages, \
         and the RTP and RTCP sipnab tied to them. Every other packet is left out, and so is \
         an RTCP packet that also reports on another call.\n\
         \n\
         Each packet is a copy of the captured frame, except on the interface named \
         '{REBUILT}'. A packet there is one SIP message that did not travel alone in one UDP \
         packet (TCP, TLS, WebSocket, fragments), written as a UDP packet sipnab built: the SIP \
         bytes, addresses and ports are the message's, the other header fields are not.",
        env!("CARGO_PKG_VERSION"),
    )
}

/// Read `source` once more and write the packets of `chosen`, whose streams
/// `store` holds, to `target`.
///
/// # Errors
///
/// No call was chosen (no file is written then), the file could not be
/// written, or the files could not be read again.
pub(crate) fn save(
    target: &Target<'_>,
    source: &SecondRead,
    chosen: &[(&SipDialog, Vec<&RtpStream>)],
    store: &StreamStore,
) -> Result<Saved> {
    let out = target.path;
    if chosen.is_empty() {
        anyhow::bail!("no call was chosen, so '{}' was not written", out.display());
    }
    let mut comment = note(target.via, chosen.len());
    let noted = chosen
        .iter()
        .flat_map(|(dialog, _)| &dialog.messages)
        .filter_map(|m| target.notes?.get(m.frame.as_ref()?))
        .count();
    if noted > 0 {
        comment.push_str("\n\n");
        comment.push_str(&crate::annotate::pcapng::section_sentence(noted));
    }
    let mut writer = PcapWriter::with_provenance(
        out,
        1, // Each packet names its own link type; Ethernet for a file of none.
        PcapWriterOptions {
            max_file_bytes: None,
            max_file_duration: None,
            pcapng: true,
            export_mode: PcapExportMode::Raw,
            interface: None,
            provenance: Some(comment),
            create: target.create,
        },
    )?;
    let wanted = Wanted::new(chosen, store);
    let notes = target.notes;
    let (tx, rx) = packet_channel_batched(source.channel_capacity());
    let mut saved = std::thread::scope(|scope| {
        let reader = std::thread::Builder::new()
            .name("capture-file".to_string())
            .spawn_scoped(scope, move || {
                crate::privilege::shed_thread_capabilities_or_warn("file reader");
                source.read(tx)
            })
            .context("Failed to spawn file reader thread")?;
        // `copy` drops its receiver when it returns, so a reader still sending
        // after a failed write ends too.
        let copied = crate::pipeline::reading_again(|| copy(rx, wanted, notes, &mut writer));
        let read = reader
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("the file reader panicked")));
        let saved = copied.with_context(|| format!("writing '{}'", out.display()))?;
        read.context("reading the capture a second time")?;
        anyhow::Ok(saved)
    })?;
    writer.finish()?;
    if crate::signals::shutdown_requested() {
        anyhow::bail!(
            "stopped before the end of the capture, so '{}' is not complete",
            out.display()
        );
    }
    saved.path = out.to_path_buf();
    saved.calls = chosen.len();
    for stream in store.iter().filter(|s| s.associated_dialog.is_none()) {
        saved.unlinked_streams += 1;
        saved.unlinked_rtp += stream.packet_count;
    }
    Ok(saved)
}

/// Write the packets `rx` delivers that are of the chosen calls.
fn copy(
    rx: PacketRx,
    mut wanted: Wanted<'_>,
    notes: Option<&Notes>,
    writer: &mut PcapWriter,
) -> Result<Saved> {
    let mut saved = Saved::default();
    loop {
        let packet = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(packet) => packet,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        match wanted.part_of(&packet) {
            Part::None => continue,
            Part::Rebuild(messages) => {
                write_rebuilt(&messages, notes, writer, &mut saved)?;
                continue;
            }
            Part::Message(messages) => {
                saved.messages += 1;
                let note = messages
                    .iter()
                    .find_map(|m| notes?.get(m.frame.as_ref()?))
                    .map(EpbComment::on_original_frame);
                writer.write_annotated(&packet, note.as_slice())?;
                continue;
            }
            Part::Rtp { event } => {
                saved.rtp += 1;
                saved.events += u64::from(event);
            }
            Part::Rtcp => saved.rtcp += 1,
            Part::SharedRtcp => {
                saved.shared_rtcp += 1;
                continue;
            }
        }
        writer.write(&packet)?;
    }
    saved.missing_rtp = wanted.rtp_packets.saturating_sub(saved.rtp);
    write_rebuilt(&wanted.left(), notes, writer, &mut saved)?;
    Ok(saved)
}

/// Write each of `messages` as one UDP packet, with the note on it.
fn write_rebuilt(
    messages: &[&SipMessage],
    notes: Option<&Notes>,
    writer: &mut PcapWriter,
    saved: &mut Saved,
) -> Result<()> {
    for msg in messages {
        let mut packet = crate::output::synthetic::build_synthetic_packet(msg);
        packet.interface = Some(REBUILT.to_string().into());
        let note = match &msg.frame {
            Some(frame) => notes
                .and_then(|n| n.get(frame))
                .map(|note| EpbComment::on_rebuilt_frame(note, frame))
                .transpose()?,
            None => None,
        };
        writer.write_annotated(&packet, note.as_slice())?;
        saved.messages += 1;
        saved.rebuilt += 1;
    }
    Ok(())
}
