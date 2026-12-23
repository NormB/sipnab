// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Network header parsing for raw captured packets.
//!
//! Parses raw packet bytes through the link, network, and transport layers
//! using [`etherparse`] for zero-copy header parsing, and produces
//! [`ParsedPacket`] structs ready for reassembly or direct consumption by
//! upper-layer parsers.
//!
//! # Encapsulation
//!
//! This module owns the walk; `capture::tunnel` owns the individual
//! decapsulators and the reasoning about when it is safe to trust one. What is
//! stripped, in the order a frame meets it:
//!
//! * **Link layer** — 802.1Q / 802.1ad / legacy-0x9100 VLAN tags, PPPoE
//!   Session (RFC 2516) behind Ethernet *and* inside Linux cooked capture
//!   (SLL / SLL2, what `-i any` on a BNG writes), MPLS (RFC 3032 / RFC 5332),
//!   NSH (RFC 8300), MACsec (IEEE Std 802.1AE) and the Provider Backbone
//!   Bridge I-TAG ([IEEE Std 802.1Q-2014](https://standards.ieee.org/ieee/802.1Q/5801/) section 9.7).
//! * **Network layer** — IP-in-IP (protocol 4), 6in4 (41), GRE (47) including
//!   Transparent Ethernet Bridging, MPLS-in-IP (137, RFC 4023) and the
//!   Authentication Header (51, RFC 4302), which authenticates without
//!   encrypting. ESP (50) is not traversed: its payload is ciphertext.
//! * **Transport layer** — the UDP tunnels claimed by destination port:
//!   VXLAN, GTP-U, Geneve, Teredo, L2TP and UDP-encapsulated ESP.
//!
//! Every one of those layers spends from a single per-frame budget, so
//! attacker-controlled nesting terminates no matter how the layers are mixed.

use std::net::{IpAddr, SocketAddr};

use crate::error::CaptureError;
use ahash::RandomState;
use chrono::{DateTime, Utc};
use etherparse::{
    IpNumber, Ipv6ExtensionSlice, NetSlice, SlicedPacket, TcpSlice, TransportSlice, UdpSlice,
};
use indexmap::IndexMap;

use super::packet::Packet;
use super::tunnel::{self, Inner};

// ── Public types ──────────────────────────────────────────────────────

// The transport vocabulary type lives in the dependency-free `crate::net`
// leaf module (sip/rtp/security need it without depending on capture);
// re-exported here for backward compatibility.
pub use crate::net::TransportProto;

/// TCP header flags relevant for reassembly and connection tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags {
    /// SYN: connection initiation.
    pub syn: bool,
    /// ACK: acknowledgment.
    pub ack: bool,
    /// FIN: connection teardown.
    pub fin: bool,
    /// RST: connection reset.
    pub rst: bool,
    /// PSH: push data to application.
    pub psh: bool,
}

/// A parsed network packet with extracted header fields and transport payload.
///
/// Produced by [`parse_packet`] after walking through link, network, and
/// transport headers. Contains everything needed for reassembly and
/// Where a packet's addressing came from, which decides whether sipnab may
/// transmit in response to it.
///
/// This is a security control, not bookkeeping. Scanner-kill sends a packet to
/// the address it believes a scanner is at, so the trustworthiness of that
/// address is the whole question, and the three cases differ:
///
/// - [`Wire`](Self::Wire) — read from an observed IP header, on a device or in
///   a capture file. sipnab saw the addressing itself, so a response goes where
///   the traffic came from.
/// - [`Hep`](Self::Hep) — asserted by a remote HEP sender in chunks. Absent
///   `--hep-auth` an attacker chooses those bytes and could steer a response at
///   a victim of their choosing, so this is ineligible unless the operator opts
///   in with `--hep-allow-kill` (SN-01).
/// - [`Uprobe`](Self::Uprobe) — read out of a process's TLS library, where
///   **there is no addressing at all**. sipnab never observed a socket, so there
///   is no address a response could honestly be sent to. Ineligible always,
///   with no opt-in, because the opt-in would be an invitation to transmit at a
///   guess.
/// - [`Vcon`](Self::Vcon) — rebuilt from a stored vCon container. The
///   addressing is what the container's producer recorded about a conversation
///   that has already ended, possibly pseudonymized by `--redact`, so nothing
///   is ever sent to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InputOrigin {
    /// Addressing observed in an IP header.
    #[default]
    Wire,
    /// Addressing asserted by a remote HEP sender.
    Hep,
    /// No addressing observed; bytes lifted from a process.
    Uprobe,
    /// Rebuilt from a stored vCon container; addressing as its producer
    /// recorded it.
    Vcon,
}

impl InputOrigin {
    /// Every origin. The exhaustive `match` in [`Self::as_str`] makes a fifth
    /// one a compile error there, and the tests that walk this list are what
    /// keep it from being missed here.
    pub const ALL: [Self; 4] = [Self::Wire, Self::Hep, Self::Uprobe, Self::Vcon];

    /// The name this origin is written under on every output surface.
    ///
    /// One spelling in one place. Two surfaces naming the same origin
    /// differently would leave an operator comparing a JSON report against a
    /// log line unable to tell whether they are looking at the same source.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wire => "wire",
            Self::Hep => "hep",
            Self::Uprobe => "uprobe",
            Self::Vcon => "vcon",
        }
    }

    /// The note a HUMAN-facing line appends, or `None` when nothing needs
    /// saying.
    ///
    /// [`Wire`](Self::Wire) returns `None` deliberately. It is what every
    /// reader already assumes, so marking it would put a constant token on
    /// every line of every ordinary capture and tell nobody anything. The
    /// other three are the cases a reader has to be told about, and each looks
    /// like a wire capture on the surfaces that render addressing:
    ///
    /// - `hep` — the addresses on this line were asserted by a remote sender,
    ///   not observed by sipnab.
    /// - `uprobe` — there was no packet at all. A tracefs read renders
    ///   `0.0.0.0:0 -> 0.0.0.0:0`, which is indistinguishable from a capture
    ///   whose addressing sipnab failed to parse, and the `frame` pointer
    ///   beside it can never be followed to bytes.
    /// - `vcon` — the message was rebuilt from a stored vCon container. Its
    ///   addresses are what that container's producer recorded, and nothing
    ///   about it was observed by this run.
    ///
    /// One function, so the `-N` summary line and the TUI's raw viewer cannot
    /// disagree about the same message. The names it embeds are pinned against
    /// [`as_str`](Self::as_str) by
    /// `the_line_note_and_the_field_name_agree_for_every_origin`, because the
    /// machine surfaces and the human ones naming one origin differently is
    /// exactly what that function's own doc forbids.
    #[must_use]
    pub fn line_note(self) -> Option<&'static str> {
        match self {
            Self::Wire => None,
            Self::Hep => Some(" origin=hep"),
            Self::Uprobe => Some(" origin=uprobe"),
            Self::Vcon => Some(" origin=vcon"),
        }
    }
}

impl std::fmt::Display for InputOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// upper-layer parsing.
#[derive(Debug, Clone)]
pub struct ParsedPacket {
    /// Timestamp from the original capture.
    pub timestamp: DateTime<Utc>,
    /// Source IP address (innermost, after encapsulation stripping).
    pub src_addr: IpAddr,
    /// Destination IP address (innermost, after encapsulation stripping).
    pub dst_addr: IpAddr,
    /// Source transport port.
    pub src_port: u16,
    /// Destination transport port.
    pub dst_port: u16,
    /// Transport-layer protocol.
    pub transport: TransportProto,
    /// Transport-layer payload bytes (e.g., SIP message body, RTP packet).
    pub payload: bytes::Bytes,
    /// Pointer back to the frame this was parsed out of, when it has one.
    ///
    /// Carried across the parse boundary because it dies here otherwise: the
    /// [`crate::capture::packet::Packet`] knows its source and ordinal, and
    /// everything downstream — dialogs, streams, findings, reports — is built
    /// from `ParsedPacket` and never sees the `Packet` again. A fact with no
    /// route back to its bytes is an assertion, which is the whole of #128.
    ///
    /// `None` for synthetic packets, which is most of the ones built by hand
    /// in tests. That is the honest value: a packet nobody read from anything
    /// has no provenance, and a downstream guess would be worse than the gap.
    /// Where this frame sat, carried as `Copy` so the parser touches no
    /// refcount. Materialize it with `FrameLocator::to_frame_ref()` at the
    /// point a fact actually keeps the pointer — see the type's docs for why
    /// building one per packet cost ~40% of the packet path in atomics.
    pub frame: Option<crate::capture::packet::FrameLocator>,
    /// The frame's own bytes, kept so a RETAINED pointer can be verified.
    ///
    /// The digest in `frame.origin` exists to tell "here is your frame" apart
    /// from "the capture changed under you", and it is only ever read through
    /// a pointer something kept. On a carrier corpus that is ~35k of 535k
    /// frames, so hashing every frame as it is read spends ~93% of the work on
    /// pointers nobody can ever follow -- measured at +40% throughput on two
    /// cores with the stamp ablated.
    ///
    /// This carries the bytes instead, and the digest is computed where the
    /// pointer is kept. It costs one refcount rather than a copy: `payload` is
    /// already a slice of this same allocation, so the frame is retained for
    /// every packet either way.
    ///
    /// It does NOT go in [`crate::capture::packet::FrameLocator`], which is
    /// `Copy` precisely so the parser touches no refcount -- building an owned
    /// pointer per packet cost ~40% of the packet path in atomics, which is the
    /// regression this field exists to avoid re-introducing.
    ///
    /// `None` for a synthetic packet, exactly as `frame` is: a packet nobody
    /// read from anything has no bytes to verify against.
    pub frame_bytes: Option<bytes::Bytes>,
    /// IP fragment identification (IPv4 16-bit `Identification`, or the IPv6
    /// Fragment extension header's 32-bit `Identification`) for reassembly
    /// keying. `None` when the packet is not fragmented.
    pub ip_id: Option<u32>,
    /// TCP sequence number (present only for TCP packets).
    pub tcp_seq: Option<u32>,
    /// TCP flags (present only for TCP packets).
    pub tcp_flags: Option<TcpFlags>,
    /// IPv4 fragment offset in 8-byte units (`None` if not fragmented or IPv6).
    pub fragment_offset: Option<u16>,
    /// Whether the More Fragments (MF) flag is set.
    pub more_fragments: bool,
    /// The IP protocol number of the payload (for fragment reassembly key).
    pub ip_protocol: u8,
    /// The six-bit Differentiated Services Code Point of the innermost IP
    /// header ([RFC 2474 section 3](https://www.rfc-editor.org/rfc/rfc2474.html#section-3)): the
    /// IPv4 `TOS` byte or the IPv6 `Traffic Class` byte, shifted past the two
    /// ECN bits.
    ///
    /// Read from the header the packet actually carried, and read innermost,
    /// so a tunneled call reports the marking its own operator set rather
    /// than the carrier's outer marking.
    ///
    /// `None` is not "unmarked" — 0 is unmarked, and it is the default PHB
    /// that most misconfigurations produce, so the two must not collapse into
    /// one value. `None` means NO IP HEADER WAS OBSERVED: the HEP path, whose
    /// addressing arrives in chunks a remote sender asserted rather than from
    /// a header sipnab read, and synthetic packets built by hand. Reporting 0
    /// there would state "this call is unmarked" about a call sipnab never saw
    /// the marking of, which is the failure this feature exists to prevent in
    /// the other direction.
    pub dscp: Option<u8>,
    /// Where this packet's addressing came from.
    ///
    /// Load-bearing for active responses: see [`InputOrigin`]. This replaced a
    /// bare `from_hep: bool`, which could describe only two of the three real
    /// cases and would have had to call a uprobe read "HEP" to make it safe.
    pub input_origin: InputOrigin,
    /// What the HEP wrapper claimed, for packets a HEP source delivered.
    ///
    /// The listener strips the wrapper before the parser sees the bytes, so a
    /// claim that does not travel here is gone. `is_ng_over_hep` needs the
    /// capture protocol, and an `ng` REPLY names its call in the correlation
    /// id and nowhere else.
    ///
    /// `None` on the wire path, where nothing wrapped the packet and the ng
    /// detector reads the datagram itself.
    pub hep: Option<crate::capture::packet::HepOrigin>,
}

impl ParsedPacket {
    /// The owned frame pointer, with its digest computed HERE if it has one to
    /// compute.
    ///
    /// Call this at a site that KEEPS the pointer -- a dialog's first frame, a
    /// stream's first frame -- and nowhere else. That is the whole point: the
    /// digest verifies a stored pointer against the capture it came from, so
    /// only a stored pointer needs one, and computing it per packet spends
    /// ~93% of the hashing on frames nobody can ever point at.
    ///
    /// A locator that ALREADY carries a digest is returned untouched. The
    /// single-threaded reader stamps as it reads, and a pointer that came in
    /// verified must not be re-hashed into a different answer.
    ///
    /// Returns `None` when there is no pointer, exactly as `frame` does. A
    /// pointer without bytes stays a pointer without a digest rather than
    /// becoming an unverified one that claims otherwise -- a resolver reads
    /// `digest: None` as UNVERIFIED, which is the honest report.
    #[must_use]
    pub fn retained_frame_ref(&self) -> Option<crate::capture::packet::FrameRef> {
        let mut r = self.frame?.to_frame_ref();
        if r.origin.verifiable
            && r.origin.digest.is_none()
            && let Some(bytes) = &self.frame_bytes
        {
            r.origin.digest = Some(crate::capture::packet::frame_digest(bytes));
        }
        Some(r)
    }
}

// ── ICMP error quotes ─────────────────────────────────────────────────
//
// An ICMP error is the only packet in a SIP capture that states a cause
// instead of implying one. A port-unreachable quoting an INVITE says the far
// end was not listening on that port — categorically, from the network itself
// — where the surrounding traffic says only that nothing came back. sipnab
// dropped every ICMP packet at the transport switch, so a capture that
// contained the answer produced a report that said "unanswered".
//
// Two facts govern everything below.
//
// **The quote is truncated by design.** RFC 792 obliges a router to return the
// original IP header plus 8 bytes and nothing more; RFC 1812 §4.3.2.3 asks for
// as much as will fit in 576 octets, and most stacks oblige, but nothing
// guarantees it. So the quoted bytes are a PREFIX of a request. They are
// evidence ABOUT a message, never a message: they are not parsed as SIP here,
// never become a `ParsedPacket`, and can never reach a message count or a
// dialog's message ladder. `parse_packet` still returns `CaptureError::Icmp`
// for these packets, exactly as before.
//
// **There are two addresses and they mean opposite things.** The ICMP header's
// own source is the router or host REPORTING the failure. The quoted
// datagram's destination is the endpoint that DID NOT ANSWER. They are
// frequently different hosts — a "host unreachable" comes from the last router
// that could still forward — and naming the reporter as the failure would
// send an operator to debug a device that is working. `IcmpQuote` keeps all
// four addresses under names that cannot be confused.

/// Which RFC 792 / RFC 4443 error an ICMP message reports.
///
/// Only the types that quote the datagram that provoked them are represented.
/// ICMPv4 Redirect (type 5) quotes one too, but it reports a better route
/// rather than a failure, and reading it as a failure would turn a working
/// path into a reported fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpErrorKind {
    /// ICMPv4 type 3 / ICMPv6 type 1 — the datagram could not be delivered.
    DestinationUnreachable,
    /// ICMPv4 type 11 / ICMPv6 type 3 — TTL or reassembly time exceeded.
    TimeExceeded,
    /// ICMPv4 type 12 / ICMPv6 type 4 — a malformed header field.
    ParameterProblem,
    /// ICMPv4 type 4 — congestion. Deprecated by RFC 6633, still seen.
    SourceQuench,
    /// ICMPv6 type 2 — the datagram exceeded a link MTU. The PMTU black hole
    /// behind "large INVITEs vanish, small requests work".
    PacketTooBig,
}

/// An ICMP or ICMPv6 error and the datagram it quotes.
///
/// Produced by [`parse_icmp_error`]. Every field beginning `quoted_` describes
/// the ORIGINAL datagram that failed; `reporter` / `reported_to` describe the
/// ICMP message carrying the news. See the module-level note above for why
/// that distinction is enforced by naming rather than left to the reader.
#[derive(Debug, Clone)]
pub struct IcmpQuote {
    /// Capture time of the ICMP error itself.
    pub timestamp: DateTime<Utc>,
    /// Source of the ICMP message: the router or host REPORTING the failure.
    /// Not necessarily — and for `host unreachable` usually not — the endpoint
    /// that failed to answer.
    pub reporter: IpAddr,
    /// Destination of the ICMP message: the sender of the failed datagram,
    /// being told that it failed.
    pub reported_to: IpAddr,
    /// Which error class this is.
    pub kind: IcmpErrorKind,
    /// Raw ICMP type byte, kept so an unrecognized code is still reportable.
    pub icmp_type: u8,
    /// Raw ICMP code byte.
    pub icmp_code: u8,
    /// Source address of the quoted datagram — who sent the request that
    /// failed.
    pub quoted_src: IpAddr,
    /// Destination address of the quoted datagram — THE ENDPOINT THAT DID NOT
    /// ANSWER. This is the address a finding should name.
    pub quoted_dst: IpAddr,
    /// IP protocol number of the quoted datagram.
    pub quoted_protocol: u8,
    /// Transport of the quoted datagram, when it is one sipnab carries SIP
    /// over. `None` for anything else, and for a quoted non-first fragment,
    /// which has no transport header at all.
    pub quoted_transport: Option<TransportProto>,
    /// Source port of the quoted datagram. `None` when the quote stopped
    /// before the transport header.
    pub quoted_src_port: Option<u16>,
    /// Destination port of the quoted datagram — the port that was not
    /// listening. `None` when the quote stopped before the transport header.
    pub quoted_dst_port: Option<u16>,
    /// A PREFIX of the original transport payload. May be empty (RFC 792's
    /// 8-byte minimum covers only the UDP header) and may stop mid-header.
    /// Never a complete message unless [`Self::quoted_truncated`] is false,
    /// and not certainly one even then.
    pub quoted_payload: bytes::Bytes,
    /// True when the quoted datagram's own IP length field declares more bytes
    /// than the quote carries. False means the quote is NOT KNOWN to be
    /// truncated — for a zero or unreadable length field sipnab cannot tell,
    /// and reporting "complete" on that basis would be a guess.
    pub quoted_truncated: bool,
}

impl IcmpQuote {
    /// Plain-language rendering of this error's type and code.
    ///
    /// Static strings from the "Destination Unreachable Message" description in
    /// [RFC 792](https://www.rfc-editor.org/rfc/rfc792.html#page-4) / [RFC 4443 section 3](https://www.rfc-editor.org/rfc/rfc4443.html#section-3), so
    /// a finding can quote the network's own words instead of a bare `3/1`.
    pub fn description(&self) -> &'static str {
        let (t, c) = (self.icmp_type, self.icmp_code);
        if self.reporter.is_ipv6() {
            return match (t, c) {
                (1, 0) => "no route to destination",
                (1, 1) => "communication with destination administratively prohibited",
                (1, 2) => "beyond scope of source address",
                (1, 3) => "address unreachable",
                (1, 4) => "port unreachable",
                (1, 5) => "source address failed ingress/egress policy",
                (1, 6) => "reject route to destination",
                (1, _) => "destination unreachable",
                (2, _) => "packet too big",
                (3, 0) => "hop limit exceeded in transit",
                (3, 1) => "fragment reassembly time exceeded",
                (3, _) => "time exceeded",
                (4, _) => "parameter problem",
                _ => "ICMPv6 error",
            };
        }
        match (t, c) {
            (3, 0) => "network unreachable",
            (3, 1) => "host unreachable",
            (3, 2) => "protocol unreachable",
            (3, 3) => "port unreachable",
            (3, 4) => "fragmentation needed and DF set",
            (3, 5) => "source route failed",
            (3, 9) => "network administratively prohibited",
            (3, 10) => "host administratively prohibited",
            (3, 13) => "communication administratively prohibited",
            (3, _) => "destination unreachable",
            (4, _) => "source quench",
            (11, 0) => "TTL exceeded in transit",
            (11, 1) => "fragment reassembly time exceeded",
            (11, _) => "time exceeded",
            (12, _) => "parameter problem",
            _ => "ICMP error",
        }
    }
}

/// Fields recovered from the quoted (original, failed) datagram.
///
/// Borrows the quote so the payload stays zero-copy; the caller turns it into
/// refcounted [`bytes::Bytes`] against the capture buffer.
struct QuotedDatagram<'a> {
    /// Sender of the failed datagram.
    src: IpAddr,
    /// Intended recipient of the failed datagram: the endpoint that did not
    /// answer.
    dst: IpAddr,
    /// IP protocol number.
    protocol: u8,
    /// Transport, when recognized.
    transport: Option<TransportProto>,
    /// Source port, when the quote reached it.
    src_port: Option<u16>,
    /// Destination port, when the quote reached it.
    dst_port: Option<u16>,
    /// Whatever of the transport payload the quote carried.
    payload: &'a [u8],
    /// The IP length field declared more than the quote carries.
    truncated: bool,
}

/// Map an ICMP type to the error class it reports, or `None` when the message
/// is not an error that quotes a datagram (echo, router advertisement,
/// neighbor discovery, redirect).
fn icmp_error_kind(icmp_type: u8, v6: bool) -> Option<IcmpErrorKind> {
    if v6 {
        return match icmp_type {
            1 => Some(IcmpErrorKind::DestinationUnreachable),
            2 => Some(IcmpErrorKind::PacketTooBig),
            3 => Some(IcmpErrorKind::TimeExceeded),
            4 => Some(IcmpErrorKind::ParameterProblem),
            _ => None,
        };
    }
    match icmp_type {
        3 => Some(IcmpErrorKind::DestinationUnreachable),
        4 => Some(IcmpErrorKind::SourceQuench),
        11 => Some(IcmpErrorKind::TimeExceeded),
        12 => Some(IcmpErrorKind::ParameterProblem),
        _ => None,
    }
}

/// Ports and payload from a quoted transport header, tolerating truncation.
///
/// Returns `(transport, src_port, dst_port, payload)`. Every step is
/// length-checked separately: RFC 792's 8-byte minimum yields ports but no
/// payload for UDP, and ports but no payload for TCP (whose data offset lives
/// at byte 12). Reading past what is present is exactly how a header prefix
/// gets mistaken for a message.
fn quoted_transport_fields(
    protocol: u8,
    t: &[u8],
) -> (Option<TransportProto>, Option<u16>, Option<u16>, &[u8]) {
    let ports = if t.len() >= 4 {
        (
            Some(u16::from_be_bytes([t[0], t[1]])),
            Some(u16::from_be_bytes([t[2], t[3]])),
        )
    } else {
        (None, None)
    };
    let empty = &t[..0];
    match protocol {
        // UDP: fixed 8-byte header. The length field bounds the payload, but a
        // truncated quote holds less than it claims, so take the smaller.
        17 => {
            let payload = if t.len() >= 8 {
                let declared = usize::from(u16::from_be_bytes([t[4], t[5]])).saturating_sub(8);
                &t[8..(8 + declared).min(t.len())]
            } else {
                empty
            };
            (Some(TransportProto::Udp), ports.0, ports.1, payload)
        }
        // TCP: variable header; the data offset is at byte 12, so a quote
        // shorter than 20 bytes yields ports and nothing else.
        6 => {
            let payload = if t.len() >= 20 {
                let off = usize::from(t[12] >> 4) * 4;
                if off >= 20 && off <= t.len() {
                    &t[off..]
                } else {
                    empty
                }
            } else {
                empty
            };
            (Some(TransportProto::Tcp), ports.0, ports.1, payload)
        }
        // SCTP: the payload lives in a DATA chunk. `find_sctp_data_chunk`
        // requires a complete chunk, so a truncated quote yields ports only —
        // which is the honest answer.
        132 => {
            let payload = find_sctp_data_chunk(t, true)
                .and_then(|c| t.get(c.payload))
                .unwrap_or(empty);
            (Some(TransportProto::Sctp), ports.0, ports.1, payload)
        }
        _ => (None, None, None, empty),
    }
}

/// Parse the IPv4 datagram an ICMP error quotes, tolerating truncation.
fn parse_quoted_ipv4(q: &[u8]) -> Option<QuotedDatagram<'_>> {
    if q.len() < 20 {
        return None;
    }
    let ihl = usize::from(q[0] & 0x0f) * 4;
    if ihl < 20 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([q[2], q[3]]));
    let frag_offset = u16::from_be_bytes([q[6], q[7]]) & 0x1fff;
    let protocol = q[9];
    let src = IpAddr::from([q[12], q[13], q[14], q[15]]);
    let dst = IpAddr::from([q[16], q[17], q[18], q[19]]);

    // A zero Total Length says nothing (segmentation offload writes it), so it
    // is reported as "not known to be truncated" rather than as complete.
    let truncated = total_len > q.len() || ihl > q.len();
    // Never read past what the datagram declared, even if the ICMP message
    // carried trailing padding.
    let end = if total_len >= ihl {
        total_len.min(q.len())
    } else {
        q.len()
    };
    let after_ip = q.get(ihl.min(end)..end).unwrap_or(&q[..0]);

    // A non-first fragment carries no transport header: its ports live in the
    // first fragment, which this ICMP error is not about.
    let (transport, src_port, dst_port, payload) = if frag_offset != 0 {
        (None, None, None, &q[..0])
    } else {
        quoted_transport_fields(protocol, after_ip)
    };

    Some(QuotedDatagram {
        src,
        dst,
        protocol,
        transport,
        src_port,
        dst_port,
        payload,
        truncated,
    })
}

/// IPv6 extension headers that use the `(next header, length in 8-octet units
/// minus one)` shape, so they can be skipped without understanding them.
const IPV6_EXT_SKIPPABLE: [u8; 6] = [
    0,   // Hop-by-Hop Options
    43,  // Routing
    60,  // Destination Options
    135, // Mobility
    139, // Host Identity Protocol
    140, // Shim6
];

/// Walk past IPv6 extension headers to the transport header.
///
/// Returns `(protocol, transport bytes)`, or `None` when the chain runs off
/// the end of a truncated quote or reaches a header whose payload cannot be
/// read (ESP, or a fragment that is not the first). Bounded at eight headers:
/// a longer chain in an ICMP quote is a malformed packet, not a SIP call.
fn skip_ipv6_extensions(first: u8, mut body: &[u8]) -> Option<(u8, &[u8])> {
    let mut next = first;
    for _ in 0..8 {
        if IPV6_EXT_SKIPPABLE.contains(&next) {
            let len = 8 + usize::from(*body.get(1)?) * 8;
            next = *body.first()?;
            body = body.get(len..)?;
        } else if next == 44 {
            // Fragment header: fixed 8 bytes. Only the first fragment carries
            // the transport header the ports would come from.
            let offset = u16::from_be_bytes([*body.get(2)?, *body.get(3)?]) & 0xfff8;
            if offset != 0 {
                return None;
            }
            next = *body.first()?;
            body = body.get(8..)?;
        } else if next == 51 {
            // Authentication Header: length is in 4-octet units minus two.
            let len = (usize::from(*body.get(1)?) + 2) * 4;
            next = *body.first()?;
            body = body.get(len..)?;
        } else {
            return Some((next, body));
        }
    }
    None
}

/// Parse the IPv6 datagram an ICMPv6 error quotes, tolerating truncation.
fn parse_quoted_ipv6(q: &[u8]) -> Option<QuotedDatagram<'_>> {
    if q.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([q[4], q[5]]));
    let next_header = q[6];
    let mut src_octets = [0u8; 16];
    let mut dst_octets = [0u8; 16];
    src_octets.copy_from_slice(&q[8..24]);
    dst_octets.copy_from_slice(&q[24..40]);

    let truncated = 40 + payload_len > q.len();
    let end = (40 + payload_len).min(q.len()).max(40);
    let body = &q[40..end];

    let (transport, src_port, dst_port, payload) = match skip_ipv6_extensions(next_header, body) {
        Some((protocol, t)) => quoted_transport_fields(protocol, t),
        None => (None, None, None, &q[..0]),
    };

    Some(QuotedDatagram {
        src: IpAddr::from(src_octets),
        dst: IpAddr::from(dst_octets),
        protocol: next_header,
        transport,
        src_port,
        dst_port,
        payload,
        truncated,
    })
}

/// An ICMP message's own header fields and payload, read from either an
/// [`etherparse::Icmpv4Slice`] or an [`etherparse::Icmpv6Slice`].
///
/// The two slices carry the same three facts under different types, and the
/// decoder needs the same three from both; keeping them together is also what
/// lets `icmp_quote` stay inside a readable argument count.
struct IcmpMessage<'a> {
    /// Raw ICMP type byte.
    icmp_type: u8,
    /// Raw ICMP code byte.
    icmp_code: u8,
    /// Bytes past the 8-byte ICMP header: the quoted datagram, for an error.
    payload: &'a [u8],
    /// ICMPv6 rather than ICMPv4 — the type numbers mean different things.
    v6: bool,
}

impl<'a> IcmpMessage<'a> {
    /// The ICMP message in `transport`, or `None` for any other protocol.
    ///
    /// The one place the two slice types are read, for both the capture path
    /// and [`parse_icmp_error`].
    fn from_transport(transport: &TransportSlice<'a>) -> Option<Self> {
        match transport {
            TransportSlice::Icmpv4(icmp) => Some(IcmpMessage {
                icmp_type: icmp.type_u8(),
                icmp_code: icmp.code_u8(),
                payload: icmp.payload(),
                v6: false,
            }),
            TransportSlice::Icmpv6(icmp) => Some(IcmpMessage {
                icmp_type: icmp.type_u8(),
                icmp_code: icmp.code_u8(),
                payload: icmp.payload(),
                v6: true,
            }),
            _ => None,
        }
    }
}

/// Build an [`IcmpQuote`] from an ICMP message's own addresses and payload.
///
/// The single decoder behind both the public [`parse_icmp_error`] and the
/// recording hook in [`extract_parsed_packet`], so the evidence sipnab records
/// during a capture and the evidence a test reads back are produced by the
/// same code.
///
/// Returns `None` when the message is not an error that quotes a datagram, or
/// when the quote is too short to name both endpoints — an ICMP error that
/// cannot say WHICH host failed is not evidence about anything.
fn icmp_quote(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    reporter: IpAddr,
    reported_to: IpAddr,
    msg: &IcmpMessage<'_>,
) -> Option<IcmpQuote> {
    let kind = icmp_error_kind(msg.icmp_type, msg.v6)?;
    let q = if msg.v6 {
        parse_quoted_ipv6(msg.payload)
    } else {
        parse_quoted_ipv4(msg.payload)
    }?;
    Some(IcmpQuote {
        timestamp,
        reporter,
        reported_to,
        kind,
        icmp_type: msg.icmp_type,
        icmp_code: msg.icmp_code,
        quoted_src: q.src,
        quoted_dst: q.dst,
        quoted_protocol: q.protocol,
        quoted_transport: q.transport,
        quoted_src_port: q.src_port,
        quoted_dst_port: q.dst_port,
        quoted_payload: slice_of(data, q.payload),
        quoted_truncated: q.truncated,
    })
}

/// The outer IP addresses of a sliced packet, or `None` for ARP.
fn net_addresses(net: &NetSlice<'_>) -> Option<(IpAddr, IpAddr)> {
    match net {
        NetSlice::Ipv4(v4) => Some((
            IpAddr::V4(v4.header().source_addr()),
            IpAddr::V4(v4.header().destination_addr()),
        )),
        NetSlice::Ipv6(v6) => Some((
            IpAddr::V6(v6.header().source_addr()),
            IpAddr::V6(v6.header().destination_addr()),
        )),
        NetSlice::Arp(_) => None,
    }
}

/// Read the ICMP/ICMPv6 error in a raw captured packet, with the datagram it
/// quotes.
///
/// The read-only counterpart to [`parse_packet`], which still rejects these
/// packets with [`CaptureError::Icmp`]: an ICMP error is evidence ABOUT a
/// message, so it must never become a `ParsedPacket` and inflate a message
/// count. Encapsulation (IP-in-IP, 6in4, GRE) is stripped the same way
/// `parse_packet` strips it, so a tunneled ICMP error is read too.
///
/// # Returns
///
/// `None` for a non-ICMP packet, for an ICMP message that is not an error
/// (echo, neighbor discovery), for ICMPv4 Redirect (a routing hint, not a
/// failure), for a pre-parsed HEP packet (which carries no IP header to read),
/// and for a quote too short to name both endpoints.
///
/// # Examples
///
/// ```
/// use sipnab::capture::packet::Packet;
/// use sipnab::capture::parse::{IcmpErrorKind, parse_icmp_error};
///
/// // Raw-IP (DLT_RAW = 12) ICMPv4 port-unreachable quoting a UDP datagram
/// // sent 10.0.0.1:5060 -> 10.0.0.2:5060.
/// let quoted: Vec<u8> = vec![
///     0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, // IPv4, proto 17 (UDP)
///     10, 0, 0, 1, 10, 0, 0, 2, //
///     0x13, 0xc4, 0x13, 0xc4, 0, 8, 0, 0, // 5060 -> 5060
/// ];
/// let mut icmp = vec![3u8, 3, 0, 0, 0, 0, 0, 0]; // type 3, code 3
/// icmp.extend_from_slice(&quoted);
/// let mut frame: Vec<u8> = vec![
///     0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, // IPv4, proto 1 (ICMP)
///     203, 0, 113, 1, 10, 0, 0, 1, // router -> sender
/// ];
/// frame.extend_from_slice(&icmp);
/// let total = frame.len() as u16;
/// frame[2..4].copy_from_slice(&total.to_be_bytes());
///
/// let len = frame.len();
/// let pkt = Packet::new(chrono::Utc::now(), frame, len, len, None, 12);
/// let q = parse_icmp_error(&pkt).expect("an ICMP error");
/// assert_eq!(q.kind, IcmpErrorKind::DestinationUnreachable);
/// assert_eq!(q.description(), "port unreachable");
/// // The endpoint that did not answer — not the router that said so.
/// assert_eq!(q.quoted_dst.to_string(), "10.0.0.2");
/// assert_eq!(q.quoted_dst_port, Some(5060));
/// assert_eq!(q.reporter.to_string(), "203.0.113.1");
/// ```
pub fn parse_icmp_error(packet: &Packet) -> Option<IcmpQuote> {
    // A pre-parsed (HEP) packet delivers a transport payload with addressing
    // asserted out of band; there is no IP header, so there is no quote.
    if packet.pre_parsed.is_some() {
        return None;
    }
    let sliced = slice_link_layer(packet.link_type, &packet.data, &mut Budget::new()).ok()?;
    icmp_from_sliced(packet.timestamp, &packet.data, &sliced, 0)
}

/// Walk `sliced` (stripping encapsulation) to an ICMP transport and decode it.
fn icmp_from_sliced(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    sliced: &SlicedPacket<'_>,
    depth: u8,
) -> Option<IcmpQuote> {
    let net = sliced.net.as_ref()?;
    let ip_payload = net.ip_payload_ref()?;

    if depth < MAX_ENCAP_DEPTH && !ip_payload.fragmented {
        let inner = match ip_payload.ip_number {
            IpNumber::IPV4 | IpNumber::IPV6 => Some(ip_payload.payload),
            IpNumber::GRE => match gre_inner_offset(ip_payload.payload) {
                Ok((ETHERTYPE_IPV4 | ETHERTYPE_IPV6, off)) => ip_payload.payload.get(off..),
                _ => None,
            },
            _ => None,
        };
        if let Some(inner) = inner {
            let s = SlicedPacket::from_ip(inner).ok()?;
            return icmp_from_sliced(timestamp, data, &s, depth + 1);
        }
    }

    let (reporter, reported_to) = net_addresses(net)?;
    let msg = IcmpMessage::from_transport(sliced.transport.as_ref()?)?;
    icmp_quote(timestamp, data, reporter, reported_to, &msg)
}

// ── DLT constants ─────────────────────────────────────────────────────

/// Pcap link type for BSD loopback encapsulation (DLT_NULL).
const DLT_NULL: i32 = 0;
/// Pcap link type for Ethernet II (DLT_EN10MB).
const DLT_EN10MB: i32 = 1;
/// Pcap link type for OpenBSD loopback encapsulation (DLT_LOOP).
const DLT_LOOP: i32 = 108;
/// Link type for raw IPv4/IPv6 (DLT_RAW), as libpcap hands it to a program.
const DLT_RAW: i32 = 12;
/// The number a capture FILE names raw IP by (LINKTYPE_RAW), which tcpdump
/// writes for a tun or WireGuard interface. libpcap turns it into [`DLT_RAW`]
/// as it opens a file; sipnab's own readers hand on what the file says.
const LINKTYPE_RAW: i32 = 101;
/// DLT_RAW on OpenBSD, whose tcpdump writes it to a file as it is.
const OPENBSD_RAW: i32 = 14;
/// Pcap link type for Linux cooked capture v1 (DLT_LINUX_SLL).
const DLT_LINUX_SLL: i32 = 113;
/// Pcap link type for Linux cooked capture v2 (DLT_LINUX_SLL2).
const DLT_LINUX_SLL2: i32 = 276;
/// Pcap link type for PPP (DLT_PPP), with or without HDLC-like framing.
const DLT_PPP: i32 = 9;
/// Pcap link type for PPP in HDLC-like framing (DLT_PPP_SERIAL).
const DLT_PPP_SERIAL: i32 = 50;
/// Pcap link type for PPPoE session packets (DLT_PPP_ETHER).
const DLT_PPP_ETHER: i32 = 51;
/// Pcap link type for a bare IPv4 datagram (DLT_IPV4).
const DLT_IPV4: i32 = 228;
/// Pcap link type for a bare IPv6 datagram (DLT_IPV6).
const DLT_IPV6: i32 = 229;

/// Every link layer this parser decodes, as a CLOSED set.
///
/// # Why an enum and not the raw DLT number
///
/// Two walks read a frame's link headers: [`slice_link_layer`] for the full
/// parse, and [`peek_host_pair`] for the cheap `--cores N` shard key. Both
/// used to `match` on the `i32` — a match over integers always needs a
/// wildcard arm, so a link type added to one walk compiled perfectly in the
/// other and simply fell through it. That is not a hypothetical: it is the
/// shape of every divergence this type exists to prevent, and each one was
/// found by a person reading one arm rather than by anything mechanical.
///
/// Both walks now dispatch on this enum with an EXHAUSTIVE match and no
/// wildcard. Adding a variant is a COMPILE error in both until each has an
/// arm for it, which is the strongest available statement that the shard key
/// and the parse know the same set of link types. `tests/shard_peek_parity_test.rs`
/// keeps the wildcard from being reintroduced and enumerates one frame per
/// link type and encapsulation.
///
/// What it does NOT close over, stated rather than implied: an
/// *encapsulation* — a VLAN tag, PPPoE, MPLS, NSH, a PBB I-TAG, MACsec — is
/// not a variant here. Those are arms of [`eth_payload`] and [`sll_payload`],
/// which both walks already share, so the compiler has nothing to check;
/// the parity test reads those arms out of this file's source instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkType {
    /// Ethernet II — `DLT_EN10MB`.
    Ethernet,
    /// Linux cooked capture v1 — `DLT_LINUX_SLL`, what `-i any` writes.
    LinuxSll,
    /// Linux cooked capture v2 — `DLT_LINUX_SLL2`.
    LinuxSll2,
    /// Raw IP of either version — `DLT_RAW`.
    Raw,
    /// A bare IPv4 datagram — `DLT_IPV4`, which declares its own version.
    BareIpv4,
    /// A bare IPv6 datagram — `DLT_IPV6`.
    BareIpv6,
    /// BSD loopback — `DLT_NULL`, address family in the writing host's order.
    BsdNull,
    /// OpenBSD loopback — `DLT_LOOP`, address family in network order.
    BsdLoop,
    /// PPP — `DLT_PPP`, with or without [RFC 1662 section 3.1](https://www.rfc-editor.org/rfc/rfc1662.html#section-3.1) HDLC-like framing.
    Ppp,
    /// PPP in HDLC-like framing — `DLT_PPP_SERIAL`.
    PppSerial,
    /// A bare PPPoE session packet — `DLT_PPP_ETHER`.
    PppEther,
}

/// Whether sipnab decodes frames of libpcap link type `dlt` at all.
///
/// The same closed set every frame is dispatched on, so a reader deciding what
/// to do with a whole file cannot disagree with the parser about one frame.
#[must_use]
pub fn link_type_is_decoded(dlt: i32) -> bool {
    LinkType::from_dlt(dlt).is_some()
}

impl LinkType {
    /// Recognize a captured frame's libpcap link-type number.
    ///
    /// `None` for a link type this parser does not decode; the full parse
    /// turns that into [`CaptureError::UnsupportedLinkType`] and the shard
    /// peek into "no key", which the dispatcher sends to worker 0.
    ///
    /// A `match` rather than a scan of a table: this runs once per packet on
    /// the `--cores` dispatcher's serial path, and it allocates nothing.
    fn from_dlt(dlt: i32) -> Option<Self> {
        Some(match dlt {
            DLT_EN10MB => Self::Ethernet,
            DLT_LINUX_SLL => Self::LinuxSll,
            DLT_LINUX_SLL2 => Self::LinuxSll2,
            DLT_RAW | LINKTYPE_RAW | OPENBSD_RAW => Self::Raw,
            DLT_IPV4 => Self::BareIpv4,
            DLT_IPV6 => Self::BareIpv6,
            DLT_NULL => Self::BsdNull,
            DLT_LOOP => Self::BsdLoop,
            DLT_PPP => Self::Ppp,
            DLT_PPP_SERIAL => Self::PppSerial,
            DLT_PPP_ETHER => Self::PppEther,
            _ => return None,
        })
    }
}

// ── BSD loopback (DLT_NULL / DLT_LOOP) constants ──────────────────────

/// Length of the BSD loopback header: one 4-byte address family, then IP.
const LOOPBACK_HEADER_LEN: usize = 4;

/// `AF_INET` — 2 on every BSD, on macOS and on Linux alike.
const BSD_AF_INET: u32 = 2;

/// The `AF_INET6` values a loopback capture can legitimately carry.
///
/// A set rather than a single constant because `AF_INET6` is an OS ABI number,
/// not a protocol number: nobody ever registered it, and the BSDs picked
/// different values. 10 is Linux, 24 is NetBSD / OpenBSD / BSD-OS (and what
/// Npcap writes on Windows), 28 is FreeBSD, 30 is macOS. libpcap's own
/// consumers enumerate exactly these — tcpdump's `BSD_AFNUM_INET6_BSD` /
/// `_FREEBSD` / `_DARWIN` and Wireshark's `packet-null.c` — because the value
/// in the file is the *writing* host's, and a capture taken on a FreeBSD SBC
/// is read on a macOS laptop every day of the week. Hard-coding the local
/// host's number would drop the other three platforms' loopback traffic in
/// silence, which is the failure this whole arm exists to remove.
const BSD_AF_INET6: [u32; 4] = [10, 24, 28, 30];

/// Whether a BSD address-family number names an IP family.
///
/// Anything else — `AF_UNSPEC`, `AF_ISO`, `AF_APPLETALK`, `AF_IPX` — is a
/// frame whose payload is not an IP header, so slicing it as one would report
/// addresses and ports that the wire never carried.
fn is_bsd_ip_family(af: u32) -> bool {
    af == BSD_AF_INET || BSD_AF_INET6.contains(&af)
}

/// Offset of the IP header inside a BSD loopback frame, or `None` if the
/// frame is truncated or names a family that is not IP.
///
/// DLT_NULL (link type 0) and DLT_LOOP (108) are identical but for the byte
/// order of that 4-byte family word, so both arrive here and `link_type`
/// decides how it is read:
///
/// * **DLT_LOOP** carries the family in network byte order, always — that is
///   the entire reason OpenBSD defined a second link type, and libpcap's
///   link-type list says so. Only the big-endian reading is accepted; swapping
///   it "helpfully" would erase the one distinction the link type exists to
///   make.
/// * **DLT_NULL** carries it in the *writing host's* order. In principle the
///   pcap file's own magic settles that, but the byte order does not survive
///   into a [`Packet`] here (and a live DLT_NULL capture has no file order at
///   all), so this accepts either reading — the conventional approach, and a
///   safe one, because the two readings cannot alias. Every legal family value
///   is below 256 and non-zero, so a host-order word is `XX 00 00 00` and a
///   network-order word is `00 00 00 XX`; a given 4-byte word can satisfy at
///   most one of them. The single value where they would coincide is 0, and 0
///   is `AF_UNSPEC`, which is not an IP family and is rejected either way.
///
/// Capture data is attacker-controlled, so the length is checked before the
/// read and nothing is sliced without `.get()`.
fn loopback_ip_offset(d: &[u8], link_type: LinkType) -> Option<usize> {
    let raw: [u8; 4] = d.get(..LOOPBACK_HEADER_LEN)?.try_into().ok()?;
    if is_bsd_ip_family(u32::from_be_bytes(raw))
        || (link_type == LinkType::BsdNull && is_bsd_ip_family(u32::from_le_bytes(raw)))
    {
        return Some(LOOPBACK_HEADER_LEN);
    }
    None
}

// ── Ethernet EtherType / PPPoE constants ──────────────────────────────

/// 802.1Q VLAN tag protocol identifier; the tag it introduces is 4 bytes.
const ETHERTYPE_VLAN: u16 = 0x8100;
/// 802.1ad provider-bridging (QinQ) tag protocol identifier.
const ETHERTYPE_QINQ: u16 = 0x88A8;
/// Legacy double-tagging TPID, walked as a VLAN tag on purpose.
///
/// **0x9100 is unregistered, and that is not an oversight.** EtherTypes are
/// assigned by the IEEE Registration Authority, not by IANA — [RFC 9542 section 2](https://www.rfc-editor.org/rfc/rfc9542.html#section-2) says
/// exactly that, and IANA's own `ieee-802-numbers` registry is informational.
/// 0x9100 does not appear anywhere in the IEEE RA's public EtherType listing:
/// no assignee, no protocol text. The registered tag TPIDs are 0x8100
/// (802.1Q C-TAG) and 0x88A8 (802.1ad S-TAG, assigned to the IEEE 802.1 Chair).
///
/// It is here because 0x9100 predates 802.1ad and is still configured as the
/// service-tag TPID on deployed carrier equipment — the same generation of
/// gear that still runs PPPoE, which is how a 0x9100 tag comes to sit in front
/// of a frame sipnab needs to decapsulate. Supporting it is a concession to
/// hardware that exists, NOT a claim of spec conformance, so do not delete it
/// after checking a registry and finding nothing. `etherparse` walks it too
/// (`EtherType::VLAN_DOUBLE_TAGGED_FRAME`), so omitting it here made sipnab's
/// own walk and the slicer disagree about where a frame's payload begins.
const ETHERTYPE_VLAN_LEGACY: u16 = 0x9100;

/// Maximum stacked VLAN tags walked before a frame is refused.
///
/// 802.1Q-2022 gives a frame one C-TAG; 802.1ad provider bridging adds an
/// S-TAG outside it, for two. Real carrier gear stacks a third
/// (S-TAG + S-TAG + C-TAG); nothing standardized goes past that.
/// `etherparse` — the slicer the full-parse path uses — keeps at most
/// `SlicedPacket::LINK_EXTS_CAP` (3) link extensions and stops walking after
/// them, so a fourth tag is already invisible to the full parse; matching that
/// bound is what keeps the cheap peek and the full parse from disagreeing
/// about the same frame.
///
/// The cap is also what makes the walk's cost independent of the frame.
/// Unbounded, it terminates only by running off the end of the buffer, so a
/// 64 KB frame of nothing but 0x8100 costs ~16k iterations over
/// attacker-controlled bytes, per packet, on the capture hot path.
const MAX_VLAN_TAGS: usize = 3;
/// EtherType for the PPPoE **Session** stage ([RFC 2516 section 6](https://www.rfc-editor.org/rfc/rfc2516.html#section-6): "The ETHER_TYPE
/// field is set to 0x8864").
///
/// PPPoE Discovery is a *different* EtherType, 0x8863 ([RFC 2516 section 5](https://www.rfc-editor.org/rfc/rfc2516.html#section-5)), and is
/// deliberately not decapsulated anywhere in this file: a Discovery frame's
/// payload is TLV tags, so reading it as an IP header would report addresses
/// and ports that the wire never carried.
const ETHERTYPE_PPPOE_SESSION: u16 = 0x8864;

/// MPLS unicast ([RFC 3032 section 3](https://www.rfc-editor.org/rfc/rfc3032.html#section-3): "the Ethertype value 8847 hex is used").
const ETHERTYPE_MPLS_UNICAST: u16 = 0x8847;
/// The second MPLS EtherType ([RFC 3032 section 3](https://www.rfc-editor.org/rfc/rfc3032.html#section-3): 8848 hex), reassigned by
/// [RFC 5332 section 4](https://www.rfc-editor.org/rfc/rfc5332.html#section-4) and named "MPLS with
/// upstream-assigned label" in [RFC 5332 section 9](https://www.rfc-editor.org/rfc/rfc5332.html#section-9) — which is why it is walked with
/// exactly the same label-stack code and not treated as a different protocol.
const ETHERTYPE_MPLS_UPSTREAM: u16 = 0x8848;
/// Network Service Header ([RFC 8300 section 2.2](https://www.rfc-editor.org/rfc/rfc8300.html#section-2.2) / IEEE RA assignment 0x894F).
const ETHERTYPE_NSH: u16 = 0x894F;
/// MACsec SecTAG ([IEEE Std 802.1AE-2018](https://standards.ieee.org/ieee/802.1AE/7154/) section 9.3).
const ETHERTYPE_MACSEC: u16 = 0x88E5;
/// Provider Backbone Bridge I-TAG ([IEEE Std 802.1Q-2014](https://standards.ieee.org/ieee/802.1Q/5801/) section 9.7).
const ETHERTYPE_PBB_ITAG: u16 = 0x88E7;

/// Address Resolution Protocol, the most common frame with no IP layer.
const ETHERTYPE_ARP: u16 = 0x0806;
/// The refusal of an ARP frame, which decodes and carries no IP.
const ARP_PACKET: CaptureError = CaptureError::NotIp {
    what: "ARP packet",
    ethertype: Some(ETHERTYPE_ARP),
};

/// `value` when it names a protocol: in the same field an IEEE 802.3 frame
/// carries its length, at most 1500, and EtherTypes begin at 0x0600
/// ([RFC 9542 section 3](https://www.rfc-editor.org/rfc/rfc9542.html#section-3)).
fn named_ethertype(value: u16) -> Option<u16> {
    (value >= 0x0600).then_some(value)
}

/// What an unreadable MACsec frame is called in the diagnosis.
///
/// Phrased as a noun so [`CaptureError::NotIp`]'s "{what} has no IP layer"
/// reads as a sentence an operator can act on. The frame was recognized and
/// its SecTAG validated; what is missing is the key, not the decoder.
const MACSEC_OPAQUE: &str = "MACsec-encrypted frame";

/// PPPoE VER/TYPE octet — [RFC 2516 section 4](https://www.rfc-editor.org/rfc/rfc2516.html#section-4) fixes VER at 0x1 and TYPE at 0x1.
const PPPOE_VER_TYPE: u8 = 0x11;
/// PPPoE CODE for a session-stage packet ([RFC 2516 section 6](https://www.rfc-editor.org/rfc/rfc2516.html#section-6): "The PPPoE CODE MUST be
/// set to 0x00").
const PPPOE_CODE_SESSION: u8 = 0x00;
/// PPP Protocol field for IPv4.
///
/// PPP Protocol numbers are their own IANA registry and are NOT EtherTypes —
/// 0x0021 here, not 0x0800. Reusing [`ETHERTYPE_IPV4`] would compile and
/// silently reject every PPPoE frame.
const PPP_PROTO_IPV4: u16 = 0x0021;
/// PPP Protocol field for IPv6 (see [`PPP_PROTO_IPV4`] on the registry).
const PPP_PROTO_IPV6: u16 = 0x0057;

/// Offset of the IP header inside a PPPoE Session frame.
///
/// `pppoe_off` is the offset of the PPPoE header itself, i.e. the first byte
/// after the 0x8864 EtherType. [RFC 2516 section 4](https://www.rfc-editor.org/rfc/rfc2516.html#section-4) lays that header out as:
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |  VER  | TYPE  |      CODE     |          SESSION_ID           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |            LENGTH             |           payload             ~
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// and [RFC 2516 section 6](https://www.rfc-editor.org/rfc/rfc2516.html#section-6) says the session payload "contains a PPP frame. The frame begins
/// with the PPP Protocol-ID", so the IP header sits 6 + 1-or-2 bytes in.
///
/// Returns `None` — never a panic, never a read past `d` — for a truncated
/// frame, a header that is not session-stage, or a PPP protocol that carries
/// no IP. Capture data is attacker-controlled, so every read is checked.
///
/// RFC 2516 is Informational and current: no RFC obsoletes or updates it, and
/// none of its eleven errata touch the header layout or the EtherTypes.
fn pppoe_ip_offset(d: &[u8], pppoe_off: usize) -> Option<usize> {
    // VER/TYPE and CODE are what make this a session-stage frame at all. A
    // non-zero CODE means the payload is TAGs (PADI/PADO/PADS/PADT), not a PPP
    // frame; decoding those as IP would manufacture a flow out of bytes that
    // never described one.
    if *d.get(pppoe_off)? != PPPOE_VER_TYPE || *d.get(pppoe_off + 1)? != PPPOE_CODE_SESSION {
        return None;
    }
    // SESSION_ID (2 bytes) and LENGTH (2 bytes) are read only to prove they
    // are present. LENGTH deliberately bounds nothing: a capture taken with a
    // snaplen routinely holds "LENGTH says 1492, caplen is 96", so trusting it
    // would reject ordinary traffic, and it is attacker-controlled besides.
    // The buffer's own length is the only bound used here.
    d.get(pppoe_off + 2..pppoe_off + 6)?;

    ppp_ip_offset(d, pppoe_off + 6)
}

/// Offset of the IP header inside a PPP frame whose PPP header — the Protocol
/// field — begins at `ppp_off`.
///
/// Split out of [`pppoe_ip_offset`] because the PPP Protocol field is the same
/// field wherever PPP is carried: [RFC 2516 section 6](https://www.rfc-editor.org/rfc/rfc2516.html#section-6) says a PPPoE session payload
/// "contains a PPP frame. The frame begins with the PPP Protocol-ID", and the
/// PPP link types (DLT_PPP, DLT_PPP_SERIAL) put that same field at the start
/// of the captured frame. One implementation, so the two cannot drift about
/// which protocol numbers mean IP or about how a compressed field is read.
///
/// Returns `None` — never a panic, never a read past `d` — for a truncated
/// frame or a PPP protocol that carries no IP. Capture data is
/// attacker-controlled, so every read is checked.
fn ppp_ip_offset(d: &[u8], ppp_off: usize) -> Option<usize> {
    let first = *d.get(ppp_off)?;
    if first & 1 == 1 {
        // Protocol-Field Compression: a 1-octet field. RFC 1661 §2 assigns PPP
        // Protocol values so that the least significant octet is odd and the
        // most significant octet even, so an odd first byte can only be a
        // compressed field — nothing else aliases it. RFC 2516 §7 makes PFC
        // "NOT RECOMMENDED" on PPPoE rather than forbidden (unlike ACFC, which
        // is a MUST NOT), so a conforming-but-unusual peer may still send it.
        // Handling it costs one mask on a path only PPP frames reach;
        // refusing it would reproduce the exact silence this code removes.
        return match u16::from(first) {
            PPP_PROTO_IPV4 | PPP_PROTO_IPV6 => ppp_off.checked_add(1),
            _ => None,
        };
    }
    match u16::from_be_bytes([first, *d.get(ppp_off + 1)?]) {
        PPP_PROTO_IPV4 | PPP_PROTO_IPV6 => ppp_off.checked_add(2),
        // LCP, IPCP, MPLS-over-PPP, a compression protocol … all real PPP
        // traffic, none of it an IP datagram.
        _ => None,
    }
}

/// HDLC-like framing's Address (0xFF, "All-Stations") and Control (0x03,
/// Unnumbered Information) octets — [RFC 1662 section 3.1](https://www.rfc-editor.org/rfc/rfc1662.html#section-3.1).
const PPP_HDLC_ADDRESS_CONTROL: [u8; 2] = [0xFF, 0x03];

/// Offset of the IP header inside a frame whose *link layer* is PPP, or
/// `None` when the frame carries no IP.
///
/// Three link types share this arm because sipnab already owns every piece
/// they need — the PPPoE header check in [`pppoe_ip_offset`] and the PPP
/// Protocol field in [`ppp_ip_offset`] — and they differ only in what sits in
/// front of that field. libpcap's link-type list settles each one:
///
/// * **DLT_PPP (9)** — "If the first 2 octets are 0xff and 0x03, it's PPP in
///   HDLC-like framing, as specified by Section 3.1 of RFC1662, but without
///   flag octets, with the PPP header following the address and control
///   fields, otherwise it's PPP without framing, and the packet begins with
///   the PPP header." Both shapes are accepted, exactly as written. The two
///   cannot be confused: 0xFF03 is not a legal PPP Protocol number
///   ([RFC 1661 section 2](https://www.rfc-editor.org/rfc/rfc1661.html#section-2) requires an even most-significant octet), and read as a *compressed*
///   Protocol field 0xFF is not IP either.
/// * **DLT_PPP_SERIAL (50)** — the frames "include the address and control
///   fields as specified by Section 3.1 of RFC1662", so a frame without them
///   is refused rather than guessed at.
/// * **DLT_PPP_ETHER (51)** — "PPPoE session packets, containing the Ethernet
///   payload without an Ethernet header or CRC, as per section 4 of RFC 2516",
///   i.e. the PPPoE header sipnab already decodes, at offset 0.
///
/// Not handled, and named rather than left to look like an oversight: a
/// DLT_PPP_SERIAL frame in **Cisco HDLC** framing (first octet 0x0F or 0x8F,
/// [RFC 1547 section 4.3.1](https://www.rfc-editor.org/rfc/rfc1547.html#section-4.3.1)). That is a different header — address, control, then a
/// two-byte EtherType — and the current libpcap description of this link type
/// does not mention it, so decoding it here would be reading a layout the
/// spec sipnab cites does not describe. Such a frame is counted and named as
/// undecodable, which is the correct outcome for a framing this parser has
/// not been shown to understand.
///
/// No depth is charged from the encapsulation budget: this is the frame's own
/// link header, at depth zero, not a tunnel stacked inside one. Every offset
/// it can return is a small constant plus a bounded PPP Protocol field, so
/// there is nothing here for a hostile frame to iterate.
fn ppp_link_ip_offset(d: &[u8], link_type: LinkType) -> Option<usize> {
    let hdlc_framed = d.get(..2) == Some(&PPP_HDLC_ADDRESS_CONTROL[..]);
    let ppp_off = match link_type {
        LinkType::Ppp if hdlc_framed => 2,
        LinkType::Ppp => 0,
        LinkType::PppSerial if hdlc_framed => 2,
        LinkType::PppEther => return pppoe_ip_offset(d, 0),
        // DLT_PPP_SERIAL without `ff 03`, or a link type that never reaches
        // here.
        _ => return None,
    };
    ppp_ip_offset(d, ppp_off)
}

/// Offset of the IP header in a bare-IP framing that names its own version,
/// or `None` when the frame does not begin with the version it declares.
///
/// libpcap on LINKTYPE_IPV4 (228): "Packets are IPv4 datagrams beginning with
/// an IPv4 header … This should only be used for traffic that consists solely
/// of IPv4 packets, and in which IPv6 packets should be considered errors."
/// LINKTYPE_IPV6 (229) says the same with the versions exchanged, and both
/// point at LINKTYPE_RAW for mixed traffic. So the version nibble is checked
/// against the link type rather than sniffed: a frame that does not begin with
/// the declared version is a broken writer, and reporting a host pair out of
/// it would report something the file does not claim to hold.
///
/// DLT_RAW (12) deliberately does not come through here — it is the framing
/// that carries either version, and it keeps letting the slicer decide.
fn bare_ip_offset(d: &[u8], link_type: LinkType) -> Option<usize> {
    let declared = match link_type {
        LinkType::BareIpv4 => 4,
        LinkType::BareIpv6 => 6,
        _ => return None,
    };
    (d.first()? >> 4 == declared).then_some(0)
}

/// What an Ethernet II frame's EtherType chain resolved to.
///
/// Offsets are absolute within the frame slice, matching
/// [`crate::capture::tunnel::Inner`], so a caller never has to remember which
/// base a given decoder measured from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EthPayload {
    /// An IP header (v4 or v6 — the caller reads the version nibble) begins
    /// here. Reached directly, or through PPPoE, MPLS, NSH, MACsec or a PBB
    /// customer frame.
    Ip(usize),
    /// The chain ended at an EtherType this parser neither decapsulates nor
    /// reads as IP — ARP, LLDP, EAPOL, an 802.3 length field.
    ///
    /// Carries nothing on purpose. There is no offset worth reporting, since
    /// no caller can do anything with the bytes; and the EtherType is not
    /// carried either, because the only consumer that wants it —
    /// [`crate::capture::FrameFacts`] — takes its numbers from the error path,
    /// and a field nobody reads is a field nobody keeps true.
    Other,
    /// The encapsulation was recognized and its header validated, and the
    /// payload still cannot be read.
    ///
    /// Deliberately not an error: "MACsec-encrypted frame" is a diagnosis an
    /// operator can act on, where a frame that merely vanished is not.
    Opaque(&'static str),
}

impl EthPayload {
    /// Where an IP header begins, or `None` when the frame carries none this
    /// walk can point at.
    fn ip_offset(self) -> Option<usize> {
        match self {
            Self::Ip(off) => Some(off),
            Self::Other | Self::Opaque(_) => None,
        }
    }
}

/// Walk an Ethernet II frame's EtherType chain and report where its payload
/// begins.
///
/// `frame_start` is the offset of the frame's destination MAC within `d` —
/// zero for the captured frame itself, and non-zero for a frame that arrived
/// inside a tunnel (VXLAN, Geneve, GRE-TEB, NSH, a PBB customer frame).
///
/// 802.1Q / 802.1ad / legacy-0x9100 tags are skipped four bytes at a time, up
/// to [`MAX_VLAN_TAGS`] of them; a deeper stack yields `None` rather than
/// being followed. Every other recognized EtherType hands off to the
/// decapsulator in [`crate::capture::tunnel`] that owns it, spending one unit
/// of `budget` first — so a frame cannot buy extra walk depth by varying which
/// encapsulation it stacks.
///
/// One copy of this arithmetic on purpose: two would be two places for an
/// encapsulated packet's start offset to drift, and the cheap `--cores` peek
/// and the full parse both read it.
fn eth_payload(d: &[u8], frame_start: usize, budget: &mut Budget) -> Option<EthPayload> {
    let mut off = frame_start.checked_add(12)?; // skip dst+src MAC
    let mut vlan_tags = 0usize;
    // Termination: the VLAN arm is capped by `vlan_tags`, the MACsec arm by
    // `budget` (and both strictly advance `off`), and every other arm returns.
    loop {
        let et = u16::from_be_bytes([*d.get(off)?, *d.get(off.checked_add(1)?)?]);
        let after = off.checked_add(2)?;
        match et {
            // a VLAN tag (TPID+TCI)
            ETHERTYPE_VLAN | ETHERTYPE_QINQ | ETHERTYPE_VLAN_LEGACY => {
                vlan_tags += 1;
                if vlan_tags > MAX_VLAN_TAGS {
                    return None;
                }
                off = off.checked_add(4)?;
            }
            // Named here rather than folded into the catch-all, because a
            // frame that arrived inside a tunnel is walked by this function
            // alone — there is no `etherparse` slice behind it to notice that
            // 0x0800 means "an IPv4 header starts at `after`".
            ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => return Some(EthPayload::Ip(after)),
            ETHERTYPE_PPPOE_SESSION => {
                budget.spend()?;
                return Some(EthPayload::Ip(pppoe_ip_offset(d, after)?));
            }
            ETHERTYPE_MPLS_UNICAST | ETHERTYPE_MPLS_UPSTREAM => {
                budget.spend()?;
                return eth_inner(d, tunnel::mpls::decap(d, after)?, budget);
            }
            ETHERTYPE_NSH => {
                budget.spend()?;
                return eth_inner(d, tunnel::nsh::decap(d, after)?, budget);
            }
            ETHERTYPE_PBB_ITAG => {
                budget.spend()?;
                return eth_inner(d, tunnel::l2::itag_decap(d, after)?, budget);
            }
            // MACsec is a transparent insertion between the source MAC and
            // the EtherType that was already there (IEEE Std 802.1AE-2018
            // §6.2), so the walk resumes *mid-header* rather than restarting:
            // a VLAN tag inside the Secure Data is an ordinary tag and gets
            // the ordinary arm above.
            ETHERTYPE_MACSEC => {
                budget.spend()?;
                let tag = tunnel::l2::macsec_sectag(d, after)?;
                if tag.opaque {
                    return Some(EthPayload::Opaque(MACSEC_OPAQUE));
                }
                off = tag.payload_off;
            }
            _ => return Some(EthPayload::Other),
        }
    }
}

// ── Linux cooked capture (DLT_LINUX_SLL / SLL2) constants ─────────────
//
// The two layouts are NOT the same shape with a different length, and reading
// one arm's offsets on the other frame is the mistake this block exists to
// make impossible. libpcap's LINKTYPE_LINUX_SLL is
//
//   0 packet type (2) | 2 ARPHRD_ (2) | 4 address length (2) |
//   6 address (8)     | 14 protocol type (2) | 16 payload
//
// and LINKTYPE_LINUX_SLL2 is
//
//   0 protocol type (2) | 2 reserved MBZ (2) | 4 interface index (4) |
//   8 ARPHRD_ (2) | 10 packet type (1) | 11 address length (1) |
//   12 address (8) | 20 payload
//
// — the protocol field moved to the front and the header grew by four bytes.

/// Length of the Linux SLL v1 header (libpcap's `SLL_HDR_LEN`).
const SLL_HEADER_LEN: usize = 16;
/// Offset of the SLL v1 ARPHRD_ type.
const SLL_ARPHRD_OFF: usize = 2;
/// Offset of the SLL v1 protocol type — **14**, not 0.
const SLL_PROTO_OFF: usize = 14;

/// Length of the Linux SLL2 header.
const SLL2_HEADER_LEN: usize = 20;
/// Offset of the SLL2 ARPHRD_ type.
const SLL2_ARPHRD_OFF: usize = 8;
/// Offset of the SLL2 protocol type — **0**, not 14.
const SLL2_PROTO_OFF: usize = 0;

/// ARPHRD_ types whose cooked-capture protocol field is not an EtherType.
///
/// libpcap's LINKTYPE_LINUX_SLL / SLL2 pages make the protocol field's meaning
/// depend on the ARPHRD_ type: a Netlink protocol type for ARPHRD_NETLINK
/// (824), and ignored entirely for ARPHRD_IEEE80211_RADIOTAP (803) and
/// ARPHRD_FRAD (770). For ARPHRD_IPGRE (778) and ARPHRD_IP6GRE (823) it is a
/// GRE protocol type, and [RFC 2784 section 2.4](https://www.rfc-editor.org/rfc/rfc2784.html#section-2.4) defines GRE protocol types as
/// the EtherTypes: Linux sets the field from the GRE header, 0x0800 for IPv4.
/// Those two are read as EtherTypes, so a GRE tunnel interface's packets are
/// not dropped from an `-i any` capture.
///
/// Checked because the alternative fabricates: a Netlink message whose
/// protocol number happens to be 0x8864 is not a PPPoE frame, and
/// decapsulating six bytes of it as a PPPoE header would report a host pair
/// and a call out of bytes that never described one.
const SLL_ARPHRD_WITHOUT_ETHERTYPE: [u16; 3] = [770, 803, 824];

/// Offset of the IP header inside a Linux cooked-capture frame, or `None`
/// when the frame carries none this walk can point at.
///
/// One function for both versions, parameterized by the three numbers that
/// differ, and used by BOTH the full parse and the `--cores` shard peek — a
/// second copy of these offsets is a second place for them to drift, and a
/// peek that disagreed with the parse is the split brain `--cores` keeps
/// finding.
///
/// What it follows, and why each is here rather than being a fixed skip:
///
/// * **PPPoE Session (0x8864).** `tcpdump -i any` on a BNG/BRAS writes exactly
///   this: cooked header, then [RFC 2516 section 4](https://www.rfc-editor.org/rfc/rfc2516.html#section-4)'s PPPoE header, then the PPP
///   Protocol field, then IP. Skipping a flat header length landed the slicer
///   on the PPPoE header, whose first nibble is 1, and the frame came back
///   "unsupported IP version 1" or "not IP" — a whole access network's traffic
///   counted as undecodable.
/// * **A re-inserted VLAN tag.** When the kernel strips a tag into packet aux
///   data, libpcap puts it back — for cooked captures at `SLL_HDR_LEN - 2`
///   (`set_vlan_offset` in `pcap-linux.c`), i.e. *over* the protocol field, so
///   the protocol field becomes the TPID and the payload begins with the TCI
///   and the protocol the tag encapsulates. `etherparse` has always followed
///   that on the full-parse path, so the peek has to as well. The same walk is
///   applied to SLL2 for symmetry; libpcap does not re-insert tags there
///   (`set_vlan_offset` leaves `vlan_offset` at -1 for every other link type),
///   so that arm is unreachable from libpcap's own writer and costs one
///   comparison.
///
/// Anything else — ARP, LLDP, the non-EtherType protocol values libpcap lists
/// (0x0001 Novell 802.3, 0x0004 802.2 LLC, 0x000C/0x000D/0x000E CAN, 0x00F8
/// DSA) — comes back [`EthPayload::Other`], and the two callers do NOT do the
/// same thing with it, which is deliberate and worth stating because it looks
/// like an inconsistency:
///
/// * The **full parse** falls back to a fixed header skip, but only on the
///   manual path (`etherparse` refused the frame outright), and it then hands
///   the bytes to `SlicedPacket::from_ip`, which validates them. That is what
///   reads frames from the ARPHRD_ types `etherparse` will not touch, and
///   narrowing it is a separate change with its own risk.
/// * The **shard peek** takes no offset at all. It has no cheap way to run
///   that validation, and a header skip it cannot validate manufactures a host
///   pair out of whatever sits there — an STP BPDU's DSAP is 0x42, whose high
///   nibble is 4. See [`peek_host_pair`] for the full reasoning.
///
/// `budget` is spent for the PPPoE decapsulation, matching what the Ethernet
/// walk charges for the same header, so a frame cannot buy extra depth by
/// arriving cooked instead of on the wire.
fn sll_payload(
    d: &[u8],
    arphrd_off: usize,
    proto_off: usize,
    header_len: usize,
    budget: &mut Budget,
) -> Option<EthPayload> {
    let arphrd = u16::from_be_bytes([*d.get(arphrd_off)?, *d.get(arphrd_off + 1)?]);
    if SLL_ARPHRD_WITHOUT_ETHERTYPE.contains(&arphrd) {
        return None;
    }
    let mut proto = u16::from_be_bytes([*d.get(proto_off)?, *d.get(proto_off + 1)?]);
    let mut off = header_len;
    let mut vlan_tags = 0usize;
    // Termination: every iteration adds a tag, and the count is capped.
    while matches!(
        proto,
        ETHERTYPE_VLAN | ETHERTYPE_QINQ | ETHERTYPE_VLAN_LEGACY
    ) {
        vlan_tags += 1;
        if vlan_tags > MAX_VLAN_TAGS {
            return None;
        }
        // The tag body is TCI then the encapsulated protocol — the TPID was
        // the protocol field this iteration just read.
        proto = u16::from_be_bytes([*d.get(off.checked_add(2)?)?, *d.get(off.checked_add(3)?)?]);
        off = off.checked_add(4)?;
    }
    match proto {
        ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => Some(EthPayload::Ip(off)),
        ETHERTYPE_PPPOE_SESSION => {
            budget.spend()?;
            Some(EthPayload::Ip(pppoe_ip_offset(d, off)?))
        }
        _ => Some(EthPayload::Other),
    }
}

/// Turn a decapsulator's [`Inner`] into an [`EthPayload`], re-entering the
/// Ethernet walk when what came out is a frame rather than a packet.
///
/// The re-entry is not charged again: the layer that produced the inner frame
/// already spent its unit, and charging twice would make a VXLAN frame cost
/// more depth than an IP-in-IP one for no reason.
fn eth_inner(d: &[u8], inner: Inner, budget: &mut Budget) -> Option<EthPayload> {
    match inner {
        Inner::Ip(off) => Some(EthPayload::Ip(off)),
        Inner::Ethernet(off) => eth_payload(d, off, budget),
        Inner::Opaque(label) => Some(EthPayload::Opaque(label)),
    }
}

/// Cheap outer host-pair extraction for multi-core sharding (`--cores N`).
///
/// Reads ONLY the link + IP headers at fixed offsets to get the outer src/dst
/// IPs — no transport/payload parse, no allocation, no `etherparse` slicing — so
/// the dispatcher's per-packet serial cost stays tiny while the full parse +
/// reassembly happen in the worker. Handles EN10MB (incl. 802.1Q/QinQ VLAN and
/// PPPoE Session, RFC 2516), Linux SLL v1/v2 (with the same VLAN and PPPoE
/// walk the full parse uses), PPP (DLT_PPP / DLT_PPP_SERIAL / DLT_PPP_ETHER),
/// BSD loopback (DLT_NULL / DLT_LOOP) and raw IP (DLT_RAW / DLT_IPV4 /
/// DLT_IPV6), for IPv4 and IPv6, plus pre-parsed (HEP) packets.
/// Every link type the full parse decodes is decoded here too: a peek
/// that returns `None` where the full parse succeeds would leave `--cores N`
/// shipping every packet to worker 0, and a peek that reads a *different*
/// offset than the full parse would shard a flow's packets across workers.
/// Returns `None` for anything it can't cheaply read; the caller shards those to
/// worker 0 (still correct — that worker has its own reassembly — just less
/// balanced).
///
/// # Which tunnels the peek follows, and why the line is drawn there
///
/// **Link-layer encapsulation: followed.** VLAN, QinQ, PPPoE, MPLS, MACsec,
/// the PBB customer frame and NSH-over-Ethernet all go through the single
/// Ethernet walk the full parse uses, and a cooked-capture frame goes through
/// the single `sll_payload` walk the full parse uses, so the two cannot
/// disagree about where a frame's IP header begins. That matters most for the
/// encapsulations `etherparse` decodes natively — MACsec on Ethernet, a
/// re-inserted VLAN tag on SLL: a peek that stopped at `0x88E5`, or that
/// skipped a flat 16 bytes past a tag, returns `None` for every frame on such
/// a link and collapses `--cores N` onto one worker.
///
/// **Network- and transport-layer tunnels: NOT followed.** IP-in-IP, 6in4,
/// GRE, AH and every UDP tunnel (VXLAN, GTP-U, Geneve, Teredo, L2TP) report
/// the *tunnel's* host pair here, never the inner one. This is a decision, not
/// an oversight, and the reason is IP fragmentation: a link-layer header is
/// re-applied to every frame by the forwarding element, so every fragment of a
/// datagram carries it, but a GRE or VXLAN header sits in the datagram's
/// payload and therefore appears **only in the first fragment**. A peek that
/// followed those would key the first fragment on the inner pair and the rest
/// on the outer one, scattering one datagram's fragments across workers and
/// silently breaking reassembly — the exact failure sharding exists to avoid.
///
/// The consequence is stated rather than hidden: under `--cores N`, all
/// traffic through one tunnel lands on one worker, because every frame of it
/// shares the tunnel endpoints. The worker that receives them does the full
/// decapsulation and owns its own reassembly state. Media outside the tunnel
/// shards by its own host pair, often to another worker, so the dispatcher
/// copies tunneled SIP that carries SDP to every worker by the inner packet
/// (`crate::parallel`'s `Fanout`, DEF28-TUNNEL).
///
/// # A payload the walk cannot name yields NO key, never a guessed offset
///
/// Where `sll_payload` comes back `EthPayload::Other` — a cooked frame
/// whose protocol field is 802.2 LLC, a CAN frame, DSA, Novell 802.3 — this
/// used to fall back to a fixed header skip and read whatever sat there. The
/// claim was that the full parse falls back the same way, and it does not:
/// the full parse only reaches its fixed skip when `etherparse` *rejects* the
/// frame outright, and even then it hands the bytes to `SlicedPacket::from_ip`,
/// which validates them. This peek validated nothing beyond a version nibble.
///
/// A Spanning Tree BPDU on `-i any` is the frame that shows what that cost.
/// LLC's DSAP for STP is 0x42, and `0x42 >> 4` is 4, so the fixed skip landed
/// on the BPDU and the nibble said "IPv4": the peek returned a host pair built
/// from the root bridge identifier and the root path cost, for a frame the
/// full parse refuses. Every Linux bridge produces those frames.
///
/// So the rule is uniform across every link type now: the offset comes from
/// `EthPayload::ip_offset` or from nothing. The exchange is a *narrow* loss
/// of balance — a cooked frame whose ARPHRD_ type `etherparse` refuses AND
/// whose protocol field is not an EtherType this walk follows AND whose
/// payload really is an IP header now shards to worker 0 instead of being
/// spread — for the removal of a whole class of invented shard keys. That is
/// the right direction to err: a `None` costs load balance, and every worker
/// owns its own reassembly, so a WRONG pair costs correctness.
pub fn peek_host_pair(packet: &Packet) -> Option<(IpAddr, IpAddr)> {
    if let Some(meta) = &packet.pre_parsed {
        return Some((meta.src_addr, meta.dst_addr));
    }
    host_pair_at(&packet.data, outer_ip_offset(packet)?)
}

/// The two addresses of the IP header at `ip_off` in `d`.
fn host_pair_at(d: &[u8], ip_off: usize) -> Option<(IpAddr, IpAddr)> {
    match d.get(ip_off)? >> 4 {
        4 => {
            let s: [u8; 4] = d.get(ip_off + 12..ip_off + 16)?.try_into().ok()?;
            let t: [u8; 4] = d.get(ip_off + 16..ip_off + 20)?.try_into().ok()?;
            Some((IpAddr::V4(s.into()), IpAddr::V4(t.into())))
        }
        6 => {
            let s: [u8; 16] = d.get(ip_off + 8..ip_off + 24)?.try_into().ok()?;
            let t: [u8; 16] = d.get(ip_off + 24..ip_off + 40)?.try_into().ok()?;
            Some((IpAddr::V6(s.into()), IpAddr::V6(t.into())))
        }
        _ => None,
    }
}

/// [`peek_host_pair`] and [`peek_transport`] of one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramePeek<'a> {
    /// What [`peek_host_pair`] reads.
    pub hosts: Option<(IpAddr, IpAddr)>,
    /// What [`peek_transport`] reads.
    pub transport: Option<TransportPeek<'a>>,
}

/// [`peek_host_pair`] and [`peek_transport`] together, walking the link
/// layer to the outer IP header once rather than once each. The `--cores`
/// dispatcher reads both of every packet on its one serial thread.
pub fn peek_frame(packet: &Packet) -> FramePeek<'_> {
    if let Some(meta) = &packet.pre_parsed {
        return FramePeek {
            hosts: Some((meta.src_addr, meta.dst_addr)),
            transport: None,
        };
    }
    match outer_ip_offset(packet) {
        Some(ip_off) => FramePeek {
            hosts: host_pair_at(&packet.data, ip_off),
            transport: transport_at(&packet.data, ip_off),
        },
        None => FramePeek {
            hosts: None,
            transport: None,
        },
    }
}

/// What [`peek_transport`] read of a frame's outermost transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPeek<'a> {
    /// An IPv4 or IPv6 fragment. The first fragment's ports do not describe
    /// the datagram's payload, and the others carry no ports at all, so only
    /// reassembly can say what it holds.
    Fragment,
    /// A whole UDP datagram.
    Udp {
        /// UDP source port.
        src_port: u16,
        /// UDP destination port.
        dst_port: u16,
        /// The bytes after the UDP header, as captured.
        payload: &'a [u8],
    },
    /// A TCP segment.
    Tcp {
        /// TCP source port.
        src_port: u16,
        /// TCP destination port.
        dst_port: u16,
        /// The bytes after the TCP header and its options, as captured.
        payload: &'a [u8],
    },
}

/// The outermost transport of a captured frame, read from its headers alone
/// for the `--cores` dispatcher, which must decide where a packet goes without
/// parsing it.
///
/// The same header walk as [`peek_host_pair`], one layer further down.
/// `None` for a frame with no IP header the walk can name, a transport other
/// than UDP or TCP, a header cut short, and a pre-parsed packet (whose bytes
/// are already a transport payload; its caller reads that directly).
pub fn peek_transport(packet: &Packet) -> Option<TransportPeek<'_>> {
    transport_at(&packet.data, outer_ip_offset(packet)?)
}

/// The transport after the IP header at `ip_off` in `d`.
fn transport_at(d: &[u8], ip_off: usize) -> Option<TransportPeek<'_>> {
    const UDP: u8 = 17;
    const TCP: u8 = 6;
    const IPV6_FRAGMENT: u8 = 44;
    let (proto, l4) = match d.get(ip_off)? >> 4 {
        4 => {
            let ihl = usize::from(d.get(ip_off)? & 0x0f) * 4;
            let frag = u16::from_be_bytes([*d.get(ip_off + 6)?, *d.get(ip_off + 7)?]);
            // More Fragments set, or a non-zero offset.
            if frag & 0x3fff != 0 {
                return Some(TransportPeek::Fragment);
            }
            (*d.get(ip_off + 9)?, ip_off + ihl)
        }
        6 => {
            let mut next = *d.get(ip_off + 6)?;
            let mut at = ip_off + 40;
            // Hop-by-Hop, Routing and Destination Options precede the
            // transport in the order RFC 8200 section 4.1 recommends.
            while matches!(next, 0 | 43 | 60) {
                let len = (usize::from(*d.get(at + 1)?) + 1) * 8;
                next = *d.get(at)?;
                at += len;
            }
            if next == IPV6_FRAGMENT {
                return Some(TransportPeek::Fragment);
            }
            (next, at)
        }
        _ => return None,
    };
    let src_port = u16::from_be_bytes([*d.get(l4)?, *d.get(l4 + 1)?]);
    let dst_port = u16::from_be_bytes([*d.get(l4 + 2)?, *d.get(l4 + 3)?]);
    match proto {
        UDP => Some(TransportPeek::Udp {
            src_port,
            dst_port,
            payload: d.get(l4 + 8..)?,
        }),
        TCP => {
            let header = usize::from(d.get(l4 + 12)? >> 4) * 4;
            Some(TransportPeek::Tcp {
                src_port,
                dst_port,
                payload: d.get(l4 + header..)?,
            })
        }
        _ => None,
    }
}

/// Where the outermost IP header of a captured frame begins, for every link
/// type sipnab decodes; `None` for a frame with no IP header this walk can
/// name, and for pre-parsed (HEP) packets, whose bytes are a transport
/// payload. Shared by [`peek_host_pair`] and the decrypted export, which
/// rebuilds a frame around this offset.
pub(crate) fn outer_ip_offset(packet: &Packet) -> Option<usize> {
    if packet.pre_parsed.is_some() {
        return None;
    }
    let d: &[u8] = &packet.data;
    let link = LinkType::from_dlt(packet.link_type)?;
    Some(match link {
        LinkType::Ethernet => eth_payload(d, 0, &mut Budget::new())?.ip_offset()?,
        // `ip_offset()`, never a fixed header skip — see "A payload the walk
        // cannot name yields NO key" above.
        LinkType::LinuxSll => sll_payload(
            d,
            SLL_ARPHRD_OFF,
            SLL_PROTO_OFF,
            SLL_HEADER_LEN,
            &mut Budget::new(),
        )?
        .ip_offset()?,
        LinkType::LinuxSll2 => sll_payload(
            d,
            SLL2_ARPHRD_OFF,
            SLL2_PROTO_OFF,
            SLL2_HEADER_LEN,
            &mut Budget::new(),
        )?
        .ip_offset()?,
        LinkType::Raw => 0,
        LinkType::BareIpv4 | LinkType::BareIpv6 => bare_ip_offset(d, link)?,
        LinkType::BsdNull | LinkType::BsdLoop => loopback_ip_offset(d, link)?,
        LinkType::Ppp | LinkType::PppSerial | LinkType::PppEther => ppp_link_ip_offset(d, link)?,
    })
}

// ── GRE constants ─────────────────────────────────────────────────────

/// Minimum GRE header length (4 bytes: flags + protocol type).
const GRE_HEADER_MIN: usize = 4;
/// GRE flag bit for checksum present.
const GRE_FLAG_CHECKSUM: u16 = 0x8000;
/// GRE flag bit for key present.
const GRE_FLAG_KEY: u16 = 0x2000;
/// GRE flag bit for sequence number present.
const GRE_FLAG_SEQ: u16 = 0x1000;
/// EtherType for IPv4 inside GRE.
const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType for IPv6 inside GRE.
const ETHERTYPE_IPV6: u16 = 0x86DD;
/// GRE Protocol Type for Transparent Ethernet Bridging.
///
/// [RFC 7637 section 3.2](https://www.rfc-editor.org/rfc/rfc7637.html#section-3.2): "The Protocol Type field in the GRE header is set to 0x6558
/// (Transparent Ethernet Bridging)". That is the current normative statement
/// of this value, and it references RFC 2784 for the GRE header itself.
/// **Not** RFC 1701, which is Informational, describes a different (pre-2784)
/// header layout with a Key/Sequence/Routing scheme this parser does not
/// implement, and would be the wrong citation for the header actually walked
/// by [`gre_inner_offset`].
///
/// The payload is a complete Ethernet II frame — MAC addresses first — not a
/// bare IP packet, so the Ethernet walk is re-entered rather than the IP one.
const GRE_PROTO_TEB: u16 = 0x6558;

/// Map an IANA IP-protocol number to a [`TransportProto`].
///
/// Used by the pre-parsed short-circuit path; HEP and similar sources
/// carry the IP protocol number, not the application-level transport
/// like TLS or WS — so this only recognizes UDP / TCP / SCTP. Any other
/// protocol number yields `None`: the caller rejects the packet rather
/// than guessing a transport, so e.g. ESP is never mislabeled as UDP.
fn ip_protocol_to_transport(p: u8) -> Option<TransportProto> {
    match p {
        6 => Some(TransportProto::Tcp),
        17 => Some(TransportProto::Udp),
        132 => Some(TransportProto::Sctp),
        _ => None,
    }
}

/// HEP's IP protocol chunk value for a decrypted TLS message: `IPPROTO_IDP`.
///
/// A convention of the proxies' tracers, not an IP protocol of any packet:
/// OpenSIPS `tracer` sends it for TLS
/// ([`modules/tracer/tracer.c` `pipport2su`, 4.0 branch, lines 3586-3587](https://github.com/OpenSIPS/opensips/blob/5fa4e627187f23544e702db0a47dbe877a407117/modules/tracer/tracer.c#L3586-L3587))
/// and Kamailio `siptrace` sends it for TLS, WS and WSS alike
/// ([`src/modules/siptrace/siptrace_hep.c` `pipport2su`, 6.1 branch, lines 484-489](https://github.com/kamailio/kamailio/blob/24cbec17f6030f7a9a3c632f0a0842a37b46bdf5/src/modules/siptrace/siptrace_hep.c#L484-L489)),
/// both commented `/* fake proto type */`.
const HEP_FAKE_PROTO_TLS: u8 = 22;

/// HEP's IP protocol chunk value for a decrypted WebSocket message:
/// `IPPROTO_ESP`, which OpenSIPS `tracer` sends for both `ws` and `wss`
/// ([`modules/tracer/tracer.c` lines 3590-3591](https://github.com/OpenSIPS/opensips/blob/5fa4e627187f23544e702db0a47dbe877a407117/modules/tracer/tracer.c#L3590-L3591))
/// and OpenSIPS's own HEP receiver reads back as `PROTO_WS`
/// ([`modules/proto_hep/proto_hep.c` lines 1132-1138](https://github.com/OpenSIPS/opensips/blob/5fa4e627187f23544e702db0a47dbe877a407117/modules/proto_hep/proto_hep.c#L1132-L1138)).
const HEP_FAKE_PROTO_WS: u8 = 50;

/// The SIP transport of a message a HEP wrapper delivered.
///
/// The one rule both HEP inputs share: the `--hep-listen` short-circuit in
/// [`parse_packet_unstamped`] and `--hep-parse`'s `unwrap_hep` in
/// `app::batch`. Called ONLY for a packet a HEP wrapper delivered. On a raw frame 50 is a
/// real ESP packet and 22 is XNS IDP, and neither may ever be relabeled.
///
/// The number is a floor, and the top Via can only narrow it to WebSocket:
///
/// - 22 is TLS, or WS / WSS when the Via says so. Kamailio sends 22 for TLS,
///   WS and WSS alike.
/// - 50 is WS, or WSS when the Via says so. OpenSIPS sends 50 for both.
/// - 6 is TCP, or WS / WSS when the Via says so. Kamailio traces a message
///   it SENDS with the protocol of its sending socket
///   ([`siptrace.c` line 1393](https://github.com/kamailio/kamailio/blob/24cbec17f6030f7a9a3c632f0a0842a37b46bdf5/src/modules/siptrace/siptrace.c#L1393),
///   named by [`siptrace_send.c` lines 387-403](https://github.com/kamailio/kamailio/blob/24cbec17f6030f7a9a3c632f0a0842a37b46bdf5/src/modules/siptrace/siptrace_send.c#L387-L403)),
///   and a WebSocket connection's socket is TCP (or TLS for WSS), so a reply
///   to a WS client arrives as 6.
/// - Every other number reads as [`ip_protocol_to_transport`] reads it, and
///   an unknown one stays unknown.
///
/// The top Via names the transport of the hop a message travels on in both
/// directions: a request's was added by its sender for that hop, and a
/// response's is the Via its recipient added
/// ([RFC 3261 section 18.2.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-18.2.2)).
/// Only WS and WSS narrow the number. A Via saying UDP on a 6 is not allowed
/// to turn a TCP leg into UDP, and a Via saying TLS on a 6 names nothing a
/// tracer does.
pub(crate) fn hep_transport(ip_protocol: u8, payload: &[u8]) -> Option<TransportProto> {
    let websocket = || {
        top_via_transport(payload).filter(|t| matches!(t, TransportProto::Ws | TransportProto::Wss))
    };
    match ip_protocol {
        HEP_FAKE_PROTO_TLS => Some(websocket().unwrap_or(TransportProto::Tls)),
        HEP_FAKE_PROTO_WS => Some(websocket().unwrap_or(TransportProto::Ws)),
        6 => Some(websocket().unwrap_or(TransportProto::Tcp)),
        other => ip_protocol_to_transport(other),
    }
}

/// The transport the top Via header of the SIP message in `payload` names.
///
/// Reads header lines between the start line and the first blank line, takes
/// the first `Via` (or compact `v`) header, and reads the third
/// slash-separated field of its sent-protocol, trimmed, as
/// [RFC 3261 section 20.42](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.42)
/// allows whitespace around each slash. `WS` and `WSS` come from
/// [RFC 7118 section 5.1](https://www.rfc-editor.org/rfc/rfc7118.html#section-5.1).
///
/// # Returns
///
/// `None` for no Via, a shape it cannot read, or a token other than UDP,
/// TCP, TLS, SCTP, WS and WSS.
pub(crate) fn top_via_transport(payload: &[u8]) -> Option<TransportProto> {
    let mut lines = payload.split(|&b| b == b'\n').skip(1);
    let value = lines
        .find_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                return Some(None);
            }
            let colon = line.iter().position(|&b| b == b':')?;
            let name = line[..colon].trim_ascii();
            (name.eq_ignore_ascii_case(b"via") || name.eq_ignore_ascii_case(b"v"))
                .then(|| Some(&line[colon + 1..]))
        })
        .flatten()?;
    let transport = value.split(|&b| b == b'/').nth(2)?.trim_ascii_start();
    let end = transport
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(transport.len());
    let token = &transport[..end];
    [
        (&b"UDP"[..], TransportProto::Udp),
        (b"TCP", TransportProto::Tcp),
        (b"TLS", TransportProto::Tls),
        (b"SCTP", TransportProto::Sctp),
        (b"WS", TransportProto::Ws),
        (b"WSS", TransportProto::Wss),
    ]
    .into_iter()
    .find_map(|(name, t)| token.eq_ignore_ascii_case(name).then_some(t))
}

// ── SCTP ──────────────────────────────────────────────────────────────

/// A zero-copy reference to one SCTP DATA chunk's control fields and payload.
///
/// `payload` is the byte range of the chunk value (the user data — here, a SIP
/// message or a fragment of one) within the SCTP packet slice passed to
/// [`find_sctp_data_chunk`]; `src_port`/`dst_port` come from the SCTP common
/// header. `begin`/`end` are the B/E fragment flags and `tsn`/`sid`/`ssn`
/// identify the fragment's place in its stream for cross-packet reassembly.
struct SctpDataChunkRef {
    /// Source port from the SCTP common header.
    src_port: u16,
    /// Destination port from the SCTP common header.
    dst_port: u16,
    /// Transmission Sequence Number of this DATA chunk (contiguous across the
    /// fragments of one message).
    tsn: u32,
    /// Stream Identifier (shared by all fragments of one message).
    sid: u16,
    /// Stream Sequence Number (shared by all fragments of one message).
    ssn: u16,
    /// B (beginning) fragment flag.
    begin: bool,
    /// E (ending) fragment flag.
    end: bool,
    /// Byte range of the chunk's user data within the SCTP packet slice.
    payload: std::ops::Range<usize>,
}

/// Find the first DATA chunk in an SCTP packet matching the requested
/// completeness, returning its ports, fragment control fields, and payload
/// range.
///
/// `sctp` is the full SCTP packet: the 12-byte common header (src port, dst
/// port, verification tag, checksum) followed by one or more chunks. Each chunk
/// is `type(1) flags(1) length(2)` — where `length` includes the 4-byte chunk
/// header — then `length - 4` value bytes, then padding to the next 4-byte
/// boundary (the final chunk's padding may be absent).
///
/// A DATA chunk (type 0) carries a 12-byte data header (TSN, stream id, stream
/// seq, PPID); the application payload is the chunk value after that data
/// header. A chunk with both the B (beginning) and E (ending) flags set is a
/// complete, unfragmented message; any other combination is a fragment of a
/// message split across chunks/packets ([RFC 4960 section 3.3.1](https://www.rfc-editor.org/rfc/rfc4960.html#section-3.3.1)).
///
/// When `complete_only` is `true` this returns the first complete (B+E) chunk
/// (the single-packet fast path); when `false` it returns the first *fragment*
/// (a B-only, middle, or E-only chunk), the input to cross-packet reassembly.
/// Only chunks with a non-empty payload are returned.
///
/// Fails closed: any truncation, out-of-bounds, or malformed length yields
/// `None`.
fn find_sctp_data_chunk(sctp: &[u8], complete_only: bool) -> Option<SctpDataChunkRef> {
    const COMMON_HEADER_LEN: usize = 12; // src+dst ports, verification tag, checksum
    const CHUNK_HEADER_LEN: usize = 4; // type(1) + flags(1) + length(2)
    const DATA_HEADER_LEN: usize = 12; // TSN, stream id, stream seq, PPID
    const DATA_CHUNK_TYPE: u8 = 0; // chunk type carrying application data
    const FLAG_E: u8 = 0x01; // ending fragment
    const FLAG_B: u8 = 0x02; // beginning fragment

    if sctp.len() < COMMON_HEADER_LEN {
        return None;
    }
    let src_port = u16::from_be_bytes([sctp[0], sctp[1]]);
    let dst_port = u16::from_be_bytes([sctp[2], sctp[3]]);

    let mut offset = COMMON_HEADER_LEN;
    while offset + CHUNK_HEADER_LEN <= sctp.len() {
        let chunk_type = sctp[offset];
        let flags = sctp[offset + 1];
        let length = u16::from_be_bytes([sctp[offset + 2], sctp[offset + 3]]) as usize;

        // The length always includes the 4-byte header; a smaller value is
        // malformed and could stall iteration, so fail closed.
        if length < CHUNK_HEADER_LEN {
            return None;
        }
        // The declared chunk must fit within the buffer.
        let chunk_end = offset.checked_add(length)?;
        if chunk_end > sctp.len() {
            return None;
        }

        if chunk_type == DATA_CHUNK_TYPE {
            let begin = flags & FLAG_B != 0;
            let end = flags & FLAG_E != 0;
            let complete = begin && end;
            let data_start = offset.checked_add(CHUNK_HEADER_LEN)?;
            let payload_start = data_start.checked_add(DATA_HEADER_LEN)?;
            // `payload_start < chunk_end` guarantees the full data header is
            // present and the payload is non-empty. `complete == complete_only`
            // selects complete chunks for the fast path and fragments for
            // reassembly.
            if complete == complete_only && payload_start < chunk_end {
                let tsn = u32::from_be_bytes([
                    sctp[data_start],
                    sctp[data_start + 1],
                    sctp[data_start + 2],
                    sctp[data_start + 3],
                ]);
                let sid = u16::from_be_bytes([sctp[data_start + 4], sctp[data_start + 5]]);
                let ssn = u16::from_be_bytes([sctp[data_start + 6], sctp[data_start + 7]]);
                return Some(SctpDataChunkRef {
                    src_port,
                    dst_port,
                    tsn,
                    sid,
                    ssn,
                    begin,
                    end,
                    payload: payload_start..chunk_end,
                });
            }
            // Otherwise it is the wrong kind of chunk or an empty DATA chunk —
            // keep scanning.
        }

        // Advance past this chunk, rounding its length up to the next 4-byte
        // boundary. The final chunk's padding may be absent, so an advance
        // beyond the buffer simply ends iteration.
        let padded = length.checked_add(3)? & !3usize;
        offset = offset.checked_add(padded)?;
    }
    None
}

/// One SCTP DATA fragment recovered from a captured packet, ready to feed to
/// [`SctpReassembler`]. `data` is a zero-copy view of the fragment's user data;
/// `begin`/`end` are the B/E flags and `tsn`/`sid`/`ssn` place it in its stream.
#[derive(Debug, Clone)]
pub(crate) struct SctpFragment {
    /// Source port from the SCTP common header.
    pub(crate) src_port: u16,
    /// Destination port from the SCTP common header.
    pub(crate) dst_port: u16,
    /// Transmission Sequence Number (contiguous across a message's fragments).
    pub(crate) tsn: u32,
    /// Stream Identifier (shared by a message's fragments).
    pub(crate) sid: u16,
    /// Stream Sequence Number (shared by a message's fragments).
    pub(crate) ssn: u16,
    /// B (beginning) fragment flag.
    pub(crate) begin: bool,
    /// E (ending) fragment flag.
    pub(crate) end: bool,
    /// The fragment's user data (zero-copy view of the packet buffer).
    pub(crate) data: bytes::Bytes,
}

/// Recover the first SCTP DATA *fragment* (a B-only, middle, or E-only chunk)
/// from a raw captured packet, for cross-packet reassembly.
///
/// Complements the stateless [`parse_packet`] path, which already emits the SIP
/// payload of a single-packet complete (B+E) chunk. Only non-encapsulated SCTP
/// over the recognized link types is handled; encapsulated SCTP and pre-parsed
/// (HEP) sources are not reassembled here (fail-closed — such fragments are
/// simply not reassembled). Returns `None` when the packet is not SCTP, carries
/// no DATA fragment, or is malformed.
pub(crate) fn parse_sctp_fragment(packet: &Packet) -> Option<SctpFragment> {
    if packet.pre_parsed.is_some() {
        return None;
    }
    let sliced = slice_link_layer(packet.link_type, &packet.data, &mut Budget::new()).ok()?;
    let net = sliced.net.as_ref()?;
    let ip_payload = net.ip_payload_ref()?;
    // 132 = SCTP. Encapsulated SCTP (inside IP-in-IP / GRE) is out of scope for
    // fragment reassembly and left unreassembled rather than mis-parsed.
    if ip_payload.ip_number.0 != 132 {
        return None;
    }
    sctp_fragment_of(ip_payload.payload, &packet.data)
}

/// The first SCTP DATA *fragment* in `sctp`, a whole SCTP packet: the
/// reassembled payload of an IP-fragmented one, read the way
/// [`parse_sctp_fragment`] reads a packet that arrived whole.
pub(crate) fn sctp_fragment_in(sctp: &bytes::Bytes) -> Option<SctpFragment> {
    sctp_fragment_of(sctp, sctp)
}

/// The first DATA fragment of the SCTP packet `sctp`, its data a view of
/// `backing` (the buffer `sctp` lies in).
fn sctp_fragment_of(sctp: &[u8], backing: &bytes::Bytes) -> Option<SctpFragment> {
    let chunk = find_sctp_data_chunk(sctp, false)?;
    let bytes = sctp.get(chunk.payload.clone())?;
    Some(SctpFragment {
        src_port: chunk.src_port,
        dst_port: chunk.dst_port,
        tsn: chunk.tsn,
        sid: chunk.sid,
        ssn: chunk.ssn,
        begin: chunk.begin,
        end: chunk.end,
        data: slice_of(backing, bytes),
    })
}

/// Default cap on concurrently tracked SCTP reassembly streams. Mirrors the
/// other reassemblers' session cap so a flood of incomplete fragment streams
/// cannot grow memory without bound.
const DEFAULT_MAX_SCTP_STREAMS: usize = 10_000;

/// Upper bound on a single reassembled SCTP message (bytes). A fragment stream
/// whose accumulated user data would exceed this is dropped, so a peer cannot
/// pin memory with an unbounded run of B/middle fragments.
const MAX_SCTP_REASSEMBLY: usize = 65_536;

/// Reassembly key: the SCTP association (5-tuple; proto is implicitly SCTP)
/// plus the Stream Identifier and Stream Sequence Number that all fragments of
/// one user message share ([RFC 4960 section 3.3.1](https://www.rfc-editor.org/rfc/rfc4960.html#section-3.3.1)).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SctpStreamKey {
    /// Source socket (association endpoint).
    src: SocketAddr,
    /// Destination socket (association endpoint).
    dst: SocketAddr,
    /// Stream Identifier.
    sid: u16,
    /// Stream Sequence Number.
    ssn: u16,
}

/// In-progress reassembly of one fragmented SCTP user message.
struct SctpPartial {
    /// TSN expected on the next fragment; fragments of a message are contiguous.
    next_tsn: u32,
    /// User data accumulated so far, in TSN order (B, then middles).
    buf: Vec<u8>,
}

/// Cross-packet SCTP DATA fragment reassembler ([RFC 4960 section 3.3.1](https://www.rfc-editor.org/rfc/rfc4960.html#section-3.3.1)).
///
/// A message split across DATA chunks — a B (beginning) fragment, zero or more
/// middle fragments, then an E (ending) fragment sharing one (association, SID,
/// SSN) with contiguous TSNs — is buffered here until the E fragment arrives,
/// then emitted as the concatenated user data (the SIP message).
///
/// Fails closed, mirroring the single-chunk SCTP path: a middle/E fragment with
/// no started stream, a TSN gap or reorder, or an over-cap message is dropped
/// rather than emitting a corrupt payload. The stream table is bounded by
/// `max_streams` with least-recently-updated eviction (map order is update
/// recency), so incomplete fragment streams cannot grow memory unbounded.
pub(crate) struct SctpReassembler {
    /// In-progress reassemblies keyed by (association, SID, SSN). Map order is
    /// update recency: index 0 is always the least-recently-updated stream.
    streams: IndexMap<SctpStreamKey, SctpPartial, RandomState>,
    /// Cap on tracked streams; at capacity the stalest entry is evicted.
    max_streams: usize,
}

impl SctpReassembler {
    /// Create a reassembler with the default stream cap.
    pub(crate) fn new() -> Self {
        Self::with_max_streams(DEFAULT_MAX_SCTP_STREAMS)
    }

    /// Create a reassembler tracking at most `max_streams` concurrent fragment
    /// streams (clamped to at least 1).
    pub(crate) fn with_max_streams(max_streams: usize) -> Self {
        Self {
            streams: IndexMap::default(),
            max_streams: max_streams.max(1),
        }
    }

    /// Feed one DATA fragment; returns the reassembled user message when this
    /// fragment is the E (ending) one that completes it, otherwise `None`.
    ///
    /// `src`/`dst` are the association endpoints (from the packet's IP addresses
    /// and the fragment's ports). A self-contained (B+E) fragment returns its
    /// data immediately. Fail-closed drops (missing B, TSN gap, overflow) return
    /// `None` and discard any partial for the stream.
    pub(crate) fn insert(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        frag: &SctpFragment,
    ) -> Option<bytes::Bytes> {
        // A complete (B+E) chunk carries a whole message — no state needed.
        if frag.begin && frag.end {
            return Some(frag.data.clone());
        }

        let key = SctpStreamKey {
            src,
            dst,
            sid: frag.sid,
            ssn: frag.ssn,
        };

        if frag.begin {
            // Beginning fragment: start (or restart) this stream's buffer.
            // An over-cap opening fragment is refused outright.
            if frag.data.len() > MAX_SCTP_REASSEMBLY {
                self.streams.shift_remove(&key);
                return None;
            }
            // Bound the stream count: evict the least-recently-updated entry
            // (index 0) before admitting a genuinely new stream.
            if !self.streams.contains_key(&key) && self.streams.len() >= self.max_streams {
                self.streams.shift_remove_index(0);
            }
            // Remove any stale partial for this key, then insert so this stream
            // becomes the most-recently-updated (map tail).
            self.streams.shift_remove(&key);
            self.streams.insert(
                key,
                SctpPartial {
                    next_tsn: frag.tsn.wrapping_add(1),
                    buf: frag.data.to_vec(),
                },
            );
            return None;
        }

        // Middle or ending fragment: requires a started, TSN-contiguous stream.
        // Taking it out first means every fail-closed exit already drops it.
        let mut partial = self.streams.shift_remove(&key)?;
        let over_cap = partial.buf.len().saturating_add(frag.data.len()) > MAX_SCTP_REASSEMBLY;
        if frag.tsn != partial.next_tsn || over_cap {
            // Gap / reorder / overflow — drop the partial, emit nothing.
            //
            // A gap is the protocol's business; an overflow is ours. RFC 4960
            // sets no reassembly ceiling, so a SIP-over-SCTP message (RFC 4168)
            // with a large body is dropped ENTIRELY here — not truncated, not
            // malformed, absent. The call simply does not appear. Warned once
            // so that absence has a stated cause.
            if over_cap {
                static SCTP_OVER_CAP_WARNED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if !SCTP_OVER_CAP_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    tracing::warn!(
                        "an SCTP message exceeded the {MAX_SCTP_REASSEMBLY}-byte reassembly \
                         cap and was dropped entirely, so the messages it carried will not \
                         appear at all. RFC 4960 sets no such limit; this is sipnab's."
                    );
                }
            }
            return None;
        }
        partial.buf.extend_from_slice(&frag.data);
        partial.next_tsn = frag.tsn.wrapping_add(1);
        if frag.end {
            return Some(bytes::Bytes::from(partial.buf));
        }
        // More fragments expected — re-insert as the most-recently-updated.
        self.streams.insert(key, partial);
        None
    }

    /// Number of in-progress reassembly streams (for tests / diagnostics).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.streams.len()
    }
}

// ── Public API ────────────────────────────────────────────────────────

/// Byte range `child` occupies within `parent`, if `child` is a subslice.
fn subslice_range(parent: &[u8], child: &[u8]) -> Option<std::ops::Range<usize>> {
    let p = parent.as_ptr() as usize;
    let c = child.as_ptr() as usize;
    let start = c.checked_sub(p)?;
    let end = start.checked_add(child.len())?;
    (end <= parent.len()).then_some(start..end)
}

/// Zero-copy view of `child` (a slice derived from `data`) as `Bytes` —
/// a refcount bump plus offset, no allocation. Falls back to a copy if
/// `child` does not alias `data` (defensive; should not happen).
fn slice_of(data: &bytes::Bytes, child: &[u8]) -> bytes::Bytes {
    match subslice_range(data, child) {
        Some(r) => data.slice(r),
        None => bytes::Bytes::copy_from_slice(child),
    }
}

/// Re-parse the transport header from a reassembled IP payload.
///
/// After IP-fragment reassembly the buffer is the full IP payload — i.e. the
/// transport header (UDP, TCP or SCTP) followed by the application data. The
/// original fragment carried no usable transport header (non-first fragments
/// have none, and the first fragment's UDP length covers the whole datagram),
/// so the ports and the application data must be recovered here before the
/// SIP/RTP parser sees the payload. Returns `(src_port, dst_port, transport,
/// data)`, where `data` is the range of `payload` the SIP parser reads, or
/// `None` for a truncated buffer or an unhandled protocol.
///
/// SCTP reads the datagram as [`parse_packet`] reads an unfragmented SCTP
/// packet: `data` is the first complete (B+E) DATA chunk's user data, and
/// empty when there is none, so the caller hands a DATA fragment to the SCTP
/// reassembler ([`sctp_fragment_in`]) exactly as for a whole packet.
pub(crate) fn reparse_transport(
    ip_protocol: u8,
    payload: &[u8],
) -> Option<(u16, u16, TransportProto, std::ops::Range<usize>)> {
    match ip_protocol {
        17 => {
            // UDP: src(2) dst(2) len(2) cksum(2) = 8-byte fixed header.
            if payload.len() < 8 {
                return None;
            }
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            Some((sp, dp, TransportProto::Udp, 8..payload.len()))
        }
        132 => {
            // SCTP: a 12-byte common header, then chunks.
            if payload.len() < 12 {
                return None;
            }
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            let data = find_sctp_data_chunk(payload, true).map_or(12..12, |c| c.payload);
            Some((sp, dp, TransportProto::Sctp, data))
        }
        6 => {
            // TCP: data offset (high nibble of byte 12) in 32-bit words.
            if payload.len() < 20 {
                return None;
            }
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            let data_off = ((payload[12] >> 4) as usize) * 4;
            if data_off < 20 || payload.len() < data_off {
                return None;
            }
            Some((sp, dp, TransportProto::Tcp, data_off..payload.len()))
        }
        _ => None,
    }
}

/// Slice the IP header at `off` out of a frame whose link layer has already
/// been walked.
///
/// One helper rather than the same three lines in each arm, because the two
/// failure modes have to stay distinguishable: a frame shorter than the offset
/// the walk resolved is `TooShort` (the operator's snaplen), and bytes that
/// are not an IP header is `PacketDecode` (the frame is something else).
/// `what` names the framing in both, since "failed to decode IP" without
/// saying from what is the diagnosis this project keeps removing.
fn slice_ip_at<'a>(
    d: &'a [u8],
    off: usize,
    what: &'static str,
) -> Result<SlicedPacket<'a>, CaptureError> {
    let ip = d.get(off..).ok_or(CaptureError::TooShort {
        what,
        need: off,
        got: d.len(),
    })?;
    SlicedPacket::from_ip(ip).map_err(|e| CaptureError::PacketDecode {
        what,
        source: Box::new(e),
    })
}

/// Slice a raw link-layer frame into an [`SlicedPacket`] based on `link_type`.
///
/// Handles Ethernet II (with VLAN / QinQ via `etherparse`, and with PPPoE
/// Session decapsulated here because `etherparse` does not know it), Linux
/// cooked capture v1 (`DLT_LINUX_SLL`, with a manual header-skip fallback for
/// kernel SLL variants `etherparse` rejects) and v2 (`DLT_LINUX_SLL2`) — both
/// including PPPoE, which is what `-i any` on a BNG/BRAS produces — raw IP
/// (`DLT_RAW`, `DLT_IPV4`, `DLT_IPV6`), PPP as a link layer (`DLT_PPP`,
/// `DLT_PPP_SERIAL`, `DLT_PPP_ETHER`) and BSD loopback (`DLT_NULL` /
/// `DLT_LOOP`) — what a capture on `lo0` holds on every BSD and on macOS.
/// Shared by [`parse_packet`] and the SCTP fragment recovery path so both
/// reach the network layer the same way.
///
/// # Errors
///
/// Returns `UnsupportedLinkType` for an unrecognized `link_type`, `TooShort`
/// for a truncated SLL/SLL2/PPPoE/loopback header, `NotIp` for a loopback
/// frame whose address family is not an IP family, a cooked frame whose
/// ARPHRD_ type gives its protocol field a non-EtherType meaning, a PPP frame
/// carrying no IP or a bare-IP frame of the version its link type does not
/// declare, or `PacketDecode` when the frame cannot be sliced.
fn slice_link_layer<'a>(
    link_type: i32,
    data: &'a [u8],
    budget: &mut Budget,
) -> Result<SlicedPacket<'a>, CaptureError> {
    // Resolved to the closed set FIRST, so the dispatch below is exhaustive
    // and a link type added here is a compile error in [`peek_host_pair`]
    // until the shard peek learns it too — see [`LinkType`].
    let link = LinkType::from_dlt(link_type).ok_or(CaptureError::UnsupportedLinkType(link_type))?;
    match link {
        // `etherparse` has no PPPoE support, so a PPPoE Session frame slices as
        // perfectly valid Ethernet carrying a network layer it does not
        // recognize — `net` is None and the frame is discarded as "not IP" one
        // caller up. That `net.is_none()` case is ALREADY the discard path (an
        // unrecognized EtherType), so ordinary IPv4/IPv6/ARP traffic never
        // evaluates the PPPoE look: the cost falls only on frames that are
        // currently being thrown away.
        LinkType::Ethernet => match SlicedPacket::from_ethernet(data) {
            Ok(sliced) if sliced.net.is_none() => match eth_payload(data, 0, budget) {
                // PPPoE, MPLS, NSH, a PBB customer frame or integrity-only
                // MACsec: the walk already resolved an inner IP header.
                Some(EthPayload::Ip(off)) => {
                    let ip = data.get(off..).ok_or(CaptureError::TooShort {
                        what: "encapsulated IP payload",
                        need: off,
                        got: data.len(),
                    })?;
                    SlicedPacket::from_ip(ip).map_err(|e| CaptureError::PacketDecode {
                        what: "IP from encapsulated Ethernet frame",
                        source: Box::new(e),
                    })
                }
                // Recognized and unreadable. Named, so the report can say
                // *which* encapsulation the operator is looking at rather
                // than counting another anonymous non-IP frame.
                Some(EthPayload::Opaque(what)) => Err(CaptureError::NotIp {
                    what,
                    ethertype: Some(ETHERTYPE_MACSEC),
                }),
                // Not an encapsulation this parser walks: keep the original
                // slice so ARP and friends still report `NotIp` rather than a
                // decode failure.
                _ => Ok(sliced),
            },
            Ok(sliced) => Ok(sliced),
            Err(e) => Err(CaptureError::PacketDecode {
                what: "Ethernet packet",
                source: Box::new(e),
            }),
        },
        // Linux SLL (cooked capture v1): a 16-byte header whose protocol type
        // sits at offset 14. `etherparse` reads it, and follows a re-inserted
        // VLAN tag, but knows nothing about PPPoE — which is precisely what
        // `-i any` on a BNG produces — so the frames it hands back with no
        // network layer get the same second look the Ethernet arm gives them.
        LinkType::LinuxSll => match SlicedPacket::from_linux_sll(data) {
            Ok(sliced) if sliced.net.is_none() => {
                match sll_payload(data, SLL_ARPHRD_OFF, SLL_PROTO_OFF, SLL_HEADER_LEN, budget) {
                    Some(EthPayload::Ip(off)) => slice_ip_at(data, off, "IP from Linux SLL packet"),
                    // A protocol this walk does not follow: keep the original
                    // slice so ARP and friends still report `NotIp` rather
                    // than a decode failure.
                    _ => Ok(sliced),
                }
            }
            Ok(sliced) => Ok(sliced),
            // Some ARPHRD_ types `etherparse` refuses outright — ARPHRD_PPP
            // (512) among them, which is what `-i any` stamps on a frame from
            // `ppp0`. The header length is fixed, so the frame is still
            // readable; the walk says where its payload starts.
            Err(_) => {
                if data.len() < SLL_HEADER_LEN {
                    return Err(CaptureError::TooShort {
                        what: "Linux SLL packet",
                        need: SLL_HEADER_LEN,
                        got: data.len(),
                    });
                }
                let off = match sll_payload(
                    data,
                    SLL_ARPHRD_OFF,
                    SLL_PROTO_OFF,
                    SLL_HEADER_LEN,
                    budget,
                ) {
                    Some(EthPayload::Ip(off)) => off,
                    Some(_) => SLL_HEADER_LEN,
                    None => {
                        return Err(CaptureError::NotIp {
                            what: "Linux SLL packet",
                            ethertype: None,
                        });
                    }
                };
                slice_ip_at(data, off, "IP from Linux SLL packet (manual fallback)")
            }
        },
        LinkType::Raw => SlicedPacket::from_ip(data).map_err(|e| CaptureError::PacketDecode {
            what: "raw IP packet",
            source: Box::new(e),
        }),
        // DLT_IPV4 / DLT_IPV6: raw IP that names its own version, so the
        // version nibble is checked against the link type rather than sniffed
        // — see [`bare_ip_offset`].
        LinkType::BareIpv4 | LinkType::BareIpv6 => {
            if data.is_empty() {
                return Err(CaptureError::TooShort {
                    what: "bare IP packet",
                    need: 1,
                    got: 0,
                });
            }
            let off = bare_ip_offset(data, link).ok_or(CaptureError::NotIp {
                what: if link == LinkType::BareIpv4 {
                    "non-IPv4 frame in a DLT_IPV4 capture"
                } else {
                    "non-IPv6 frame in a DLT_IPV6 capture"
                },
                ethertype: None,
            })?;
            slice_ip_at(data, off, "bare IP packet")
        }
        // PPP as the link layer: DLT_PPP (9), DLT_PPP_SERIAL (50) and
        // DLT_PPP_ETHER (51) all resolve through the PPP Protocol field and
        // PPPoE header this file already owns — see [`ppp_link_ip_offset`].
        LinkType::Ppp | LinkType::PppSerial | LinkType::PppEther => {
            let what = if link == LinkType::PppEther {
                "PPPoE session packet"
            } else {
                "PPP frame"
            };
            let off = ppp_link_ip_offset(data, link).ok_or(CaptureError::NotIp {
                what,
                ethertype: None,
            })?;
            slice_ip_at(data, off, "IP from PPP frame")
        }
        // BSD loopback: a 4-byte address family, then the IP header. The
        // family is what proves the payload is IP at all — see
        // [`loopback_ip_offset`] for the byte-order rule that separates the
        // two link types.
        LinkType::BsdNull | LinkType::BsdLoop => {
            if data.len() < LOOPBACK_HEADER_LEN {
                return Err(CaptureError::TooShort {
                    what: "BSD loopback packet",
                    need: LOOPBACK_HEADER_LEN,
                    got: data.len(),
                });
            }
            let off = loopback_ip_offset(data, link).ok_or(CaptureError::NotIp {
                what: "BSD loopback packet",
                ethertype: None,
            })?;
            let ip = data.get(off..).ok_or(CaptureError::TooShort {
                what: "BSD loopback packet",
                need: off,
                got: data.len(),
            })?;
            SlicedPacket::from_ip(ip).map_err(|e| CaptureError::PacketDecode {
                what: "IP from BSD loopback packet",
                source: Box::new(e),
            })
        }
        // SLL2 has a 20-byte header and, unlike SLL v1, its protocol type sits
        // at offset 0. `etherparse` has no SLL2 parser at all, so this arm
        // does the whole walk itself.
        LinkType::LinuxSll2 => {
            if data.len() < SLL2_HEADER_LEN {
                return Err(CaptureError::TooShort {
                    what: "Linux SLL2 packet",
                    need: SLL2_HEADER_LEN,
                    got: data.len(),
                });
            }
            let off = match sll_payload(
                data,
                SLL2_ARPHRD_OFF,
                SLL2_PROTO_OFF,
                SLL2_HEADER_LEN,
                budget,
            ) {
                Some(EthPayload::Ip(off)) => off,
                // The field is an EtherType, and not one this walk follows:
                // ARP, LLDP. Read as IP it failed as a decode error, which
                // named nothing.
                Some(_) => {
                    return Err(CaptureError::NotIp {
                        what: "Linux SLL2 packet",
                        ethertype: named_ethertype(u16::from_be_bytes([
                            data[SLL2_PROTO_OFF],
                            data[SLL2_PROTO_OFF + 1],
                        ])),
                    });
                }
                None => {
                    return Err(CaptureError::NotIp {
                        what: "Linux SLL2 packet",
                        ethertype: None,
                    });
                }
            };
            slice_ip_at(data, off, "IP from Linux SLL2 packet")
        }
    }
}

/// Parse a raw captured [`Packet`] into a [`ParsedPacket`].
///
/// Walks through link-layer, network, and transport headers based on
/// the packet's `link_type`. Handles:
/// - Ethernet II (DLT_EN10MB), including VLAN / QinQ — 802.1Q (0x8100),
///   802.1ad (0x88A8) and the unregistered legacy 0x9100, up to
///   three stacked tags
/// - PPPoE Session (RFC 2516) inside Ethernet, including behind VLAN / QinQ
///   tags — the access encapsulation on DSL and much FTTH. Both the
///   uncompressed and the protocol-field-compressed PPP Protocol field are
///   accepted; PPPoE Discovery (0x8863) is not IP and is rejected.
/// - Linux cooked capture (DLT_LINUX_SLL / SLL2), including PPPoE Session and
///   a re-inserted VLAN tag inside either — the protocol type is read at
///   offset 14 on SLL and offset 0 on SLL2, and only where the frame's
///   ARPHRD_ type makes it an EtherType at all
/// - PPP as a link layer: DLT_PPP (9) with or without [RFC 1662 section 3.1](https://www.rfc-editor.org/rfc/rfc1662.html#section-3.1) HDLC
///   address/control octets, DLT_PPP_SERIAL (50) with them, and
///   DLT_PPP_ETHER (51), which is a bare PPPoE session packet
/// - Raw IP: DLT_RAW (12) for either version, DLT_IPV4 (228) and DLT_IPV6
///   (229) for the one version each declares
/// - BSD loopback (DLT_NULL, DLT_LOOP): a 4-byte address family then the IP
///   header, host byte order on DLT_NULL and network byte order on DLT_LOOP
/// - MPLS (0x8847 / 0x8848), NSH (0x894F), MACsec (0x88E5) and the PBB I-TAG
///   (0x88E7) inside Ethernet, each behind VLAN tags or the others
/// - Encapsulation stripping: IP-in-IP (protocol 4), 6in4 (41), GRE (47)
///   including Transparent Ethernet Bridging, MPLS-in-IP (137) and the
///   Authentication Header (51); plus the UDP tunnels claimed by destination
///   port (VXLAN, GTP-U, Geneve, Teredo, L2TP). See the module docs for the
///   shared depth budget that bounds all of them together.
///
/// # Errors
///
/// Returns a matchable [`CaptureError`] when the packet cannot be parsed
/// (e.g., too short, unsupported link type, non-IP traffic like ARP).
///
/// # Examples
///
/// ```
/// use sipnab::capture::packet::Packet;
/// use sipnab::capture::parse::parse_packet;
/// use sipnab::CaptureError;
///
/// // A minimal raw-IP (DLT_RAW = 12) UDP packet: IPv4 header + UDP header.
/// let ip_udp: Vec<u8> = vec![
///     0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, // IPv4, proto 17 (UDP)
///     10, 0, 0, 1, 10, 0, 0, 2, // 10.0.0.1 -> 10.0.0.2
///     0x13, 0xc4, 0x13, 0xc4, 0, 8, 0, 0, // 5060 -> 5060, len 8
/// ];
/// let pkt = Packet::new(chrono::Utc::now(), ip_udp, 28, 28, None, 12);
/// let parsed = parse_packet(&pkt)?;
/// assert_eq!(parsed.src_port, 5060);
/// assert_eq!(parsed.dst_addr.to_string(), "10.0.0.2");
///
/// // Unsupported link types are a matchable error:
/// let odd = Packet::new(chrono::Utc::now(), vec![0; 64], 64, 64, None, 147);
/// assert!(matches!(
///     parse_packet(&odd),
///     Err(CaptureError::UnsupportedLinkType(147))
/// ));
/// # Ok::<(), sipnab::CaptureError>(())
/// ```
pub fn parse_packet(packet: &Packet) -> Result<ParsedPacket, CaptureError> {
    let mut parsed = parse_packet_unstamped(packet)?;
    // Stamp provenance once, at the boundary, rather than threading it through
    // the encapsulation recursion. Every return path in the header walk --
    // plain, IP-in-IP, GRE, SCTP, the pre-parsed HEP shortcut -- funnels back
    // through here, so one assignment covers all of them. A parameter carried
    // down through `parse_inner_ip` and `parse_gre` would be one more thing the
    // next decapsulation path could forget to pass, and a frame that silently
    // loses its pointer is indistinguishable from one that never had one.
    parsed.frame = packet.frame_locator();
    // The bytes ride along from the same one site, for the same reason: every
    // decapsulation path funnels back through here, so nothing can acquire a
    // pointer without acquiring what verifies it. A refcount on an allocation
    // `payload` already holds -- not a copy, and not a hash. The hash happens
    // where the pointer is KEPT, which is ~7% of frames on a carrier corpus.
    parsed.frame_bytes = Some(packet.data.clone());
    Ok(parsed)
}

/// [`parse_packet`] without the provenance stamp — the header walk itself.
///
/// Split out so the stamp has exactly one site. Callers want `parse_packet`.
fn parse_packet_unstamped(packet: &Packet) -> Result<ParsedPacket, CaptureError> {
    // Short-circuit: when the packet's source already knows the
    // addressing (e.g. HEP listener that reads it from HEP chunks),
    // skip link/IP/transport parsing and produce a ParsedPacket
    // directly. `data` is the transport-layer payload only.
    if let Some(meta) = &packet.pre_parsed {
        // A non-SIP transport (not UDP/TCP/SCTP) carries no message we can
        // label without guessing; reject it so downstream never sees a
        // mislabeled transport (e.g. ESP silently reported as UDP). A number a
        // HEP wrapper asserted reads by the proxies' conventions instead:
        // OpenSIPS and Kamailio name a decrypted TLS or WebSocket leg with 22,
        // 50 or 6, and the top Via narrows it (issue #301, `hep_transport`).
        // A uprobe read has no wrapper and gets no such reading.
        // A vCon names its transport in words, TLS and WebSocket included,
        // and the rebuilt message reports exactly that.
        let transport = if let Some(vcon) = meta.vcon {
            Some(vcon.transport)
        } else if meta.hep.is_some() {
            hep_transport(meta.ip_protocol, &packet.data)
        } else {
            ip_protocol_to_transport(meta.ip_protocol)
        }
        .ok_or(CaptureError::UnsupportedIpProtocol(meta.ip_protocol))?;
        return Ok(ParsedPacket {
            // Carried, not dropped. A uprobe read's whole provenance is this
            // pointer -- it is the only thing that says which process the
            // bytes came out of -- and a HEP packet's pointer is equally
            // meaningful. `frame_locator` yields None when either half is
            // missing, which is the old behavior for sources that set neither.
            frame: packet.frame_locator(),
            // Mirrors `frame` on the same reasoning: this path carries a real
            // pointer, so it carries what verifies one. A refcount on an
            // allocation `payload` already holds, not a copy.
            frame_bytes: Some(packet.data.clone()),
            timestamp: packet.timestamp,
            src_addr: meta.src_addr,
            dst_addr: meta.dst_addr,
            src_port: meta.src_port,
            dst_port: meta.dst_port,
            transport,
            payload: packet.data.clone(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: meta.ip_protocol,
            // No IP header was observed. HEP delivers addressing in chunks a
            // remote sender asserted, and carries no DSCP chunk at all, so
            // there is nothing to read and nothing honest to guess. `Some(0)`
            // here would tell an operator their HEP-fed trunk is unmarked.
            dscp: None,
            // Pre-parsed no longer implies HEP: a uprobe read has no IP header
            // either. The kind comes from the source name through the SAME
            // function that recovers it for a frame pointer, so the two cannot
            // disagree about the same string -- and a disagreement here would
            // decide whether scanner-kill may transmit.
            input_origin: match packet
                .interface
                .as_deref()
                .map(crate::capture::packet::FrameSource::from_source_name)
            {
                _ if meta.vcon.is_some() => InputOrigin::Vcon,
                Some(crate::capture::packet::FrameSource::Uprobe { .. }) => InputOrigin::Uprobe,
                _ => InputOrigin::Hep,
            },
            hep: meta.hep.clone(),
        });
    }

    let data = &packet.data;
    let budget = &mut Budget::new();

    // First-pass parse based on link type
    let sliced = slice_link_layer(packet.link_type, data, budget)?;

    // Extract IP-layer information
    let net = sliced.net.as_ref().ok_or_else(|| CaptureError::NotIp {
        what: "packet",
        ethertype: sliced
            .payload_ether_type()
            .and_then(|t| named_ethertype(t.0)),
    })?;
    if matches!(net, NetSlice::Arp(_)) {
        return Err(ARP_PACKET);
    }

    // Check for encapsulation and handle recursively
    let ip_payload = net
        .ip_payload_ref()
        .ok_or(CaptureError::NoIpPayload { what: "packet" })?;

    if let Some(parsed) = walk_ip_encapsulation(
        packet.timestamp,
        &packet.data,
        net,
        ip_payload.ip_number,
        ip_payload.payload,
        ip_payload.fragmented,
        budget,
    ) {
        return parsed;
    }

    // Normal (non-encapsulated) packet — extract fields
    extract_parsed_packet(
        packet.timestamp,
        &packet.data,
        net,
        &sliced.transport,
        budget,
    )
}

// ── Encapsulation helpers ─────────────────────────────────────────────

/// Maximum encapsulation layers walked in one frame.
///
/// Deliberately a budget for the *whole* frame rather than a per-kind depth:
/// see [`Budget`].
const MAX_ENCAP_DEPTH: u8 = 5;

/// The one encapsulation budget for one frame's walk.
///
/// Every decapsulation in this file — VLAN-adjacent link tunnels (PPPoE, MPLS,
/// NSH, MACsec, PBB), IP-in-IP, 6in4, GRE, GRE-TEB, AH, MPLS-in-IP and every
/// UDP tunnel — spends from this single counter, threaded by `&mut` through
/// the whole walk so a nested layer cannot get a fresh allowance.
///
/// A per-kind limit would be no limit at all. Capture data is
/// attacker-controlled, and each encapsulation this parser learns adds another
/// axis to alternate along: MACsec inside QinQ inside MPLS inside GTP-U inside
/// IP-in-IP would otherwise walk five times as far as five layers of any one
/// of them, for a frame that costs the sender nothing to build. Sharing the
/// counter makes the walk's depth — and so its cost, and its stack usage —
/// a property of the parser rather than of the frame.
///
/// Not `Copy`, on purpose: a copy is a second budget.
#[derive(Debug)]
struct Budget {
    /// Layers already spent by this frame.
    spent: u8,
}

impl Budget {
    /// A frame's full allowance.
    const fn new() -> Self {
        Self { spent: 0 }
    }

    /// Charge one encapsulation layer, or `None` once the frame has spent
    /// [`MAX_ENCAP_DEPTH`] of them.
    ///
    /// The `Option` shape is for the link-layer walk, which has no error
    /// channel; [`Budget::charge`] is the same gate for callers that do.
    fn spend(&mut self) -> Option<()> {
        if self.spent >= MAX_ENCAP_DEPTH {
            return None;
        }
        self.spent += 1;
        Some(())
    }

    /// [`Budget::spend`], reporting the refusal as `EncapTooDeep`.
    ///
    /// `kind` names the layer that could not be walked, so the error says
    /// which encapsulation the frame ran out of budget on.
    fn charge(&mut self, kind: &'static str) -> Result<(), CaptureError> {
        self.spend().ok_or(CaptureError::EncapTooDeep {
            kind,
            limit: MAX_ENCAP_DEPTH,
        })
    }
}

/// IANA IP protocol 137, MPLS-in-IP ([RFC 4023 section 3](https://www.rfc-editor.org/rfc/rfc4023.html#section-3): "IANA has assigned the IP
/// protocol number 137 for MPLS-in-IP"). The label stack begins at the first
/// byte after the IP header.
const IP_PROTO_MPLS_IN_IP: IpNumber = IpNumber(137);

/// Dispatch one IP payload to whatever encapsulation its protocol number
/// names, or `None` when the payload is not an encapsulation this parser
/// walks.
///
/// Shared by the outer parse and by [`parse_inner_ip`] so a tunnel nested
/// inside another is decoded exactly like one at the top, and so a newly
/// supported protocol number cannot be wired into one of the two and forgotten
/// in the other.
///
/// `ip_data` is the IP payload — the bytes after the IP header — and must
/// alias `data`, because the offset-based decapsulators are handed absolute
/// offsets into the frame.
///
/// Every arm requires `!fragmented`: a non-first fragment's payload is not a
/// tunnel header but the middle of one, and a first fragment carries only the
/// head of whatever it wraps.
fn walk_ip_encapsulation(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    net: &NetSlice<'_>,
    ip_number: IpNumber,
    ip_data: &[u8],
    fragmented: bool,
    budget: &mut Budget,
) -> Option<Result<ParsedPacket, CaptureError>> {
    if fragmented {
        return None;
    }
    match ip_number {
        // IP-in-IP (protocol 4) and 6in4 (protocol 41). `parse_inner_ip` uses
        // `SlicedPacket::from_ip`, which detects the inner IP version, so it
        // handles both alike.
        IpNumber::IPV4 | IpNumber::IPV6 => Some(parse_inner_ip(timestamp, data, ip_data, budget)),
        IpNumber::GRE => Some(parse_gre(timestamp, data, ip_data, budget)),
        IP_PROTO_MPLS_IN_IP => Some(parse_mpls_in_ip(timestamp, data, ip_data, budget)),
        // AH authenticates without encrypting, so what it protects is in the
        // clear. `etherparse` walks a single AH itself; reaching this arm
        // means a second one, which it stops at.
        IpNumber::AUTHENTICATION_HEADER => {
            Some(parse_after_ah(timestamp, data, net, ip_data, budget))
        }
        // ESP is read only when its payload proves to be NULL-encrypted: a
        // trailer and a transport header whose checksum holds. Ciphertext
        // stays opaque and named; see `esp_null_payload`.
        IpNumber::ENCAPSULATING_SECURITY_PAYLOAD => {
            Some(parse_after_esp(timestamp, data, net, ip_data, budget))
        }
        _ => None,
    }
}

/// Parse an inner IP packet (from IP-in-IP or after GRE stripping).
///
/// The `depth` parameter tracks recursion depth to prevent stack exhaustion
/// from maliciously crafted packets with deeply nested encapsulation.
///
/// # Arguments
///
/// * `timestamp` — capture time carried through from the outer packet.
/// * `data` — the original packet's refcounted buffer, used so the payload
///   can be sliced zero-copy.
/// * `ip_data` — the inner bytes starting at the inner IP header.
/// * `budget` — the frame's shared encapsulation budget; one unit is spent
///   here, before anything is decoded.
///
/// # Returns
///
/// The `ParsedPacket` for the innermost packet after stripping any further
/// encapsulation layers.
///
/// # Errors
///
/// Returns `EncapTooDeep` once the frame's [`Budget`] is spent, or the
/// decode/extraction errors of the nested parse.
fn parse_inner_ip(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    ip_data: &[u8],
    budget: &mut Budget,
) -> Result<ParsedPacket, CaptureError> {
    budget.charge("IP-in-IP")?;

    let sliced = SlicedPacket::from_ip(ip_data).map_err(|e| CaptureError::PacketDecode {
        what: "inner IP packet",
        source: Box::new(e),
    })?;

    let net = sliced.net.as_ref().ok_or(CaptureError::NotIp {
        what: "inner packet",
        ethertype: None,
    })?;

    // Check for nested encapsulation (unlikely but possible)
    let ip_payload = net.ip_payload_ref().ok_or(CaptureError::NoIpPayload {
        what: "inner packet",
    })?;

    if let Some(parsed) = walk_ip_encapsulation(
        timestamp,
        data,
        net,
        ip_payload.ip_number,
        ip_payload.payload,
        ip_payload.fragmented,
        budget,
    ) {
        return parsed;
    }

    extract_parsed_packet(timestamp, data, net, &sliced.transport, budget)
}

/// Parse an MPLS-in-IP packet (RFC 4023): a label stack sitting directly on
/// an IP header, no shim protocol in between.
///
/// `ip_data` is the IP payload and must alias `data`: `mpls::decap` measures
/// from the frame rather than from a subslice, so the payload's absolute
/// offset has to be recovered before the stack is handed over. Passing the
/// subslice's own base would point the label walk at the frame's Ethernet
/// header.
///
/// # Errors
///
/// `EncapTooDeep` once the frame's [`Budget`] is spent, `NotIp` for a label
/// stack that does not resolve to a packet this parser can read, or the
/// nested parse's errors.
fn parse_mpls_in_ip(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    ip_data: &[u8],
    budget: &mut Budget,
) -> Result<ParsedPacket, CaptureError> {
    budget.charge("MPLS-in-IP")?;
    const UNREADABLE: CaptureError = CaptureError::NotIp {
        what: "MPLS-in-IP payload",
        ethertype: None,
    };
    let base = subslice_range(data, ip_data).ok_or(UNREADABLE)?;
    let inner = tunnel::mpls::decap(data, base.start).ok_or(UNREADABLE)?;
    parse_tunnel_inner(timestamp, data, inner, budget)
}

/// Continue the walk into whatever a decapsulator reported.
///
/// The single place an [`Inner`] becomes a parse, so every tunnel — MPLS, NSH,
/// PBB, VXLAN, GTP-U, Geneve, Teredo, L2TP, GRE-TEB — reaches the inner packet
/// by the same route and gets the same treatment for an unreadable payload.
///
/// No budget is spent here: the caller that produced the `Inner` already paid
/// for the layer it stripped.
///
/// # Errors
///
/// `TooShort` when the reported offset is past the captured frame, `NotIp`
/// naming the encapsulation for an [`Inner::Opaque`] payload, or the nested
/// parse's own errors.
fn parse_tunnel_inner(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    inner: Inner,
    budget: &mut Budget,
) -> Result<ParsedPacket, CaptureError> {
    match inner {
        Inner::Ip(off) => {
            let ip = data.get(off..).ok_or(CaptureError::TooShort {
                what: "encapsulated IP packet",
                need: off,
                got: data.len(),
            })?;
            parse_inner_ip(timestamp, data, ip, budget)
        }
        Inner::Ethernet(off) => parse_encapsulated_ethernet(timestamp, data, off, budget),
        // A diagnosis, not a decode failure: the frame was understood well
        // enough to say what is in it and why it cannot be read.
        Inner::Opaque(what) => Err(CaptureError::NotIp {
            what,
            ethertype: None,
        }),
    }
}

/// Parse a complete Ethernet II frame that arrived inside a tunnel.
///
/// `frame_start` is the offset of the encapsulated frame's destination MAC
/// within `data`. The frame gets the ordinary [`eth_payload`] walk — VLAN tags
/// and all — because an encapsulated frame is an ordinary frame; VXLAN and
/// GRE-TEB both carry tagged frames in the field.
///
/// # Errors
///
/// `NotIp` for an inner frame that carries no IP layer (or one this parser
/// cannot read), `TooShort` for a frame cut off before its payload, or the
/// nested parse's errors.
fn parse_encapsulated_ethernet(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    frame_start: usize,
    budget: &mut Budget,
) -> Result<ParsedPacket, CaptureError> {
    match eth_payload(data, frame_start, budget) {
        Some(EthPayload::Ip(off)) => {
            let ip = data.get(off..).ok_or(CaptureError::TooShort {
                what: "encapsulated Ethernet frame",
                need: off,
                got: data.len(),
            })?;
            parse_inner_ip(timestamp, data, ip, budget)
        }
        Some(EthPayload::Opaque(what)) => Err(CaptureError::NotIp {
            what,
            ethertype: Some(ETHERTYPE_MACSEC),
        }),
        // An inner ARP / LLDP / unknown EtherType, or a walk that ran out of
        // budget or off the end of the capture. Either way there is no inner
        // IP packet to report.
        Some(EthPayload::Other) | None => Err(CaptureError::NotIp {
            what: "encapsulated Ethernet frame",
            ethertype: None,
        }),
    }
}

// ── IP Authentication Header (RFC 4302) ───────────────────────────────

/// Octets of AH that are present regardless of the ICV: Next Header (1),
/// Payload Len (1), RESERVED (2), SPI (4) and Sequence Number (4)
/// ([RFC 4302 section 2](https://www.rfc-editor.org/rfc/rfc4302.html#section-2)).
const AH_FIXED_LEN: usize = 12;

/// Octets per unit of AH's Payload Len field.
///
/// [RFC 4302 section 2.2](https://www.rfc-editor.org/rfc/rfc4302.html#section-2.2) defines Payload Len as "the length of this Authentication
/// Header in 4-octet units, minus 2" — the IPv6 extension-header convention
/// ([RFC 8200 section 4.2](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.2)), which AH follows even over IPv4. So a 24-octet AH (the
/// 12 fixed octets plus a 96-bit ICV — the ICV length in the worked example of
/// [RFC 4302 section 2.2](https://www.rfc-editor.org/rfc/rfc4302.html#section-2.2), and "the default authenticator length" per
/// [RFC 2404 section 2](https://www.rfc-editor.org/rfc/rfc2404.html#section-2)) writes 4,
/// not 6 and not 24. Reading the field as octets, or forgetting the bias,
/// lands the walk in the middle of the ICV.
const AH_LEN_UNIT: usize = 4;

/// The bias subtracted from AH's true length before it is written to Payload
/// Len; see [`AH_LEN_UNIT`].
const AH_LEN_BIAS: usize = 2;

/// The UDP header (RFC 768): source and destination ports, Length, Checksum.
const UDP_HEADER_LEN: usize = 8;

/// The TCP header without options ([RFC 9293 section 3.1](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.1)), i.e. a Data Offset of 5.
const TCP_HEADER_MIN: usize = 20;

/// The protected payload of one Authentication Header: its Next Header value
/// and the bytes that follow the header.
///
/// `ah` starts at the AH itself. Returns `None` — never a panic, never a read
/// past `ah` — for a header truncated before its fixed part, a Payload Len
/// that describes a header shorter than the fixed part, or one that runs past
/// the captured bytes.
fn ah_payload(ah: &[u8]) -> Option<(u8, &[u8])> {
    let next_header = *ah.first()?;
    let header_len = usize::from(*ah.get(1)?)
        .checked_add(AH_LEN_BIAS)?
        .checked_mul(AH_LEN_UNIT)?;
    // A header shorter than its own mandatory fields is not an AH, and
    // trusting it would move the walk backwards.
    if header_len < AH_FIXED_LEN {
        return None;
    }
    Some((next_header, ah.get(header_len..)?))
}

/// Walk one or more stacked Authentication Headers and parse what they
/// protect.
///
/// AH provides "connectionless integrity, data origin authentication, and an
/// optional anti-replay service" ([RFC 4302 section 1](https://www.rfc-editor.org/rfc/rfc4302.html#section-1)) and **no confidentiality**, so
/// unlike ESP the protected payload is sitting in the capture in plain text.
/// Throwing it away loses signaling that is legible.
///
/// Both IPsec modes are handled, because they put different things behind the
/// header. In tunnel mode the payload is a whole IP packet and the addresses
/// that matter are the inner ones. In transport mode AH protects the transport
/// header of *this* datagram, so the outer addresses are already the right
/// ones and only the ports and payload come from behind the header — which is
/// why `net` is threaded in here.
///
/// # Errors
///
/// `EncapTooDeep` once the frame's [`Budget`] is spent, `TooShort` for a
/// truncated header, `UnsupportedIpProtocol` for a protected protocol that is
/// not IPv4, IPv6, UDP or TCP, or the nested parse's errors.
fn parse_after_ah(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    net: &NetSlice<'_>,
    ah_data: &[u8],
    budget: &mut Budget,
) -> Result<ParsedPacket, CaptureError> {
    let mut next = IpNumber::AUTHENTICATION_HEADER;
    let mut rest = ah_data;
    // Bounded by the budget, which every header spends from: a chain of AH
    // Next Header values pointing at each other cannot spin.
    while next == IpNumber::AUTHENTICATION_HEADER {
        budget.charge("AH")?;
        let (nh, protected) = ah_payload(rest).ok_or(CaptureError::TooShort {
            what: "IP Authentication Header",
            need: AH_FIXED_LEN,
            got: rest.len(),
        })?;
        next = IpNumber(nh);
        rest = protected;
    }

    // Tunnel mode: the protected payload is a complete IP packet.
    if next == IpNumber::IPV4 || next == IpNumber::IPV6 {
        return parse_inner_ip(timestamp, data, rest, budget);
    }

    // Transport mode: the addresses stay outer and only the transport header
    // moved, so the ordinary extraction runs against the outer `net` with a
    // transport slice taken from behind the header.
    let (sliced, need) = match next {
        // Lax on the UDP Length field for the same reason the rest of this
        // file is: a snaplen-truncated capture legitimately holds less than
        // the header declares, and refusing those would drop real traffic.
        IpNumber::UDP => (
            UdpSlice::from_slice_lax(rest).ok().map(TransportSlice::Udp),
            UDP_HEADER_LEN,
        ),
        IpNumber::TCP => (
            TcpSlice::from_slice(rest).ok().map(TransportSlice::Tcp),
            TCP_HEADER_MIN,
        ),
        _ => return Err(CaptureError::UnsupportedIpProtocol(next.0)),
    };
    let transport = sliced.ok_or(CaptureError::TooShort {
        what: "AH-protected transport header",
        need,
        got: rest.len(),
    })?;

    let mut parsed = extract_parsed_packet(timestamp, data, net, &Some(transport), budget)?;
    // The outer IP header says 51; what it protects is what the packet
    // actually carries, and it is what fragment reassembly and every consumer
    // downstream need to see.
    parsed.ip_protocol = next.0;
    Ok(parsed)
}

/// Integrity Check Value lengths an ESP-NULL trailer is looked for behind,
/// most common first.
///
/// 12 octets is HMAC-MD5-96 and HMAC-SHA-1-96, the two 3GPP TS 33.203 requires
/// for IMS; 16 is HMAC-SHA-256-128 ([RFC 4868](https://www.rfc-editor.org/rfc/rfc4868.html)); 24 and 32 are its
/// SHA-384 and SHA-512 siblings. Each length is one more way a random payload
/// could pass, which the checks below make negligible, but the list stays
/// short for that reason.
const ESP_ICV_LENGTHS: [usize; 4] = [12, 16, 24, 32];

/// SPI and sequence number: the ESP header ([RFC 4303 section 2](https://www.rfc-editor.org/rfc/rfc4303.html#section-2)).
const ESP_HEADER_LEN: usize = 8;

/// The transport segment inside an ESP packet with NULL encryption
/// ([RFC 2410](https://www.rfc-editor.org/rfc/rfc2410.html)), and the protocol it carries.
///
/// ESP names neither its cipher nor its ICV length on the wire, so NULL
/// encryption can only be recognized by what the payload IS. It is accepted
/// only when every one of these holds for some ICV length:
///
/// - the trailer's Next Header is TCP or UDP, the transports that carry SIP;
/// - the padding before Pad Length is [RFC 4303 section 2.4](https://www.rfc-editor.org/rfc/rfc4303.html#section-2.4)'s default,
///   1, 2, 3, ..., and the trailer ends on a 4-octet boundary as section 2.4
///   requires;
/// - the transport header inside is consistent -- a TCP data offset inside
///   the segment, a UDP Length equal to the datagram -- and its checksum,
///   computed with the pseudo-header of `src` and `dst`, holds.
///
/// A ciphertext passes all of that with probability well under one in a
/// billion per packet: two Next Header values out of 256, a padding pattern,
/// and a 16-bit checksum. That margin is the point. Reading ciphertext as
/// SIP would fabricate a call, which is worse than missing one, so a checksum
/// of zero is accepted only where it means "none" (UDP over IPv4).
///
/// `src` and `dst` are the addresses of the IP header carrying the ESP. In
/// transport mode -- what IMS uses -- those are the addresses the checksum was
/// computed over. `None` for anything else, including ESP that is encrypted.
#[must_use]
pub(crate) fn esp_null_payload(src: IpAddr, dst: IpAddr, esp: &[u8]) -> Option<(u8, &[u8])> {
    // SPI 0 is reserved (RFC 4303 section 2.1); RFC 3948 uses it to mark a
    // non-ESP packet on UDP 4500, so it is never ESP here either.
    if esp.get(..4)? == [0, 0, 0, 0] {
        return None;
    }
    let after_header = esp.get(ESP_HEADER_LEN..)?;
    for icv in ESP_ICV_LENGTHS {
        let Some(body_len) = after_header.len().checked_sub(icv) else {
            continue;
        };
        if body_len < 2 || body_len % 4 != 0 {
            continue;
        }
        let body = &after_header[..body_len];
        let next_header = body[body_len - 1];
        if next_header != 6 && next_header != 17 {
            continue;
        }
        let pad_len = usize::from(body[body_len - 2]);
        let Some(inner_len) = body_len.checked_sub(2 + pad_len) else {
            continue;
        };
        let default_padding = body[inner_len..body_len - 2]
            .iter()
            .enumerate()
            .all(|(i, &b)| usize::from(b) == i + 1);
        if !default_padding {
            continue;
        }
        let inner = &body[..inner_len];
        if transport_checksum_holds(src, dst, next_header, inner) {
            return Some((next_header, inner));
        }
    }
    None
}

/// Whether `segment` is a whole TCP segment or UDP datagram whose header is
/// self-consistent and whose checksum holds over the `src`/`dst`
/// pseudo-header ([RFC 9293 section 3.1](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.1), [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html), [RFC 8200 section 8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1)).
fn transport_checksum_holds(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> bool {
    match protocol {
        6 => {
            let Some(&offset_byte) = segment.get(12) else {
                return false;
            };
            let header_len = usize::from(offset_byte >> 4) * 4;
            if header_len < TCP_HEADER_MIN || header_len > segment.len() {
                return false;
            }
        }
        17 => {
            let Some(length) = segment.get(4..6) else {
                return false;
            };
            if usize::from(u16::from_be_bytes([length[0], length[1]])) != segment.len() {
                return false;
            }
            if segment[6..8] == [0, 0] {
                // "No checksum" is legal for UDP over IPv4 only.
                return src.is_ipv4();
            }
        }
        _ => return false,
    }
    let Ok(len) = u32::try_from(segment.len()) else {
        return false;
    };
    let mut sum: u64 = 0;
    let mut add = |bytes: &[u8]| {
        let (words, remainder) = bytes.as_chunks::<2>();
        for w in words {
            sum += u64::from(u16::from_be_bytes(*w));
        }
        if let [last] = remainder {
            sum += u64::from(*last) << 8;
        }
    };
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            add(&s.octets());
            add(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            add(&s.octets());
            add(&d.octets());
        }
        _ => return false,
    }
    add(&[0, protocol]);
    add(&len.to_be_bytes());
    add(segment);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Read the transport segment inside ESP with NULL encryption, or name the
/// ESP as unreadable.
///
/// Transport mode, as IMS uses it between a phone and its P-CSCF: the ESP
/// header sits where the transport header would, so the addresses stay the
/// outer ones and only the ports and payload come from inside -- the same
/// shape as [`parse_after_ah`], which this follows.
///
/// # Errors
///
/// `EncapTooDeep` once the frame's [`Budget`] is spent, and
/// `UnsupportedIpProtocol(50)` for ESP whose payload is not provably
/// NULL-encrypted -- ciphertext, a tunnel-mode payload, or a trailer the
/// capture cut off -- which the not-decoded tally then names.
fn parse_after_esp(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    net: &NetSlice<'_>,
    esp_data: &[u8],
    budget: &mut Budget,
) -> Result<ParsedPacket, CaptureError> {
    budget.charge("ESP")?;
    let esp = IpNumber::ENCAPSULATING_SECURITY_PAYLOAD.0;
    let (src, dst) = net_addresses(net).ok_or(CaptureError::UnsupportedIpProtocol(esp))?;
    let (next, segment) =
        esp_null_payload(src, dst, esp_data).ok_or(CaptureError::UnsupportedIpProtocol(esp))?;
    let transport = match next {
        6 => TcpSlice::from_slice(segment).ok().map(TransportSlice::Tcp),
        _ => UdpSlice::from_slice(segment).ok().map(TransportSlice::Udp),
    }
    .ok_or(CaptureError::UnsupportedIpProtocol(esp))?;
    let mut parsed = extract_parsed_packet(timestamp, data, net, &Some(transport), budget)?;
    // The outer header says 50; what it protects is what the packet carries,
    // and it is what TCP reassembly and every consumer downstream key on.
    parsed.ip_protocol = next;
    Ok(parsed)
}

/// The inner protocol and the offset the inner packet starts at, from a GRE
/// header's flags and its optional checksum / key / sequence fields.
///
/// Factored out of [`parse_gre`] because the ICMP walker needs to reach the
/// same inner packet, and two copies of this arithmetic would be two places
/// for a tunneled packet's start offset to drift.
///
/// # Errors
///
/// `TooShort` for a header truncated before its base or its optional fields.
fn gre_inner_offset(gre_data: &[u8]) -> Result<(u16, usize), CaptureError> {
    if gre_data.len() < GRE_HEADER_MIN {
        return Err(CaptureError::TooShort {
            what: "GRE header",
            need: GRE_HEADER_MIN,
            got: gre_data.len(),
        });
    }

    let flags = u16::from_be_bytes([gre_data[0], gre_data[1]]);
    let protocol = u16::from_be_bytes([gre_data[2], gre_data[3]]);

    // Calculate variable header length based on optional fields
    let mut offset = GRE_HEADER_MIN;
    if flags & GRE_FLAG_CHECKSUM != 0 {
        offset += 4; // checksum (2) + reserved (2)
    }
    if flags & GRE_FLAG_KEY != 0 {
        offset += 4;
    }
    if flags & GRE_FLAG_SEQ != 0 {
        offset += 4;
    }

    if gre_data.len() < offset {
        return Err(CaptureError::TooShort {
            what: "GRE optional fields",
            need: offset,
            got: gre_data.len(),
        });
    }
    Ok((protocol, offset))
}

/// Parse a GRE-encapsulated packet.
///
/// Strips the GRE header (variable length based on flags) and re-parses
/// the inner IP packet.
///
/// # Arguments
///
/// * `timestamp` — capture time carried through from the outer packet.
/// * `data` — the original packet's refcounted buffer for zero-copy slicing.
/// * `gre_data` — bytes starting at the GRE header.
/// * `budget` — the frame's shared encapsulation budget.
///
/// # Returns
///
/// The `ParsedPacket` for the packet carried inside the GRE tunnel.
///
/// # Errors
///
/// Returns `EncapTooDeep` once the frame's [`Budget`] is spent, `TooShort` for
/// a truncated GRE header or optional fields, `UnsupportedGreProtocol` for a
/// payload type this parser does not decode, or the nested parse's errors.
fn parse_gre(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    gre_data: &[u8],
    budget: &mut Budget,
) -> Result<ParsedPacket, CaptureError> {
    let (protocol, offset) = gre_inner_offset(gre_data)?;
    let inner = &gre_data[offset..];

    match protocol {
        // `parse_inner_ip` charges the budget for this layer.
        ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => parse_inner_ip(timestamp, data, inner, budget),
        // Transparent Ethernet Bridging: a whole frame, so the Ethernet walk
        // is re-entered at its destination MAC.
        GRE_PROTO_TEB => {
            budget.charge("GRE-TEB")?;
            let frame_start = subslice_range(data, inner)
                .ok_or(CaptureError::UnsupportedGreProtocol(protocol))?
                .start;
            parse_encapsulated_ethernet(timestamp, data, frame_start, budget)
        }
        _ => Err(CaptureError::UnsupportedGreProtocol(protocol)),
    }
}

// ── Field extraction ──────────────────────────────────────────────────

/// Extract a [`ParsedPacket`] from already-parsed network and transport slices.
///
/// Pulls addresses, fragmentation fields, and the IP protocol from `net`,
/// then extracts ports/payload from `transport` — with special handling for
/// IP fragments (no transport header; ports 0) and SCTP (parsed manually,
/// failing closed to an empty payload on malformed chunks). `data` is the
/// original packet's refcounted buffer so payloads are zero-copy slices.
///
/// # Errors
///
/// Returns `NotIp` for ARP, `NoTransport` when a non-fragment packet lacks
/// a transport slice, and `Icmp` for ICMPv4/v6 traffic.
///
/// # Side effects
///
/// An ICMP/ICMPv6 *error* is recorded as evidence via
/// [`crate::pipeline::record_icmp_error`] before the `Icmp` error is returned
/// — see the comment on that arm for why the recording lives here. Nothing
/// else in this function touches shared state.
fn extract_parsed_packet(
    timestamp: DateTime<Utc>,
    data: &bytes::Bytes,
    net: &NetSlice<'_>,
    transport: &Option<TransportSlice<'_>>,
    budget: &mut Budget,
) -> Result<ParsedPacket, CaptureError> {
    // IP addresses
    let (src_addr, dst_addr, ip_id, fragment_offset, more_fragments, ip_protocol) = match net {
        NetSlice::Ipv4(v4) => {
            let hdr = v4.header();
            (
                IpAddr::V4(hdr.source_addr()),
                IpAddr::V4(hdr.destination_addr()),
                Some(u32::from(hdr.identification())),
                Some(hdr.fragments_offset().value()),
                hdr.more_fragments(),
                // The *payload's* protocol, not the header's, so an IPv4
                // packet carrying an Authentication Header reports what AH
                // protects rather than 51 — which is what `reparse_transport`
                // needs after fragment reassembly, and what IPv6 has always
                // reported here (`v6.payload().ip_number`).
                //
                // Only when the payload is whole: `etherparse` walks the AH
                // whenever the header names protocol 51, including on a
                // non-first fragment, where those bytes are the middle of the
                // datagram and not a header at all. A fragment must key on
                // the number the IP header actually states.
                if v4.payload().fragmented {
                    hdr.protocol().0
                } else {
                    v4.payload().ip_number.0
                },
            )
        }
        NetSlice::Ipv6(v6) => {
            let hdr = v6.header();
            // IPv6 fragmentation is carried in a Fragment extension header, not
            // the base header — pull its offset / MF / 32-bit id so fragments
            // are reassembled (otherwise each fragment is mis-parsed as a whole
            // datagram and the SIP message is silently dropped).
            //
            // The overwhelmingly common case is no extension headers at all, so
            // short-circuit on the empty chain: that path allocates nothing and
            // walks nothing. Only when extension headers are actually present do
            // we scan for the Fragment header. `etherparse`'s `IntoIterator` is
            // by value only (there is no by-reference iterator), so scanning
            // needs an owned `Ipv6ExtensionsSlice`; `.clone()` there is a
            // field-wise copy of a slice reference plus two small fields — no
            // heap allocation — and now happens off the hot path.
            let exts = v6.extensions();
            let (foff, more, id) = if exts.is_empty() {
                (None, false, None)
            } else {
                exts.clone()
                    .into_iter()
                    .find_map(|ext| match ext {
                        Ipv6ExtensionSlice::Fragment(f) => Some((
                            Some(f.fragment_offset().value()),
                            f.more_fragments(),
                            Some(f.identification()),
                        )),
                        _ => None,
                    })
                    .unwrap_or((None, false, None))
            };
            (
                IpAddr::V6(hdr.source_addr()),
                IpAddr::V6(hdr.destination_addr()),
                id,
                foff,
                more,
                // the ip_number from the payload (after ext headers)
                v6.payload().ip_number.0,
            )
        }
        // ARP (added as a NetSlice variant in etherparse 0.20) carries no IP
        // layer; sipnab only parses SIP/RTP over IP, so reject it here.
        NetSlice::Arp(_) => return Err(ARP_PACKET),
    };

    // The DSCP the network was asked to honor for this packet.
    //
    // Read here rather than in the tuple above because it is the only field
    // whose IPv4 and IPv6 accessors carry different names for the same six
    // bits — etherparse spells the IPv4 one `dcp` — and burying that in a
    // six-element tuple hides the asymmetry a reader has to know about.
    //
    // `net` is the INNERMOST network slice: `parse_inner_ip` re-slices and
    // re-enters this function per encapsulation layer, so every tunnel
    // (IP-in-IP, GRE, MPLS-in-IP, AH tunnel mode, VXLAN, GTP-U, Geneve,
    // Teredo, L2TP) records the marking of the packet the operator sent, not
    // the carrier's outer wrapper. That is the answer an operator wants: the
    // outer marking is the transit provider's business and the inner one is
    // theirs.
    let dscp = Some(match net {
        NetSlice::Ipv4(v4) => v4.header().dcp().value(),
        NetSlice::Ipv6(v6) => v6.header().dscp().value(),
        // Unreachable: the IP-address match above already bails on ARP.
        NetSlice::Arp(_) => 0,
    });

    // Check if this is a fragment (non-first fragment has no transport header)
    let is_fragment = match net {
        NetSlice::Ipv4(v4) => v4.header().is_fragmenting_payload(),
        NetSlice::Ipv6(_) => {
            // etherparse sets fragmented in the payload slice
            net.ip_payload_ref().map(|p| p.fragmented).unwrap_or(false)
        }
        // Unreachable: the IP-address match above already bails on ARP.
        NetSlice::Arp(_) => false,
    };

    // For non-first fragments, there's no transport header
    if is_fragment {
        let payload = net
            .ip_payload_ref()
            .map(|p| slice_of(data, p.payload))
            .unwrap_or_default();

        return Ok(ParsedPacket {
            frame: None,
            frame_bytes: None,
            timestamp,
            src_addr,
            dst_addr,
            src_port: 0,
            dst_port: 0,
            transport: TransportProto::Udp, // placeholder; reassembly will determine this
            payload,
            ip_id,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset,
            more_fragments,
            ip_protocol,
            dscp,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        });
    }

    // SCTP: etherparse does not parse SCTP, so it arrives with no transport
    // slice. Recover the ports and the SIP payload from the first complete DATA
    // chunk ourselves. On any malformed/truncated SCTP, fail closed to an empty
    // payload so downstream never misreads SCTP header bytes as a SIP message.
    if ip_protocol == 132 {
        let extracted = net.ip_payload_ref().and_then(|p| {
            let data_ref = find_sctp_data_chunk(p.payload, true)?;
            let sip = p.payload.get(data_ref.payload)?;
            Some((data_ref.src_port, data_ref.dst_port, slice_of(data, sip)))
        });
        let (src_port, dst_port, payload) = extracted.unwrap_or((0, 0, bytes::Bytes::new()));
        return Ok(ParsedPacket {
            frame: None,
            frame_bytes: None,
            timestamp,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            transport: TransportProto::Sctp,
            payload,
            ip_id,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset,
            more_fragments,
            ip_protocol,
            dscp,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        });
    }

    // Transport header extraction. A protocol this does not read leaves
    // carrying its number, so the not-decoded tally can name it -- ESP, OSPF,
    // VRRP -- instead of reporting "IP protocol not recorded".
    let transport_slice = transport
        .as_ref()
        .ok_or(CaptureError::UnsupportedIpProtocol(ip_protocol))?;

    // UDP tunnels (VXLAN, GTP-U, Geneve, Teredo, L2TP, UDP-encapsulated ESP)
    // are claimed by destination port, so the check runs here — after the
    // fragment return above, which is the fragment guard: `etherparse` slices
    // no transport at all for a fragmented payload, so a fragment never
    // reaches this line and a second guard here would be unreachable code
    // asserting the same thing.
    //
    // `udp.payload()` rather than the IP payload, deliberately: `etherparse`
    // bounds it by the UDP Length field, which is what makes Ethernet's
    // 60-octet minimum padding invisible to every length check the
    // decapsulators run. `base` comes from `subslice_range` against the SAME
    // `data` the returned offsets are used in. And only the destination port
    // is offered — a tunnel port appearing as the *source* port is an
    // ordinary ephemeral port on an RTP stream, and reading that stream's
    // samples as a tunnel header is how a decoder invents a call.
    if let TransportSlice::Udp(udp) = transport_slice
        && let Some(range) = subslice_range(data, udp.payload())
        && let Some(inner) = tunnel::udp::decap(udp.payload(), range.start, udp.destination_port())
    {
        // Charged only on a successful decap, so ordinary UDP — which is
        // almost all of it — pays nothing for tunnels being supported.
        budget.charge("UDP tunnel")?;
        return parse_tunnel_inner(timestamp, data, inner, budget);
    }

    match transport_slice {
        TransportSlice::Udp(udp) => Ok(ParsedPacket {
            frame: None,
            frame_bytes: None,
            timestamp,
            src_addr,
            dst_addr,
            src_port: udp.source_port(),
            dst_port: udp.destination_port(),
            transport: TransportProto::Udp,
            payload: slice_of(data, udp.payload()),
            ip_id,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset,
            more_fragments,
            ip_protocol,
            dscp,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        }),
        TransportSlice::Tcp(tcp) => Ok(ParsedPacket {
            frame: None,
            frame_bytes: None,
            timestamp,
            src_addr,
            dst_addr,
            src_port: tcp.source_port(),
            dst_port: tcp.destination_port(),
            transport: TransportProto::Tcp,
            payload: slice_of(data, tcp.payload()),
            ip_id,
            tcp_seq: Some(tcp.sequence_number()),
            tcp_flags: Some(TcpFlags {
                syn: tcp.syn(),
                ack: tcp.ack(),
                fin: tcp.fin(),
                rst: tcp.rst(),
                psh: tcp.psh(),
            }),
            fragment_offset,
            more_fragments,
            ip_protocol,
            dscp,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        }),
        // ICMP is still not a `ParsedPacket` — it carries no message, and
        // making one would put a header prefix into message counts and dialog
        // ladders. But the error it reports is the most diagnostic thing in
        // the capture, so the quoted datagram is recorded as EVIDENCE on the
        // way past.
        //
        // Recording here, rather than at the call sites, is deliberate. Every
        // path into the parser funnels through this arm — file, live, HEP,
        // `--cores`, and each encapsulation layer — so this is the one place
        // that cannot be forgotten. It is also the only place that is correct
        // under `--cores`: sharding routes packets by outer host pair, and an
        // ICMP error's outer pair is (router, sender), which is a different
        // pair from the dialog it is evidence about. Per-worker state would
        // scatter the evidence away from the dialog; the process-global store
        // in `pipeline` does not care which worker saw it.
        //
        // The cost is confined to ICMP: the arm is only reached for IP
        // protocol 1 and 58, so the UDP/TCP hot paths never touch the lock.
        TransportSlice::Icmpv4(_) | TransportSlice::Icmpv6(_) => {
            // The evidence store lives in `pipeline`, which wasm does not
            // build. Decoding the quote is not native-only (`parse_icmp_error`
            // runs on wasm); a wasm capture has nowhere to file it.
            #[cfg(not(target_arch = "wasm32"))]
            {
                let quote = IcmpMessage::from_transport(transport_slice)
                    .and_then(|msg| icmp_quote(timestamp, data, src_addr, dst_addr, &msg));
                if let Some(q) = quote {
                    crate::pipeline::record_icmp_error(&q);
                }
            }
            Err(CaptureError::Icmp)
        }
        // IGMP (etherparse 0.21) is multicast group management, not ICMP, so it
        // reports as "not UDP/TCP" rather than borrowing the ICMP error.
        TransportSlice::Igmp(_) => Err(CaptureError::NoTransport),
        // NOTE: this match is deliberately exhaustive — no `_` arm. When
        // etherparse adds a transport, the build must fail here so someone
        // decides whether it can carry SIP or RTP. A wildcard would silently
        // drop a future SIP-bearing transport instead of surfacing it.
        // (sipnab's SCTP handling runs earlier, at IP protocol 132.)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

/// Tests for header parsing across link types, encapsulation stripping,
/// SCTP DATA-chunk extraction, the pre-parsed (HEP) short-circuit, and the
/// cheap host-pair peek used for multi-core sharding.
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    type TestError = Box<dyn std::error::Error>;

    // Multi-core sharding (--cores): the cheap host-pair peek must extract the
    // outer src/dst IPs from the link+IP headers — for plain Ethernet, VLAN-tagged
    // frames, and gracefully return None for non-IP / truncated input (those
    // shard to worker 0). The peek must agree with the full parse on the IPs.
    /// `peek_host_pair` matches the full parse for plain and VLAN-tagged
    /// Ethernet, and returns `None` for non-IP or truncated frames.
    #[test]
    fn peek_host_pair_extracts_endpoints() -> Result<(), TestError> {
        use std::net::{IpAddr, Ipv4Addr};
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);

        // plain Ethernet/IPv4
        let pkt = make_packet(
            build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, b"x"),
            DLT_EN10MB,
        )?;
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        // and it agrees with the full parse
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );

        // 802.1Q VLAN-tagged: insert TPID 0x8100 + TCI before the IPv4 ethertype.
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, b"x");
        let mut vlan = base[0..12].to_vec(); // dst+src MAC
        vlan.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]); // VLAN tag, VID 100
        vlan.extend_from_slice(&base[12..]); // ethertype 0x0800 + IPv4 …
        assert_eq!(
            peek_host_pair(&make_packet(vlan, DLT_EN10MB)?),
            Some((IpAddr::V4(a), IpAddr::V4(b)))
        );

        // non-IP / truncated → None (caller shards these to worker 0)
        assert_eq!(
            peek_host_pair(&make_packet(vec![0u8; 8], DLT_EN10MB)?),
            None
        );
        assert_eq!(peek_host_pair(&make_packet(vec![], DLT_EN10MB)?), None);
        Ok(())
    }

    /// The transport peek reads a UDP or TCP frame's ports and payload, and
    /// agrees with the full parse about both.
    #[test]
    fn peek_transport_reads_ports_and_payload() -> Result<(), TestError> {
        let (a, b) = ([192, 0, 2, 10], [198, 51, 100, 20]);
        let udp = make_packet(build_eth_ipv4_udp(a, b, 5060, 5062, b"OPTIONS"), DLT_EN10MB)?;
        assert_eq!(
            peek_transport(&udp),
            Some(TransportPeek::Udp {
                src_port: 5060,
                dst_port: 5062,
                payload: b"OPTIONS",
            })
        );
        let parsed = parse_packet(&udp)?;
        assert_eq!(&parsed.payload[..], b"OPTIONS");

        let tcp = make_packet(
            build_eth_ipv4_tcp(a, b, 40000, 5060, 7, 0x18, b"INVITE"),
            DLT_EN10MB,
        )?;
        assert_eq!(
            peek_transport(&tcp),
            Some(TransportPeek::Tcp {
                src_port: 40000,
                dst_port: 5060,
                payload: b"INVITE",
            })
        );

        let v6 = make_packet(
            build_eth_ipv6_udp([0x20; 16], [0x30; 16], 5061, 5060, b"SIP/2.0"),
            DLT_EN10MB,
        )?;
        assert_eq!(
            peek_transport(&v6),
            Some(TransportPeek::Udp {
                src_port: 5061,
                dst_port: 5060,
                payload: b"SIP/2.0",
            })
        );
        Ok(())
    }

    /// An IP fragment is named as one, whichever fragment it is and in
    /// either IP version: the first carries ports that do not describe the
    /// rest, and the others carry none.
    #[test]
    fn peek_transport_names_every_fragment() -> Result<(), TestError> {
        let (a, b) = ([192, 0, 2, 10], [198, 51, 100, 20]);
        // IPv4 flags/offset sit at bytes 20-21 of an Ethernet frame.
        let mut first = build_eth_ipv4_udp(a, b, 5060, 5060, b"INVITE");
        first[20..22].copy_from_slice(&[0x20, 0x00]); // MF, offset 0
        let mut later = build_eth_ipv4_udp(a, b, 5060, 5060, b"body");
        later[20..22].copy_from_slice(&[0x00, 0xb9]); // last, offset 185
        for frame in [first, later] {
            assert_eq!(
                peek_transport(&make_packet(frame, DLT_EN10MB)?),
                Some(TransportPeek::Fragment)
            );
        }

        // IPv6: a Fragment extension header (44) between the header and UDP.
        let base = build_eth_ipv6_udp([0x20; 16], [0x30; 16], 5060, 5060, b"x");
        let mut v6 = base[..54].to_vec();
        v6[20] = 44; // next header: Fragment
        v6.extend_from_slice(&[17, 0, 0x00, 0x01, 0, 0, 0, 1]); // next UDP, MF
        v6.extend_from_slice(&base[54..]);
        assert_eq!(
            peek_transport(&make_packet(v6, DLT_EN10MB)?),
            Some(TransportPeek::Fragment)
        );
        Ok(())
    }

    /// `peek_frame` reads what `peek_host_pair` and `peek_transport` read,
    /// for every kind of frame those two tell apart: UDP and TCP over IPv4,
    /// UDP over IPv6, a fragment, a transport neither names, a frame with no
    /// IP header, and a pre-parsed packet, which has a host pair and no
    /// transport header.
    #[test]
    fn peek_frame_is_the_host_pair_and_transport_peeks_together() -> Result<(), TestError> {
        let (a, b) = ([192, 0, 2, 10], [198, 51, 100, 20]);
        let mut fragment = build_eth_ipv4_udp(a, b, 5060, 5060, b"INVITE");
        fragment[20..22].copy_from_slice(&[0x20, 0x00]); // MF, offset 0
        let pre_parsed = Packet::with_pre_parsed(
            chrono::Utc::now(),
            b"INVITE sip:x SIP/2.0\r\n\r\n".to_vec(),
            None,
            crate::capture::packet::PreParsed {
                src_addr: IpAddr::V4(a.into()),
                dst_addr: IpAddr::V4(b.into()),
                src_port: 5060,
                dst_port: 5060,
                ip_protocol: 17,
                hep: None,
                vcon: None,
            },
        );
        let packets = [
            make_packet(build_eth_ipv4_udp(a, b, 5060, 5062, b"OPTIONS"), DLT_EN10MB)?,
            make_packet(
                build_eth_ipv4_tcp(a, b, 40000, 5060, 7, 0x18, b"INVITE"),
                DLT_EN10MB,
            )?,
            make_packet(
                build_eth_ipv6_udp([0x20; 16], [0x30; 16], 5061, 5060, b"SIP/2.0"),
                DLT_EN10MB,
            )?,
            make_packet(fragment, DLT_EN10MB)?,
            make_packet(build_eth_ipv4_igmp(a, [224, 0, 0, 1]), DLT_EN10MB)?,
            make_packet(vec![0u8; 8], DLT_EN10MB)?,
            pre_parsed,
        ];
        for (i, packet) in packets.iter().enumerate() {
            assert_eq!(
                peek_frame(packet),
                FramePeek {
                    hosts: peek_host_pair(packet),
                    transport: peek_transport(packet),
                },
                "frame {i}"
            );
        }
        assert!(
            peek_frame(&packets[0]).hosts.is_some(),
            "the fixture holds frames with a host pair"
        );
        Ok(())
    }

    /// A frame that is neither UDP, TCP nor a fragment, or that the walk
    /// cannot read, yields no transport.
    #[test]
    fn peek_transport_names_nothing_else() -> Result<(), TestError> {
        let igmp = build_eth_ipv4_igmp([192, 0, 2, 10], [224, 0, 0, 1]);
        assert_eq!(peek_transport(&make_packet(igmp, DLT_EN10MB)?), None);
        let mut short = build_eth_ipv4_udp([192, 0, 2, 10], [198, 51, 100, 20], 5060, 5060, b"");
        short.truncate(14 + 20 + 4); // half a UDP header
        assert_eq!(peek_transport(&make_packet(short, DLT_EN10MB)?), None);
        assert_eq!(
            peek_transport(&make_packet(vec![0u8; 8], DLT_EN10MB)?),
            None
        );
        Ok(())
    }

    /// After reassembly, a UDP buffer yields its ports and the 8-byte
    /// header offset.
    #[test]
    fn reparse_transport_udp_recovers_ports_and_strips_header() -> Result<(), TestError> {
        // After IP reassembly the buffer is the IP payload = UDP header + body.
        // reparse must recover the ports and the offset past the 8-byte header.
        let mut buf = Vec::new();
        buf.extend_from_slice(&5060u16.to_be_bytes()); // src port
        buf.extend_from_slice(&5062u16.to_be_bytes()); // dst port
        buf.extend_from_slice(&0u16.to_be_bytes()); // len (ignored)
        buf.extend_from_slice(&0u16.to_be_bytes()); // cksum
        buf.extend_from_slice(b"OPTIONS sip:x SIP/2.0\r\n");
        let (sp, dp, tp, data) = reparse_transport(17, &buf).ok_or("udp reparse")?;
        assert_eq!((sp, dp), (5060, 5062));
        assert_eq!(tp, TransportProto::Udp);
        assert_eq!(&buf[data.start..data.start + 7], b"OPTIONS");
        assert_eq!(data.end, buf.len(), "the data runs to the end");
        Ok(())
    }

    /// A TCP buffer's header length comes from the data-offset nibble.
    #[test]
    fn reparse_transport_tcp_uses_data_offset() -> Result<(), TestError> {
        let mut buf = vec![0u8; 20];
        buf[0..2].copy_from_slice(&5060u16.to_be_bytes());
        buf[2..4].copy_from_slice(&40000u16.to_be_bytes());
        buf[12] = 5 << 4; // data offset = 5 words = 20 bytes, no options
        buf.extend_from_slice(b"INVITE");
        let (sp, dp, tp, data) = reparse_transport(6, &buf).ok_or("tcp reparse")?;
        assert_eq!((sp, dp), (5060, 40000));
        assert_eq!(tp, TransportProto::Tcp);
        assert_eq!(data, 20..buf.len(), "the data follows the 20-byte header");
        Ok(())
    }

    /// Truncated UDP/TCP buffers and unhandled protocols (SCTP) yield
    /// `None`.
    #[test]
    fn reparse_transport_rejects_truncated_and_unknown() -> Result<(), TestError> {
        assert!(reparse_transport(17, &[0, 0, 0]).is_none()); // < 8 bytes
        assert!(reparse_transport(6, &[0u8; 10]).is_none()); // < 20 bytes
        assert!(
            reparse_transport(132, &[0u8; 11]).is_none(),
            "SCTP < 12 bytes"
        );
        assert!(
            reparse_transport(1, &[0u8; 40]).is_none(),
            "ICMP: not handled"
        );
        Ok(())
    }

    // ── reparse_transport: SCTP (SCTP-REASSEMBLED-NOT-READ) ────────────

    /// The SCTP packet of `chunks` from 5060 to 5062.
    fn sctp_bytes(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut v = sctp_common_header(5060, 5062);
        for c in chunks {
            v.extend_from_slice(c);
        }
        v
    }

    /// A complete DATA chunk's user data is the data.
    #[test]
    fn reparse_sctp_reads_a_complete_chunk() -> Result<(), TestError> {
        let buf = sctp_bytes(&[sctp_data_chunk(0x03, b"OPTIONS sip:x SIP/2.0\r\n")]);
        let (sp, dp, tp, data) = reparse_transport(132, &buf).ok_or("sctp reparse")?;
        assert_eq!((sp, dp), (5060, 5062), "the common header's ports");
        assert_eq!(tp, TransportProto::Sctp, "SCTP");
        assert_eq!(&buf[data], b"OPTIONS sip:x SIP/2.0\r\n", "the user data");
        Ok(())
    }

    /// The data is the same range `parse_packet` reads from a whole packet.
    #[test]
    fn reparse_sctp_matches_the_whole_packet_path() -> Result<(), TestError> {
        let buf = sctp_bytes(&[sctp_data_chunk(0x03, b"INVITE sip:x SIP/2.0\r\n")]);
        let whole = build_eth_ipv4_sctp_raw([10, 0, 0, 1], [10, 0, 0, 2], &buf);
        let parsed = parse_packet(&make_packet(whole, DLT_EN10MB)?)?;
        let (_, _, _, data) = reparse_transport(132, &buf).ok_or("sctp reparse")?;
        assert_eq!(
            &buf[data],
            &parsed.payload[..],
            "one reading for both paths"
        );
        Ok(())
    }

    /// A chunk after a SACK is found.
    #[test]
    fn reparse_sctp_skips_a_bundled_control_chunk() -> Result<(), TestError> {
        let sack = vec![3u8, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0xff, 0xff, 0, 0, 0, 0];
        let buf = sctp_bytes(&[sack, sctp_data_chunk(0x03, b"BYE")]);
        let (_, _, _, data) = reparse_transport(132, &buf).ok_or("sctp reparse")?;
        assert_eq!(&buf[data], b"BYE", "the DATA chunk behind the SACK");
        Ok(())
    }

    /// A DATA fragment is no complete message: the data is empty, so the
    /// caller hands it to the SCTP reassembler.
    #[test]
    fn reparse_sctp_leaves_a_fragment_to_the_reassembler() -> Result<(), TestError> {
        let buf = sctp_bytes(&[sctp_data_chunk(0x02, b"INVITE part")]);
        let (sp, dp, tp, data) = reparse_transport(132, &buf).ok_or("sctp reparse")?;
        assert_eq!(
            (sp, dp, tp),
            (5060, 5062, TransportProto::Sctp),
            "header read"
        );
        assert!(data.is_empty(), "no complete chunk: {data:?}");
        Ok(())
    }

    /// A header with no chunks has ports and no data.
    #[test]
    fn reparse_sctp_header_only_has_no_data() -> Result<(), TestError> {
        let buf = sctp_bytes(&[]);
        let (_, _, _, data) = reparse_transport(132, &buf).ok_or("sctp reparse")?;
        assert!(data.is_empty(), "no chunk: {data:?}");
        Ok(())
    }

    /// A chunk whose length runs past the buffer yields no data.
    #[test]
    fn reparse_sctp_refuses_a_chunk_past_the_end() -> Result<(), TestError> {
        let mut buf = sctp_bytes(&[sctp_data_chunk(0x03, b"INVITE")]);
        buf[14..16].copy_from_slice(&200u16.to_be_bytes());
        let (_, _, _, data) = reparse_transport(132, &buf).ok_or("sctp reparse")?;
        assert!(data.is_empty(), "fail closed: {data:?}");
        Ok(())
    }

    /// A chunk length under its own header yields no data.
    #[test]
    fn reparse_sctp_refuses_a_chunk_length_under_four() -> Result<(), TestError> {
        let mut buf = sctp_bytes(&[sctp_data_chunk(0x03, b"INVITE")]);
        buf[14..16].copy_from_slice(&2u16.to_be_bytes());
        let (_, _, _, data) = reparse_transport(132, &buf).ok_or("sctp reparse")?;
        assert!(data.is_empty(), "fail closed: {data:?}");
        Ok(())
    }

    /// Exactly the 12-byte common header is enough to read the ports.
    #[test]
    fn reparse_sctp_accepts_exactly_the_common_header() -> Result<(), TestError> {
        let buf = sctp_common_header(1, 2);
        let (sp, dp, _, data) = reparse_transport(132, &buf).ok_or("sctp reparse")?;
        assert_eq!((sp, dp), (1, 2), "ports");
        assert!(data.is_empty(), "no chunk");
        Ok(())
    }

    /// The fragment finder reads a reassembled buffer as it reads a frame.
    #[test]
    fn sctp_fragment_in_reads_a_begin_fragment() -> Result<(), TestError> {
        let buf = bytes::Bytes::from(sctp_bytes(&[sctp_data_chunk_full(0x02, 7, 3, 9, b"part")]));
        let frag = sctp_fragment_in(&buf).ok_or("a fragment")?;
        assert_eq!((frag.src_port, frag.dst_port), (5060, 5062), "ports");
        assert_eq!((frag.tsn, frag.sid, frag.ssn), (7, 3, 9), "placement");
        assert!(frag.begin && !frag.end, "B only");
        assert_eq!(&frag.data[..], b"part", "the data");
        Ok(())
    }

    /// A complete chunk is not a fragment.
    #[test]
    fn sctp_fragment_in_skips_a_complete_chunk() {
        let buf = bytes::Bytes::from(sctp_bytes(&[sctp_data_chunk(0x03, b"whole")]));
        assert!(sctp_fragment_in(&buf).is_none(), "B+E is not a fragment");
    }

    /// A buffer shorter than the common header holds no fragment.
    #[test]
    fn sctp_fragment_in_refuses_a_short_buffer() {
        let buf = bytes::Bytes::from(vec![0u8; 11]);
        assert!(sctp_fragment_in(&buf).is_none(), "11 bytes");
    }

    /// An empty DATA fragment holds nothing.
    #[test]
    fn sctp_fragment_in_skips_an_empty_fragment() {
        let buf = bytes::Bytes::from(sctp_bytes(&[sctp_data_chunk(0x01, b"")]));
        assert!(sctp_fragment_in(&buf).is_none(), "empty E fragment");
    }

    /// Build a minimal Ethernet + IPv4 + UDP packet.
    fn build_eth_ipv4_udp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len: u16 = 8 + payload.len() as u16;
        let ip_total_len: u16 = 20 + udp_len;
        let mut pkt = Vec::with_capacity(14 + ip_total_len as usize);

        // Ethernet header (14 bytes)
        pkt.extend_from_slice(&[0xAA; 6]); // dst MAC
        pkt.extend_from_slice(&[0xBB; 6]); // src MAC
        pkt.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4

        // IPv4 header (20 bytes, no options)
        pkt.push(0x45); // version=4, IHL=5
        pkt.push(0x00); // DSCP/ECN
        pkt.extend_from_slice(&ip_total_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01]); // identification = 1
        pkt.extend_from_slice(&[0x40, 0x00]); // flags=DF, fragment offset=0
        pkt.push(64); // TTL
        pkt.push(17); // protocol: UDP
        pkt.extend_from_slice(&[0x00, 0x00]); // checksum (0 = skip)
        pkt.extend_from_slice(&src_ip);
        pkt.extend_from_slice(&dst_ip);

        // UDP header (8 bytes)
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&udp_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00]); // checksum

        // Payload
        pkt.extend_from_slice(payload);
        pkt
    }

    /// Build a minimal Ethernet + IPv4 + IGMP packet (IP protocol 2).
    ///
    /// etherparse 0.21 added `TransportSlice::Igmp`, so IGMP now reaches the
    /// transport match instead of failing earlier. It carries neither SIP nor
    /// RTP, so the parser must report it as "not UDP/TCP" rather than panicking
    /// or being mistaken for ICMP.
    fn build_eth_ipv4_igmp(src_ip: [u8; 4], dst_ip: [u8; 4]) -> Vec<u8> {
        // IGMPv2 membership query: type, max-resp-time, checksum, group addr.
        let igmp: [u8; 8] = [0x11, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let ip_total_len: u16 = 20 + igmp.len() as u16;
        let mut pkt = Vec::with_capacity(14 + ip_total_len as usize);

        pkt.extend_from_slice(&[0xAA; 6]);
        pkt.extend_from_slice(&[0xBB; 6]);
        pkt.extend_from_slice(&[0x08, 0x00]);

        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&ip_total_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01]);
        pkt.extend_from_slice(&[0x40, 0x00]);
        pkt.push(1); // TTL 1, as IGMP uses
        pkt.push(2); // protocol: IGMP
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&src_ip);
        pkt.extend_from_slice(&dst_ip);
        pkt.extend_from_slice(&igmp);
        pkt
    }

    /// Build a minimal Ethernet + IPv4 + TCP packet.
    fn build_eth_ipv4_tcp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        flags: u8, // bit layout: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_header_len: u16 = 20;
        let ip_total_len: u16 = 20 + tcp_header_len + payload.len() as u16;
        let mut pkt = Vec::with_capacity(14 + ip_total_len as usize);

        // Ethernet header
        pkt.extend_from_slice(&[0xAA; 6]);
        pkt.extend_from_slice(&[0xBB; 6]);
        pkt.extend_from_slice(&[0x08, 0x00]);

        // IPv4 header
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&ip_total_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x02]); // identification = 2
        pkt.extend_from_slice(&[0x40, 0x00]); // DF
        pkt.push(64);
        pkt.push(6); // protocol: TCP
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&src_ip);
        pkt.extend_from_slice(&dst_ip);

        // TCP header (20 bytes, no options)
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes()); // sequence number
        pkt.extend_from_slice(&0u32.to_be_bytes()); // ack number
        pkt.push(0x50); // data offset = 5 (20 bytes), reserved = 0
        pkt.push(flags); // flags
        pkt.extend_from_slice(&1024u16.to_be_bytes()); // window
        pkt.extend_from_slice(&[0x00, 0x00]); // checksum
        pkt.extend_from_slice(&[0x00, 0x00]); // urgent pointer

        // Payload
        pkt.extend_from_slice(payload);
        pkt
    }

    /// Build an Ethernet + IPv6 + UDP packet.
    fn build_eth_ipv6_udp(
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len: u16 = 8 + payload.len() as u16;
        let mut pkt = Vec::with_capacity(14 + 40 + udp_len as usize);

        // Ethernet header
        pkt.extend_from_slice(&[0xAA; 6]);
        pkt.extend_from_slice(&[0xBB; 6]);
        pkt.extend_from_slice(&[0x86, 0xDD]); // EtherType: IPv6

        // IPv6 header (40 bytes)
        pkt.push(0x60); // version=6, traffic class (upper 4 bits)
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // traffic class (lower) + flow label
        pkt.extend_from_slice(&udp_len.to_be_bytes()); // payload length
        pkt.push(17); // next header: UDP
        pkt.push(64); // hop limit
        pkt.extend_from_slice(&src_ip); // source
        pkt.extend_from_slice(&dst_ip); // destination

        // UDP header
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&udp_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00]); // checksum

        pkt.extend_from_slice(payload);
        pkt
    }

    /// Re-wrap an Ethernet frame's payload in a PPPoE header ([RFC 2516 section 4](https://www.rfc-editor.org/rfc/rfc2516.html#section-4)).
    ///
    /// `base` is a frame from [`build_eth_ipv4_udp`] / [`build_eth_ipv6_udp`];
    /// its 14-byte Ethernet header is kept but the EtherType is replaced by
    /// `ethertype`, and the 6-byte PPPoE header plus `ppp_proto` are spliced in
    /// ahead of the network layer — exactly the shape a DSL/FTTH access node
    /// puts on the wire. `ver_type` and `code` are parameters so the negative
    /// tests can craft a frame that is well-formed everywhere except the one
    /// field under test.
    ///
    /// LENGTH is set honestly (PPP Protocol field + payload, per [RFC 2516 section 4](https://www.rfc-editor.org/rfc/rfc2516.html#section-4):
    /// it counts the PPPoE payload and excludes the Ethernet and PPPoE
    /// headers); [`pppoe_lying_length`] exists for the case where it is not.
    fn wrap_in_pppoe(
        base: &[u8],
        ethertype: u16,
        ver_type: u8,
        code: u8,
        ppp_proto: &[u8],
    ) -> Vec<u8> {
        let payload = &base[14..]; // everything past the base frame's EtherType
        let mut pkt = base[0..12].to_vec(); // dst+src MAC
        pkt.extend_from_slice(&ethertype.to_be_bytes());
        pkt.push(ver_type); // VER (4 bits) / TYPE (4 bits)
        pkt.push(code); // CODE
        pkt.extend_from_slice(&[0x18, 0xE5]); // SESSION_ID
        let len = (ppp_proto.len() + payload.len()) as u16;
        pkt.extend_from_slice(&len.to_be_bytes()); // LENGTH
        pkt.extend_from_slice(ppp_proto); // PPP Protocol field
        pkt.extend_from_slice(payload);
        pkt
    }

    /// A conforming PPPoE **Session** frame (EtherType 0x8864, VER/TYPE 0x11,
    /// CODE 0x00) carrying `ppp_proto` — [RFC 2516 section 6](https://www.rfc-editor.org/rfc/rfc2516.html#section-6).
    fn pppoe_session(base: &[u8], ppp_proto: &[u8]) -> Vec<u8> {
        wrap_in_pppoe(base, 0x8864, 0x11, 0x00, ppp_proto)
    }

    /// A PPPoE Session frame whose LENGTH field claims far more payload than
    /// the frame holds — the shape a snaplen-truncated capture and a hostile
    /// sender both produce.
    fn pppoe_lying_length(base: &[u8]) -> Vec<u8> {
        let mut pkt = pppoe_session(base, &[0x00, 0x21]);
        pkt[18..20].copy_from_slice(&0xFFFFu16.to_be_bytes()); // LENGTH
        pkt
    }

    /// Prefix an 802.1Q (0x8100), 802.1ad (0x88A8) or legacy (0x9100) tag onto
    /// a frame, keeping the MACs first:
    /// `dst+src MAC | TPID | TCI | <original EtherType> …`.
    ///
    /// `tci` is written verbatim, so a caller that only cares about the VID can
    /// pass it directly (PCP and DEI then come out 0) and a caller testing what
    /// the priority bits do to a byte-offset walk can set the whole field.
    fn prepend_vlan_tag(base: &[u8], tpid: u16, tci: u16) -> Vec<u8> {
        let mut pkt = base[0..12].to_vec();
        pkt.extend_from_slice(&tpid.to_be_bytes());
        pkt.extend_from_slice(&tci.to_be_bytes());
        pkt.extend_from_slice(&base[12..]);
        pkt
    }

    /// SCTP common header (12 bytes): src port, dst port, verification tag,
    /// checksum.
    fn sctp_common_header(src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut h = Vec::with_capacity(12);
        h.extend_from_slice(&src_port.to_be_bytes());
        h.extend_from_slice(&dst_port.to_be_bytes());
        h.extend_from_slice(&0x1234_5678u32.to_be_bytes()); // verification tag
        h.extend_from_slice(&0u32.to_be_bytes()); // checksum (0 = skip)
        h
    }

    /// Build one SCTP DATA chunk (type 0) with the given `flags`, TSN, stream
    /// id, and stream seq, wrapping `payload` after the 12-byte data header
    /// (TSN, stream id, stream seq, PPID). The chunk is padded to the next
    /// 4-byte boundary.
    fn sctp_data_chunk_full(flags: u8, tsn: u32, sid: u16, ssn: u16, payload: &[u8]) -> Vec<u8> {
        let length = 4 + 12 + payload.len(); // chunk header + data header + value
        let mut chunk = Vec::new();
        chunk.push(0); // type: DATA
        chunk.push(flags);
        chunk.extend_from_slice(&(length as u16).to_be_bytes());
        chunk.extend_from_slice(&tsn.to_be_bytes()); // TSN
        chunk.extend_from_slice(&sid.to_be_bytes()); // stream id
        chunk.extend_from_slice(&ssn.to_be_bytes()); // stream seq
        chunk.extend_from_slice(&0u32.to_be_bytes()); // PPID
        chunk.extend_from_slice(payload);
        while chunk.len() % 4 != 0 {
            chunk.push(0); // padding to 4-byte boundary
        }
        chunk
    }

    /// Build one SCTP DATA chunk with the given `flags` at TSN 1, stream 0,
    /// stream seq 0 — the single-chunk shape used by the pre-existing tests.
    fn sctp_data_chunk(flags: u8, payload: &[u8]) -> Vec<u8> {
        sctp_data_chunk_full(flags, 1, 0, 0, payload)
    }

    /// Build an Ethernet/IPv4/SCTP packet (10.0.0.1 → 10.0.0.2, ports
    /// 5060/5062) carrying a single DATA chunk with the given fragment `flags`,
    /// TSN, stream id, and stream seq — one fragment of a message per packet.
    fn sctp_frag_packet(
        flags: u8,
        tsn: u32,
        sid: u16,
        ssn: u16,
        payload: &[u8],
    ) -> Result<Packet, TestError> {
        let mut sctp = sctp_common_header(5060, 5062);
        sctp.extend_from_slice(&sctp_data_chunk_full(flags, tsn, sid, ssn, payload));
        let data = build_eth_ipv4_sctp_raw([10, 0, 0, 1], [10, 0, 0, 2], &sctp);
        make_packet(data, DLT_EN10MB)
    }

    /// The association endpoints used by [`sctp_frag_packet`].
    fn sctp_endpoints() -> Result<(SocketAddr, SocketAddr), TestError> {
        Ok((
            SocketAddr::new("10.0.0.1".parse()?, 5060),
            SocketAddr::new("10.0.0.2".parse()?, 5062),
        ))
    }

    // SCTP DATA fragment flags (RFC 4960 §3.3.1): B = beginning, E = ending.
    const SCTP_FLAG_E: u8 = 0x01;
    const SCTP_FLAG_B: u8 = 0x02;

    /// Wrap raw SCTP bytes (common header + chunks) in Ethernet + IPv4 with
    /// IP protocol byte = 132.
    fn build_eth_ipv4_sctp_raw(src_ip: [u8; 4], dst_ip: [u8; 4], sctp: &[u8]) -> Vec<u8> {
        let ip_total_len: u16 = 20 + sctp.len() as u16;
        let mut pkt = Vec::with_capacity(14 + ip_total_len as usize);

        // Ethernet header
        pkt.extend_from_slice(&[0xAA; 6]);
        pkt.extend_from_slice(&[0xBB; 6]);
        pkt.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4

        // IPv4 header (20 bytes, no options)
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&ip_total_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x03]); // identification = 3
        pkt.extend_from_slice(&[0x40, 0x00]); // DF
        pkt.push(64);
        pkt.push(132); // protocol: SCTP
        pkt.extend_from_slice(&[0x00, 0x00]); // checksum
        pkt.extend_from_slice(&src_ip);
        pkt.extend_from_slice(&dst_ip);

        pkt.extend_from_slice(sctp);
        pkt
    }

    /// Build Ethernet + IPv4 + SCTP with a single complete (B&E) DATA chunk
    /// carrying `sip`.
    fn build_eth_ipv4_sctp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        sip: &[u8],
    ) -> Vec<u8> {
        let mut sctp = sctp_common_header(src_port, dst_port);
        sctp.extend_from_slice(&sctp_data_chunk(0x03, sip)); // B|E
        build_eth_ipv4_sctp_raw(src_ip, dst_ip, &sctp)
    }

    /// Helper to create a [`Packet`] from raw data.
    fn make_packet(data: Vec<u8>, link_type: i32) -> Result<Packet, TestError> {
        let len = data.len();
        Ok(Packet::new(
            Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
            data,
            len,
            len,
            None,
            link_type,
        ))
    }

    /// A plain Ethernet/IPv4/UDP packet parses with addresses, ports, and
    /// payload intact and no TCP fields.
    #[test]
    fn parse_ethernet_ipv4_udp() -> Result<(), TestError> {
        let payload = b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n";
        let data = build_eth_ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 5060, 5060, payload);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, "10.0.0.1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "10.0.0.2".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5060);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], payload[..]);
        assert!(parsed.tcp_seq.is_none());
        assert!(parsed.tcp_flags.is_none());
        assert_eq!(parsed.ip_id, Some(1));
        Ok(())
    }

    /// An Ethernet/IPv4/TCP packet surfaces its sequence number and the
    /// exact flag set (PSH+ACK here).
    #[test]
    fn parse_ethernet_ipv4_tcp() -> Result<(), TestError> {
        let payload = b"SIP/2.0 200 OK\r\n\r\n";
        let data = build_eth_ipv4_tcp(
            [192, 168, 1, 10],
            [192, 168, 1, 20],
            5060,
            5061,
            1000,
            0x18, // PSH + ACK
            payload,
        );
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, "192.168.1.10".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "192.168.1.20".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5061);
        assert_eq!(parsed.transport, TransportProto::Tcp);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(parsed.tcp_seq, Some(1000));

        let flags = parsed.tcp_flags.ok_or("tcp_flags is None")?;
        assert!(flags.psh);
        assert!(flags.ack);
        assert!(!flags.syn);
        assert!(!flags.fin);
        assert!(!flags.rst);
        Ok(())
    }

    /// An Ethernet/IPv6/UDP packet parses; IPv6 has no identification
    /// field so `ip_id` is `None`.
    #[test]
    fn parse_ipv6_udp() -> Result<(), TestError> {
        let payload = b"RTP data here";
        // ::1 -> ::2
        let mut src = [0u8; 16];
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[15] = 2;

        let data = build_eth_ipv6_udp(src, dst, 10000, 20000, payload);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, "::1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "::2".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 10000);
        assert_eq!(parsed.dst_port, 20000);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], payload[..]);
        assert!(parsed.ip_id.is_none()); // IPv6 has no identification
        Ok(())
    }

    /// A complete (B|E) SCTP DATA chunk yields its ports and the SIP
    /// payload with SCTP headers stripped.
    #[test]
    fn parse_ethernet_ipv4_sctp_data_chunk_sip() -> Result<(), TestError> {
        let sip = b"INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/SCTP\r\n\r\n";
        let data = build_eth_ipv4_sctp([10, 0, 0, 1], [10, 0, 0, 2], 5060, 5062, sip);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, "10.0.0.1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "10.0.0.2".parse::<IpAddr>()?);
        assert_eq!(parsed.transport, TransportProto::Sctp);
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5062);
        assert_eq!(parsed.payload[..], sip[..]);
        Ok(())
    }

    /// The SCTP extractor is payload-agnostic: non-SIP bytes pass through
    /// unmodified (SIP detection is downstream).
    #[test]
    fn parse_sctp_data_chunk_is_payload_agnostic() -> Result<(), TestError> {
        // The transport parser only extracts bytes; SIP detection is downstream.
        let raw = b"\x00\x01\x02\x03not-sip-at-all\xff\xfe";
        let data = build_eth_ipv4_sctp([10, 0, 0, 5], [10, 0, 0, 6], 9000, 9001, raw);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.transport, TransportProto::Sctp);
        assert_eq!(parsed.src_port, 9000);
        assert_eq!(parsed.dst_port, 9001);
        assert_eq!(parsed.payload[..], raw[..]);
        Ok(())
    }

    /// An SCTP packet shorter than the 12-byte common header fails closed:
    /// ports 0 and an empty payload, no panic.
    #[test]
    fn parse_sctp_common_header_truncated_yields_empty_payload() -> Result<(), TestError> {
        // Fewer than the 12-byte common header — must not panic, empty payload.
        let sctp = vec![0x13, 0xc4, 0x13, 0xc6, 0x00, 0x00]; // 6 bytes only
        let data = build_eth_ipv4_sctp_raw([10, 0, 0, 1], [10, 0, 0, 2], &sctp);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.transport, TransportProto::Sctp);
        assert_eq!(parsed.src_port, 0);
        assert_eq!(parsed.dst_port, 0);
        assert!(parsed.payload.is_empty());
        Ok(())
    }

    /// An SCTP packet containing only a SACK chunk (no DATA) yields an
    /// empty payload.
    #[test]
    fn parse_sctp_non_data_chunk_yields_empty_payload() -> Result<(), TestError> {
        // A single SACK chunk (type 3), no DATA chunk present.
        let mut sctp = sctp_common_header(5060, 5062);
        let mut sack = Vec::new();
        sack.push(3); // type: SACK
        sack.push(0); // flags
        sack.extend_from_slice(&16u16.to_be_bytes()); // length incl. header
        sack.extend_from_slice(&[0u8; 12]); // cum TSN ack + a_rwnd + counts
        sctp.extend_from_slice(&sack);
        let data = build_eth_ipv4_sctp_raw([10, 0, 0, 1], [10, 0, 0, 2], &sctp);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.transport, TransportProto::Sctp);
        assert_eq!(parsed.src_port, 0);
        assert_eq!(parsed.dst_port, 0);
        assert!(parsed.payload.is_empty());
        Ok(())
    }

    /// A DATA chunk whose declared length overruns the buffer fails closed
    /// to an empty payload.
    #[test]
    fn parse_sctp_data_chunk_length_past_buffer_yields_empty_payload() -> Result<(), TestError> {
        // DATA chunk header claims a length that runs past the buffer end.
        let mut sctp = sctp_common_header(5060, 5062);
        sctp.push(0); // type: DATA
        sctp.push(0x03); // B|E
        sctp.extend_from_slice(&0xFFFFu16.to_be_bytes()); // absurd length
        sctp.extend_from_slice(&[0u8; 8]); // only a few value bytes actually present
        let data = build_eth_ipv4_sctp_raw([10, 0, 0, 1], [10, 0, 0, 2], &sctp);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.transport, TransportProto::Sctp);
        assert_eq!(parsed.src_port, 0);
        assert_eq!(parsed.dst_port, 0);
        assert!(parsed.payload.is_empty());
        Ok(())
    }

    /// A fragmented DATA chunk (B without E) is skipped — no SCTP fragment
    /// reassembly — leaving an empty payload.
    #[test]
    fn parse_sctp_fragmented_data_chunk_yields_empty_payload() -> Result<(), TestError> {
        // B set, E clear → a fragment; must be skipped (no reassembly here).
        let mut sctp = sctp_common_header(5060, 5062);
        sctp.extend_from_slice(&sctp_data_chunk(0x02, b"fragment start only")); // B, no E
        let data = build_eth_ipv4_sctp_raw([10, 0, 0, 1], [10, 0, 0, 2], &sctp);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.transport, TransportProto::Sctp);
        assert_eq!(parsed.src_port, 0);
        assert_eq!(parsed.dst_port, 0);
        assert!(parsed.payload.is_empty());
        Ok(())
    }

    // ── SCTP cross-packet DATA fragment reassembly (RFC 4960 §3.3.1) ──────
    // A SIP message can be split across DATA chunks: a B (beginning) fragment,
    // zero or more middles, then an E (ending) fragment sharing one (SID, SSN)
    // with contiguous TSNs. These drive `parse_sctp_fragment` + `SctpReassembler`
    // — the cross-packet path the single-chunk `parse_packet` cannot cover.

    /// (a) A SIP INVITE split across three DATA chunks (B / middle / E) in three
    /// packets reassembles to the complete original message; only the E fragment
    /// completes it.
    #[test]
    fn sctp_data_reassembles_across_three_packets() -> Result<(), TestError> {
        let sip: &[u8] =
            b"INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/SCTP\r\nContent-Length: 4\r\n\r\nbody";
        let (p1, p2, p3) = (&sip[..24], &sip[24..56], &sip[56..]);
        let (src, dst) = sctp_endpoints()?;
        let mut r = SctpReassembler::new();

        let f1 =
            parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_B, 1, 0, 0, p1)?).ok_or("B frag")?;
        assert!(f1.begin && !f1.end, "first fragment is B, not E");
        assert!(
            r.insert(src, dst, &f1).is_none(),
            "B fragment alone does not complete a message"
        );

        let f2 = parse_sctp_fragment(&sctp_frag_packet(0x00, 2, 0, 0, p2)?).ok_or("middle frag")?;
        assert!(
            r.insert(src, dst, &f2).is_none(),
            "middle fragment does not complete a message"
        );

        let f3 =
            parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_E, 3, 0, 0, p3)?).ok_or("E frag")?;
        let done = r
            .insert(src, dst, &f3)
            .ok_or("E fragment completes the reassembled message")?;
        assert_eq!(&done[..], sip, "reassembled INVITE matches the original");
        assert_eq!(
            r.len(),
            0,
            "the completed stream is removed from the buffer"
        );
        Ok(())
    }

    /// (b) Fragments of one (SID, SSN) reassemble correctly even when a fragment
    /// of an unrelated stream (different SID) is interleaved between them.
    #[test]
    fn sctp_reassembly_is_isolated_per_stream() -> Result<(), TestError> {
        let msg: &[u8] = b"MESSAGE sip:a SIP/2.0\r\nCall-ID: split\r\n\r\nhello-world-body";
        let (m1, m2, m3) = (&msg[..20], &msg[20..40], &msg[40..]);
        let (src, dst) = sctp_endpoints()?;
        let mut r = SctpReassembler::new();

        // Stream (sid=0, ssn=0): B fragment.
        let b0 = parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_B, 1, 0, 0, m1)?).ok_or("b0")?;
        assert!(r.insert(src, dst, &b0).is_none());

        // An unrelated stream (sid=7) opens in between — must not disturb sid=0.
        let other = parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_B, 100, 7, 0, b"unrelated")?)
            .ok_or("o")?;
        assert!(r.insert(src, dst, &other).is_none());

        // Stream (sid=0) middle then end.
        let mid0 = parse_sctp_fragment(&sctp_frag_packet(0x00, 2, 0, 0, m2)?).ok_or("mid0")?;
        assert!(r.insert(src, dst, &mid0).is_none());
        let e0 = parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_E, 3, 0, 0, m3)?).ok_or("e0")?;
        let done = r
            .insert(src, dst, &e0)
            .ok_or("sid=0 completes independently of sid=7")?;
        assert_eq!(
            &done[..],
            msg,
            "sid=0 reassembled from only its own fragments"
        );
        assert_eq!(r.len(), 1, "the unrelated sid=7 stream is still buffered");
        Ok(())
    }

    /// (c) A missing middle TSN (a gap) fails closed: the ending fragment emits
    /// nothing and the partial stream is dropped rather than corruptly joined.
    #[test]
    fn sctp_reassembly_fails_closed_on_tsn_gap() -> Result<(), TestError> {
        let (src, dst) = sctp_endpoints()?;
        let mut r = SctpReassembler::new();

        let b =
            parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_B, 1, 0, 0, b"AAAA")?).ok_or("b")?;
        assert!(r.insert(src, dst, &b).is_none());
        assert_eq!(r.len(), 1, "the B fragment started a stream");

        // E arrives at TSN 3 — TSN 2 (a middle) was never seen: a gap.
        let e =
            parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_E, 3, 0, 0, b"CCCC")?).ok_or("e")?;
        assert!(
            r.insert(src, dst, &e).is_none(),
            "a TSN gap must not emit a corrupt reassembly"
        );
        assert_eq!(r.len(), 0, "the gapped partial stream is dropped");
        Ok(())
    }

    /// (d) A flood of distinct incomplete fragment streams is bounded: the
    /// stream table never exceeds its cap (oldest-out eviction) and never panics.
    #[test]
    fn sctp_reassembly_buffer_is_bounded() -> Result<(), TestError> {
        let (src, dst) = sctp_endpoints()?;
        let mut r = SctpReassembler::with_max_streams(4);

        // 32 distinct streams (distinct SSN), each only ever a B fragment, so
        // none ever completes — memory must stay bounded by the cap.
        for ssn in 0..32u16 {
            let b = parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_B, 1, 0, ssn, b"frag")?)
                .ok_or("b frag")?;
            assert!(r.insert(src, dst, &b).is_none());
            assert!(r.len() <= 4, "stream table must stay within its cap");
        }
        assert_eq!(r.len(), 4, "exactly the cap remains after the flood");
        Ok(())
    }

    /// (e, unit) A self-contained single-packet complete (B+E) fragment fed to
    /// the reassembler returns its data immediately with no buffering — the
    /// single-packet path never regresses. (The end-to-end `parse_packet`
    /// regression is `parse_ethernet_ipv4_sctp_data_chunk_sip`.)
    #[test]
    fn sctp_reassembler_passes_complete_chunk_through() -> Result<(), TestError> {
        let sip: &[u8] = b"OPTIONS sip:h SIP/2.0\r\n\r\n";
        let (src, dst) = sctp_endpoints()?;
        let mut r = SctpReassembler::new();
        // A B+E chunk is complete; `parse_sctp_fragment` only surfaces *incomplete*
        // fragments, so build the fragment directly to exercise the reassembler.
        let frag = SctpFragment {
            src_port: 5060,
            dst_port: 5062,
            tsn: 1,
            sid: 0,
            ssn: 0,
            begin: true,
            end: true,
            data: bytes::Bytes::copy_from_slice(sip),
        };
        let done = r
            .insert(src, dst, &frag)
            .ok_or("complete chunk returns its data")?;
        assert_eq!(&done[..], sip);
        assert_eq!(r.len(), 0, "a complete chunk needs no buffering");
        Ok(())
    }

    /// `parse_sctp_fragment` surfaces an *incomplete* DATA fragment (B-only
    /// here) with its ports, flags, TSN/SID/SSN, and user data — but returns
    /// `None` for a complete (B+E) chunk, which the stateless `parse_packet`
    /// path already handles.
    #[test]
    fn parse_sctp_fragment_extracts_fragment_but_skips_complete() -> Result<(), TestError> {
        let frag = parse_sctp_fragment(&sctp_frag_packet(SCTP_FLAG_B, 9, 3, 4, b"partial")?)
            .ok_or("B-only fragment surfaced")?;
        assert_eq!((frag.src_port, frag.dst_port), (5060, 5062));
        assert!(frag.begin && !frag.end);
        assert_eq!((frag.tsn, frag.sid, frag.ssn), (9, 3, 4));
        assert_eq!(&frag.data[..], b"partial");

        // A complete B+E chunk is not a fragment for reassembly purposes.
        let complete = sctp_frag_packet(SCTP_FLAG_B | SCTP_FLAG_E, 1, 0, 0, b"whole")?;
        assert!(
            parse_sctp_fragment(&complete).is_none(),
            "complete chunks are handled by parse_packet, not reassembly"
        );
        Ok(())
    }

    /// A GRE-encapsulated IPv4/UDP packet is stripped to its inner
    /// addresses, ports, and payload (outer addresses discarded).
    #[test]
    fn parse_gre_encapsulated() -> Result<(), TestError> {
        let payload = b"inner payload";
        // Build inner Ethernet-less IPv4/UDP packet (raw IP)
        let inner_udp_len: u16 = 8 + payload.len() as u16;
        let inner_ip_total: u16 = 20 + inner_udp_len;
        let mut inner = Vec::new();

        // Inner IPv4 header
        inner.push(0x45);
        inner.push(0x00);
        inner.extend_from_slice(&inner_ip_total.to_be_bytes());
        inner.extend_from_slice(&[0x00, 0x03]); // id=3
        inner.extend_from_slice(&[0x40, 0x00]); // DF
        inner.push(64);
        inner.push(17); // UDP
        inner.extend_from_slice(&[0x00, 0x00]);
        inner.extend_from_slice(&[172, 16, 0, 1]);
        inner.extend_from_slice(&[172, 16, 0, 2]);

        // Inner UDP
        inner.extend_from_slice(&8000u16.to_be_bytes());
        inner.extend_from_slice(&9000u16.to_be_bytes());
        inner.extend_from_slice(&inner_udp_len.to_be_bytes());
        inner.extend_from_slice(&[0x00, 0x00]);
        inner.extend_from_slice(payload);

        // Build GRE header: flags=0, protocol=0x0800 (IPv4)
        let mut gre = Vec::new();
        gre.extend_from_slice(&[0x00, 0x00]); // flags: none
        gre.extend_from_slice(&[0x08, 0x00]); // protocol: IPv4
        gre.extend_from_slice(&inner);

        // Outer IPv4 header wrapping GRE
        let outer_ip_total: u16 = 20 + gre.len() as u16;
        let mut outer_ip = Vec::new();
        outer_ip.push(0x45);
        outer_ip.push(0x00);
        outer_ip.extend_from_slice(&outer_ip_total.to_be_bytes());
        outer_ip.extend_from_slice(&[0x00, 0x04]); // id=4
        outer_ip.extend_from_slice(&[0x40, 0x00]);
        outer_ip.push(64);
        outer_ip.push(47); // protocol: GRE
        outer_ip.extend_from_slice(&[0x00, 0x00]);
        outer_ip.extend_from_slice(&[10, 0, 0, 1]); // outer src
        outer_ip.extend_from_slice(&[10, 0, 0, 2]); // outer dst
        outer_ip.extend_from_slice(&gre);

        // Wrap in Ethernet
        let mut eth = Vec::new();
        eth.extend_from_slice(&[0xAA; 6]);
        eth.extend_from_slice(&[0xBB; 6]);
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(&outer_ip);

        let pkt = make_packet(eth, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        // Should see inner addresses, not outer
        assert_eq!(parsed.src_addr, "172.16.0.1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "172.16.0.2".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 8000);
        assert_eq!(parsed.dst_port, 9000);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], payload[..]);
        Ok(())
    }

    /// An IP-in-IP (protocol 4) packet is stripped to the inner IPv4/UDP
    /// flow.
    #[test]
    fn parse_ip_in_ip() -> Result<(), TestError> {
        let payload = b"tunneled SIP";
        // Build inner IPv4/UDP
        let inner_udp_len: u16 = 8 + payload.len() as u16;
        let inner_ip_total: u16 = 20 + inner_udp_len;
        let mut inner = Vec::new();

        inner.push(0x45);
        inner.push(0x00);
        inner.extend_from_slice(&inner_ip_total.to_be_bytes());
        inner.extend_from_slice(&[0x00, 0x05]);
        inner.extend_from_slice(&[0x40, 0x00]);
        inner.push(64);
        inner.push(17); // UDP
        inner.extend_from_slice(&[0x00, 0x00]);
        inner.extend_from_slice(&[192, 168, 10, 1]);
        inner.extend_from_slice(&[192, 168, 10, 2]);

        inner.extend_from_slice(&5060u16.to_be_bytes());
        inner.extend_from_slice(&5060u16.to_be_bytes());
        inner.extend_from_slice(&inner_udp_len.to_be_bytes());
        inner.extend_from_slice(&[0x00, 0x00]);
        inner.extend_from_slice(payload);

        // Outer IPv4 with protocol=4 (IP-in-IP)
        let outer_ip_total: u16 = 20 + inner.len() as u16;
        let mut outer = Vec::new();
        outer.push(0x45);
        outer.push(0x00);
        outer.extend_from_slice(&outer_ip_total.to_be_bytes());
        outer.extend_from_slice(&[0x00, 0x06]);
        outer.extend_from_slice(&[0x40, 0x00]);
        outer.push(64);
        outer.push(4); // protocol: IPv4-in-IPv4
        outer.extend_from_slice(&[0x00, 0x00]);
        outer.extend_from_slice(&[10, 0, 0, 1]);
        outer.extend_from_slice(&[10, 0, 0, 2]);
        outer.extend_from_slice(&inner);

        // Wrap in Ethernet
        let mut eth = Vec::new();
        eth.extend_from_slice(&[0xAA; 6]);
        eth.extend_from_slice(&[0xBB; 6]);
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(&outer);

        let pkt = make_packet(eth, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, "192.168.10.1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "192.168.10.2".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5060);
        assert_eq!(parsed.payload[..], payload[..]);
        Ok(())
    }

    /// An ARP frame returns an error rather than panicking.
    #[test]
    fn parse_non_ip_returns_error() -> Result<(), TestError> {
        // ARP packet: EtherType 0x0806
        let mut data = Vec::new();
        data.extend_from_slice(&[0xAA; 6]); // dst MAC
        data.extend_from_slice(&[0xBB; 6]); // src MAC
        data.extend_from_slice(&[0x08, 0x06]); // EtherType: ARP
        data.extend_from_slice(&[0x00; 28]); // ARP payload (enough bytes)

        let pkt = make_packet(data, DLT_EN10MB)?;
        let result = parse_packet(&pkt);
        assert!(result.is_err(), "ARP should return error, not panic");
        Ok(())
    }

    // ── PPPoE (RFC 2516) ──────────────────────────────────────────────
    //
    // PPPoE is the access encapsulation on DSL and much FTTH, so an operator
    // capturing on that segment sees EtherType 0x8864 on every frame. sipnab
    // used to slice such a frame as Ethernet, find no network layer, and drop
    // it at debug level — a capture full of INVITEs reported as "No SIP
    // traffic found", which is a confident wrong answer about customer
    // traffic rather than an honest silence.
    //
    // These tests pin BOTH dispatch sites (`parse_packet` for the full walk,
    // `peek_host_pair` for the `--cores N` shard peek) and, just as
    // importantly, pin the frames that must NOT be decapsulated: a Discovery
    // frame's payload is TLV tags and a non-IP PPP protocol's payload is
    // control data, so reading either as an IP header would manufacture
    // addresses out of bytes that never carried any.

    /// A PPPoE Session frame carrying IPv4/UDP parses to the INNER addresses,
    /// ports and payload, and the shard peek agrees with the full parse.
    #[test]
    fn parse_pppoe_session_ipv4_udp() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);

        // PPP Protocol 0x0021 = IPv4 (IANA PPP DLL Protocol Numbers).
        let pkt = make_packet(pppoe_session(&base, &[0x00, 0x21]), DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, IpAddr::V4(a));
        assert_eq!(parsed.dst_addr, IpAddr::V4(b));
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5062);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], payload[..]);

        // The cheap peek must find the same pair, not fall back to None —
        // asserting only "peek agrees with parse" would be satisfied by both
        // being None, which is precisely the regression this guards.
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        Ok(())
    }

    /// A PPPoE Session frame carrying PPP protocol 0x0057 parses as IPv6.
    #[test]
    fn parse_pppoe_session_ipv6_udp() -> Result<(), TestError> {
        let a: std::net::Ipv6Addr = "2001:db8::1".parse()?;
        let b: std::net::Ipv6Addr = "2001:db8::2".parse()?;
        let payload = b"OPTIONS sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv6_udp(a.octets(), b.octets(), 5060, 5062, payload);

        // PPP Protocol 0x0057 = IPv6.
        let pkt = make_packet(pppoe_session(&base, &[0x00, 0x57]), DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, IpAddr::V6(a));
        assert_eq!(parsed.dst_addr, IpAddr::V6(b));
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5062);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V6(a), IpAddr::V6(b))));
        Ok(())
    }

    /// A 1-byte (protocol-field-compressed) PPP Protocol field is accepted.
    ///
    /// [RFC 2516 section 7](https://www.rfc-editor.org/rfc/rfc2516.html#section-7) makes PFC "NOT RECOMMENDED" on PPPoE — discouraged, not
    /// forbidden, unlike ACFC which is a MUST NOT — so a conforming-but-unusual
    /// peer can still send it. [RFC 1661 section 2](https://www.rfc-editor.org/rfc/rfc1661.html#section-2) makes the discrimination exact and
    /// free: a Protocol field's least significant octet is always odd and its
    /// most significant octet always even, so an odd first byte means a 1-byte
    /// field and nothing else can alias it.
    #[test]
    fn parse_pppoe_protocol_field_compression() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, b"x");

        // 0x0021 compressed to a single 0x21 octet.
        let pkt = make_packet(pppoe_session(&base, &[0x21]), DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));

        // And the IPv6 twin, 0x0057 compressed to 0x57.
        let a6: std::net::Ipv6Addr = "2001:db8::1".parse()?;
        let b6: std::net::Ipv6Addr = "2001:db8::2".parse()?;
        let base6 = build_eth_ipv6_udp(a6.octets(), b6.octets(), 5060, 5062, b"x");
        let pkt6 = make_packet(pppoe_session(&base6, &[0x57]), DLT_EN10MB)?;
        let parsed6 = parse_packet(&pkt6)?;
        assert_eq!(
            (parsed6.src_addr, parsed6.dst_addr),
            (IpAddr::V6(a6), IpAddr::V6(b6))
        );
        assert_eq!(
            peek_host_pair(&pkt6),
            Some((IpAddr::V6(a6), IpAddr::V6(b6)))
        );
        Ok(())
    }

    /// PPP control protocols carry no IP, so their payload must never be
    /// sliced as an IP header.
    ///
    /// LCP (0xC021) and IPCP (0x8021) negotiate the link; their option bytes
    /// would parse as a plausible-looking IP header if the decapsulator skipped
    /// a fixed number of bytes without inspecting the PPP Protocol field.
    #[test]
    fn pppoe_rejects_non_ip_ppp_protocols() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let base = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"x",
        );
        for proto in [[0xC0u8, 0x21], [0x80, 0x21]] {
            let pkt = make_packet(pppoe_session(&base, &proto), DLT_EN10MB)?;
            assert!(
                parse_packet(&pkt).is_err(),
                "PPP protocol {proto:02X?} carries no IP and must not parse"
            );
            assert_eq!(peek_host_pair(&pkt), None, "PPP protocol {proto:02X?}");
        }
        Ok(())
    }

    /// A PPPoE **Discovery** frame is never treated as session data.
    ///
    /// [RFC 2516 section 5](https://www.rfc-editor.org/rfc/rfc2516.html#section-5) gives Discovery its own EtherType (0x8863) and its payload
    /// is TLV tags, not a PPP frame. This frame is byte-identical to a valid
    /// session frame apart from that EtherType, so nothing but the EtherType
    /// check can reject it — and if it were accepted, sipnab would report a
    /// host pair and a SIP message that the wire never carried.
    #[test]
    fn pppoe_discovery_is_never_session_data() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let base = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n",
        );
        let discovery = wrap_in_pppoe(&base, 0x8863, 0x11, 0x00, &[0x00, 0x21]);
        let pkt = make_packet(discovery, DLT_EN10MB)?;
        assert!(
            parse_packet(&pkt).is_err(),
            "PPPoE Discovery (0x8863) must not be decapsulated as a session"
        );
        assert_eq!(peek_host_pair(&pkt), None);
        Ok(())
    }

    /// A session-EtherType frame whose PPPoE header is malformed is rejected.
    ///
    /// [RFC 2516 section 4](https://www.rfc-editor.org/rfc/rfc2516.html#section-4) fixes VER and TYPE at 0x1 each and
    /// [RFC 2516 section 6](https://www.rfc-editor.org/rfc/rfc2516.html#section-6) requires CODE 0x00 for
    /// the session stage. A non-zero CODE means the payload is TAGs (a PADT or
    /// a mis-tagged PADI), not a PPP frame; decoding those as IP would invent a
    /// flow. The LENGTH field is attacker-controlled and snaplen truncation
    /// makes an over-long LENGTH ordinary, so it must never bound a slice —
    /// a frame whose LENGTH lies still parses from the bytes actually present.
    #[test]
    fn pppoe_malformed_session_header_rejected() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, b"x");

        // CODE 0x09 (PADI) mis-tagged into the session EtherType.
        let pkt = make_packet(
            wrap_in_pppoe(&base, 0x8864, 0x11, 0x09, &[0x00, 0x21]),
            DLT_EN10MB,
        )?;
        assert!(parse_packet(&pkt).is_err(), "CODE != 0x00 is not a session");
        assert_eq!(peek_host_pair(&pkt), None, "CODE != 0x00 is not a session");

        // VER/TYPE 0x21 — VER 2, which RFC 2516 §4 forbids.
        let pkt = make_packet(
            wrap_in_pppoe(&base, 0x8864, 0x21, 0x00, &[0x00, 0x21]),
            DLT_EN10MB,
        )?;
        assert!(
            parse_packet(&pkt).is_err(),
            "VER/TYPE != 0x11 is not a session"
        );
        assert_eq!(peek_host_pair(&pkt), None, "VER/TYPE != 0x11");

        // LENGTH claiming 65535 bytes of payload: advisory only, still parses.
        let pkt = make_packet(pppoe_lying_length(&base), DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        Ok(())
    }

    /// Every truncation point in a PPPoE frame yields an error / `None`,
    /// never a panic and never a read past the captured bytes.
    ///
    /// Capture data is attacker-controlled and snaplen truncation is routine,
    /// so each of the four places the decapsulator reads — the PPPoE header,
    /// its tail, the PPP Protocol field, and the IP header behind it — has to
    /// be independently bounds-checked.
    #[test]
    fn pppoe_truncated_frames_yield_none_not_panic() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let base = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n",
        );
        let full = pppoe_session(&base, &[0x00, 0x21]);

        // 14 = ethertype only; 15..=19 = a partial 6-byte PPPoE header;
        // 20 = header but no PPP Protocol field; 21 = half of one;
        // 22 = protocol field but no IP header; 23 = one IP byte.
        for cut in 14..=23usize {
            let pkt = make_packet(full[..cut].to_vec(), DLT_EN10MB)?;
            assert!(
                parse_packet(&pkt).is_err(),
                "PPPoE frame truncated to {cut} bytes must not parse"
            );
            assert_eq!(
                peek_host_pair(&pkt),
                None,
                "PPPoE frame truncated to {cut} bytes must peek None"
            );
        }
        Ok(())
    }

    /// VLAN-then-PPPoE unwraps in that order — the real DSL access shape.
    ///
    /// The access node tags the subscriber VLAN outside the PPPoE session, so
    /// the tag stack must be walked FIRST and the PPPoE check must sit inside
    /// that walk. A PPPoE check placed ahead of the VLAN loop sees 0x8100 and
    /// gives up.
    #[test]
    fn vlan_then_pppoe_unwraps_in_order() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);
        let pppoe = pppoe_session(&base, &[0x00, 0x21]);

        // 802.1Q (VID 100) then PPPoE.
        let tagged = prepend_vlan_tag(&pppoe, 0x8100, 100);
        let pkt = make_packet(tagged, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));

        // QinQ: 802.1ad outer (VID 200) + 802.1Q inner (VID 100), then PPPoE.
        let qinq = prepend_vlan_tag(&prepend_vlan_tag(&pppoe, 0x8100, 100), 0x88A8, 200);
        let pkt = make_packet(qinq, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        Ok(())
    }

    // ── BSD loopback (DLT_NULL / DLT_LOOP) ────────────────────────────
    //
    // A loopback capture — `tcpdump -i lo0` on any BSD or macOS, and every
    // trace of a softphone talking to a proxy on the same host — carries a
    // 4-byte BSD address-family header where Ethernet would be. sipnab had no
    // arm for either link type, so every frame came back
    // `UnsupportedLinkType` and the run printed "No SIP traffic found" over a
    // capture full of INVITEs. `tests/pcap-samples/h263-over-rtp.pcap` is
    // exactly such a file, and `tests/link_layer_decap_test.rs` pins the
    // end-to-end counts it must now report; the tests here pin the header walk
    // and the `--cores` shard peek that feed it.

    /// Wrap an Ethernet frame's payload in a BSD loopback header.
    ///
    /// `base` is a frame from [`build_eth_ipv4_udp`] / [`build_eth_ipv6_udp`];
    /// its 14-byte Ethernet header is dropped and replaced by the 4-byte
    /// address family, written in the requested byte order — the one axis on
    /// which DLT_NULL and DLT_LOOP differ.
    fn bsd_loopback(base: &[u8], af: u32, big_endian: bool) -> Vec<u8> {
        let mut pkt = if big_endian {
            af.to_be_bytes().to_vec()
        } else {
            af.to_le_bytes().to_vec()
        };
        pkt.extend_from_slice(&base[14..]);
        pkt
    }

    /// A DLT_NULL frame parses to the addresses, ports and payload it carries,
    /// and the shard peek agrees with the full parse.
    #[test]
    fn parse_null_loopback_ipv4_udp() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(127, 0, 0, 1);
        let b = Ipv4Addr::new(127, 0, 0, 1);
        let payload = b"INVITE sip:auto@localhost SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 13764, 5060, payload);

        // AF_INET = 2 on every BSD, macOS and Linux alike.
        let pkt = make_packet(bsd_loopback(&base, 2, false), DLT_NULL)?;
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, IpAddr::V4(a));
        assert_eq!(parsed.dst_addr, IpAddr::V4(b));
        assert_eq!(parsed.src_port, 13764);
        assert_eq!(parsed.dst_port, 5060);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], payload[..]);

        // Asserting only "peek agrees with parse" would be satisfied by both
        // being None, which is the split-brain this guards against.
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        Ok(())
    }

    /// DLT_NULL reads the family in either byte order; DLT_LOOP only in
    /// network order. That is the entire difference between the two link
    /// types, so both halves are pinned here.
    ///
    /// A DLT_LOOP frame whose family word is `02 00 00 00` is AF 0x02000000 —
    /// not AF_INET — and must be refused rather than "helpfully" swapped, or
    /// DLT_LOOP stops being distinguishable from DLT_NULL at all.
    #[test]
    fn null_reads_either_byte_order_and_loop_reads_only_network_order() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let want = Some((IpAddr::V4(a), IpAddr::V4(b)));
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, b"x");

        for big_endian in [false, true] {
            let pkt = make_packet(bsd_loopback(&base, 2, big_endian), DLT_NULL)?;
            let parsed = parse_packet(&pkt)
                .map_err(|e| format!("DLT_NULL, big_endian={big_endian}: {e}"))?;
            assert_eq!(
                (parsed.src_addr, parsed.dst_addr),
                (IpAddr::V4(a), IpAddr::V4(b))
            );
            assert_eq!(
                peek_host_pair(&pkt),
                want,
                "DLT_NULL, big_endian={big_endian}"
            );
        }

        let network_order = make_packet(bsd_loopback(&base, 2, true), DLT_LOOP)?;
        let parsed = parse_packet(&network_order)?;
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(peek_host_pair(&network_order), want);

        let host_order = make_packet(bsd_loopback(&base, 2, false), DLT_LOOP)?;
        assert!(
            parse_packet(&host_order).is_err(),
            "DLT_LOOP carries AF in network order only; 02 00 00 00 is not AF_INET"
        );
        assert_eq!(peek_host_pair(&host_order), None);
        Ok(())
    }

    /// Every AF_INET6 value a real OS writes is accepted.
    ///
    /// The constant is not portable: 24 on NetBSD/OpenBSD/BSD-OS, 28 on
    /// FreeBSD, 30 on macOS, 10 on Linux. A capture written on one host is
    /// routinely read on another, so a decoder that hard-codes its own host's
    /// value drops the other three platforms' loopback traffic in silence.
    #[test]
    fn null_loopback_accepts_every_os_af_inet6_value() -> Result<(), TestError> {
        let a: std::net::Ipv6Addr = "2001:db8::1".parse()?;
        let b: std::net::Ipv6Addr = "2001:db8::2".parse()?;
        let want = Some((IpAddr::V6(a), IpAddr::V6(b)));
        let payload = b"OPTIONS sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv6_udp(a.octets(), b.octets(), 5060, 5062, payload);

        for af in [10u32, 24, 28, 30] {
            let pkt = make_packet(bsd_loopback(&base, af, false), DLT_NULL)?;
            let parsed =
                parse_packet(&pkt).map_err(|e| format!("AF_INET6 = {af} rejected: {e}"))?;
            assert_eq!(
                (parsed.src_addr, parsed.dst_addr),
                (IpAddr::V6(a), IpAddr::V6(b))
            );
            assert_eq!(parsed.payload[..], payload[..]);
            assert_eq!(peek_host_pair(&pkt), want, "AF_INET6 = {af}");
        }
        Ok(())
    }

    /// A family that is not an IP family is never sliced as IP.
    ///
    /// The payload behind these headers is byte-identical to a valid IPv4
    /// datagram, so nothing but the family check can reject them — and if it
    /// did not, sipnab would report a host pair and a SIP message out of bytes
    /// that were an AppleTalk or IPX frame.
    #[test]
    fn null_loopback_rejects_a_non_ip_address_family() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let base = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n",
        );
        // 0 = AF_UNSPEC, 7 = AF_ISO, 16 = AF_APPLETALK, 23 = AF_IPX, and a
        // value no BSD assigns at all.
        for af in [0u32, 7, 16, 23, 99] {
            for link_type in [DLT_NULL, DLT_LOOP] {
                let pkt = make_packet(bsd_loopback(&base, af, true), link_type)?;
                assert!(
                    parse_packet(&pkt).is_err(),
                    "AF {af} on link type {link_type} is not IP and must not parse"
                );
                assert_eq!(
                    peek_host_pair(&pkt),
                    None,
                    "AF {af} on link type {link_type}"
                );
            }
        }
        Ok(())
    }

    /// Every truncation point in a loopback frame yields an error / `None`,
    /// never a panic and never a read past the captured bytes.
    #[test]
    fn null_loopback_truncated_frames_yield_none_not_panic() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let base = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n",
        );
        let full = bsd_loopback(&base, 2, false);

        // 0..=3 is a partial family word; 4 is the word with no IP header
        // behind it; 5..=23 is a partial IPv4 header.
        for cut in 0..=23usize {
            for link_type in [DLT_NULL, DLT_LOOP] {
                let pkt = make_packet(full[..cut].to_vec(), link_type)?;
                assert!(
                    parse_packet(&pkt).is_err(),
                    "loopback frame truncated to {cut} bytes must not parse"
                );
                assert_eq!(
                    peek_host_pair(&pkt),
                    None,
                    "loopback frame truncated to {cut} bytes must peek None"
                );
            }
        }
        Ok(())
    }

    // ── Legacy QinQ (0x9100) and the bounded tag walk ─────────────────

    /// Prefix `count` 802.1Q tags onto a frame, keeping the MACs first.
    fn prepend_vlan_tags(base: &[u8], count: usize) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(12 + count * 4 + base.len() - 12);
        pkt.extend_from_slice(&base[0..12]);
        for _ in 0..count {
            pkt.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
            pkt.extend_from_slice(&100u16.to_be_bytes()); // TCI: PCP/DEI 0, VID 100
        }
        pkt.extend_from_slice(&base[12..]);
        pkt
    }

    /// EtherType 0x9100 is walked like a VLAN tag, so PPPoE behind one is
    /// still decapsulated.
    ///
    /// `etherparse` treats 0x9100 as a tag, so a 0x9100 → IPv4 frame always
    /// worked; sipnab's own walk did not, so a 0x9100 → PPPoE frame stopped at
    /// the tag and never reached the PPPoE arm. Legacy carrier gear that still
    /// emits 0x9100 is exactly the gear that still runs PPPoE, so the two meet.
    #[test]
    fn legacy_qinq_tag_is_walked_before_pppoe() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);
        let pppoe = pppoe_session(&base, &[0x00, 0x21]);

        let tagged = prepend_vlan_tag(&pppoe, 0x9100, 100);
        let pkt = make_packet(tagged, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        Ok(())
    }

    /// A 0x9100 tag never makes the shard peek invent a host pair.
    ///
    /// The peek's only IP check is the version nibble at the offset the walk
    /// returned. With 0x9100 unwalked that offset landed on the TCI, and a TCI
    /// with PCP=2, DEI=0 starts `0x4…` — the IPv4 version nibble. The peek then
    /// read the "addresses" out of the middle of the real IPv4 header:
    /// 64.17.0.0 (TTL, protocol, checksum) talking to 192.0.2.10 (the real
    /// source). Both halves are asserted: the pair is right, and it is
    /// specifically not that fabrication.
    #[test]
    fn legacy_qinq_peek_does_not_invent_a_host_pair() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, b"x");

        // TCI 0x4064 = PCP 2, DEI 0, VID 100.
        let pkt = make_packet(prepend_vlan_tag(&base, 0x9100, 0x4064), DLT_EN10MB)?;
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        assert_ne!(
            peek_host_pair(&pkt),
            Some((
                IpAddr::V4(Ipv4Addr::new(64, 17, 0, 0)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            )),
            "the peek read its host pair out of the middle of the IPv4 header"
        );

        // The full parse and the peek must also still agree.
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        Ok(())
    }

    /// The tag walk stops at a fixed depth instead of following whatever the
    /// frame says.
    ///
    /// Three tags is the deepest stack `etherparse` itself keeps
    /// (`SlicedPacket::LINK_EXTS_CAP`), so a fourth is already invisible to the
    /// full parse; matching that bound keeps the two dispatch paths from
    /// disagreeing, and stops a 64 KB frame of 0x8100 from costing ~16k
    /// iterations per packet.
    #[test]
    fn the_vlan_tag_walk_is_bounded() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let want = Some((IpAddr::V4(a), IpAddr::V4(b)));
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, b"x");
        let pppoe = pppoe_session(&base, &[0x00, 0x21]);

        for depth in 0..=3usize {
            let pkt = make_packet(prepend_vlan_tags(&base, depth), DLT_EN10MB)?;
            assert_eq!(peek_host_pair(&pkt), want, "{depth} tags must still peek");
            let pkt = make_packet(prepend_vlan_tags(&pppoe, depth), DLT_EN10MB)?;
            let parsed = parse_packet(&pkt)
                .map_err(|e| format!("{depth} tags + PPPoE must still parse: {e}"))?;
            assert_eq!(
                (parsed.src_addr, parsed.dst_addr),
                (IpAddr::V4(a), IpAddr::V4(b))
            );
        }

        // One past the bound, and a frame that is nothing but tags: rejected,
        // not walked.
        for depth in [4usize, 4096] {
            let pkt = make_packet(prepend_vlan_tags(&base, depth), DLT_EN10MB)?;
            assert_eq!(
                peek_host_pair(&pkt),
                None,
                "{depth} tags must not be walked"
            );
            let pkt = make_packet(prepend_vlan_tags(&pppoe, depth), DLT_EN10MB)?;
            assert!(
                parse_packet(&pkt).is_err(),
                "{depth} tags + PPPoE must not parse"
            );
        }
        Ok(())
    }

    /// Raw IP has one link type for programs and another in capture files, and
    /// every reader's number for it names the same layout.
    #[test]
    fn every_number_for_raw_ip_is_decoded() {
        for number in [12, 14, 101] {
            assert_eq!(LinkType::from_dlt(number), Some(LinkType::Raw), "{number}");
        }
    }

    /// A DLT_RAW packet (IP header first, no Ethernet) parses correctly.
    #[test]
    fn parse_raw_ip_link_type() -> Result<(), TestError> {
        let payload = b"raw ip payload";
        let udp_len: u16 = 8 + payload.len() as u16;
        let ip_total: u16 = 20 + udp_len;
        let mut data = Vec::new();

        // IPv4 header directly (no Ethernet)
        data.push(0x45);
        data.push(0x00);
        data.extend_from_slice(&ip_total.to_be_bytes());
        data.extend_from_slice(&[0x00, 0x07]);
        data.extend_from_slice(&[0x40, 0x00]);
        data.push(64);
        data.push(17);
        data.extend_from_slice(&[0x00, 0x00]);
        data.extend_from_slice(&[10, 1, 1, 1]);
        data.extend_from_slice(&[10, 2, 2, 2]);

        data.extend_from_slice(&4000u16.to_be_bytes());
        data.extend_from_slice(&5000u16.to_be_bytes());
        data.extend_from_slice(&udp_len.to_be_bytes());
        data.extend_from_slice(&[0x00, 0x00]);
        data.extend_from_slice(payload);

        let pkt = make_packet(data, DLT_RAW)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(parsed.src_port, 4000);
        assert_eq!(parsed.dst_port, 5000);
        assert_eq!(parsed.payload[..], payload[..]);
        Ok(())
    }

    /// When a packet carries pre-parsed metadata (e.g. from a HEP listener
    /// that already has the addressing from HEP chunks), `parse_packet`
    /// must short-circuit the IP-header parse path and produce a
    /// `ParsedPacket` from the metadata + payload directly. The payload
    /// bytes do NOT contain link/IP/transport headers.
    #[test]
    fn parse_packet_short_circuits_when_pre_parsed_present_udp() -> Result<(), TestError> {
        let payload = b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n".to_vec();
        let pkt = Packet::with_pre_parsed(
            Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
            payload.clone(),
            Some("hep:0.0.0.0:9060".to_string()),
            super::super::packet::PreParsed {
                src_addr: "192.0.2.10".parse()?,
                dst_addr: "192.0.2.20".parse()?,
                src_port: 5060,
                dst_port: 5060,
                ip_protocol: 17, // UDP
                hep: None,
                vcon: None,
            },
        );
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.src_addr, "192.0.2.10".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "192.0.2.20".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5060);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], payload[..]);
        assert!(parsed.tcp_seq.is_none());
        assert!(parsed.tcp_flags.is_none());
        assert_eq!(parsed.fragment_offset, None);
        assert!(!parsed.more_fragments);
        assert_eq!(parsed.ip_protocol, 17);
        Ok(())
    }

    /// The human note and the machine field name one origin identically.
    ///
    /// `as_str` is declared to be "the name this origin is written under on
    /// every output surface", and `line_note` embeds those names in literals
    /// so the print path costs no allocation. Two literals describing one
    /// contract is the shape that goes wrong silently: an operator comparing
    /// a `-N` line against the `--json` field would be unable to tell whether
    /// they were looking at the same source. The match is exhaustive, so a
    /// new origin fails this until it has both halves.
    #[test]
    fn the_line_note_and_the_field_name_agree_for_every_origin() -> Result<(), TestError> {
        for origin in InputOrigin::ALL {
            match origin {
                // Nothing to say: `wire` is what an unmarked line already
                // means, and a token on every line of every capture is noise.
                InputOrigin::Wire => assert_eq!(
                    origin.line_note(),
                    None,
                    "marking the ordinary case would put a constant token on \
                     every line sipnab prints"
                ),
                InputOrigin::Hep | InputOrigin::Uprobe | InputOrigin::Vcon => {
                    let note = origin
                        .line_note()
                        .ok_or("a non-wire origin must be reported to a human")?;
                    assert!(
                        note.ends_with(origin.as_str()),
                        "the human note `{note}` does not name `{}`, so one \
                         surface calls this origin something the other does not",
                        origin.as_str()
                    );
                }
            }
        }
        Ok(())
    }

    /// A pre-parsed packet from a uprobe must NOT be labeled HEP. Both are
    /// pre-parsed -- neither has an IP header -- so the branch cannot assume
    /// HEP any more. Getting this wrong would let `--hep-allow-kill` re-enable
    /// transmission for input that carries no address at all.
    #[test]
    fn parse_packet_flags_a_uprobe_source_as_uprobe_origin() -> Result<(), TestError> {
        let pkt = Packet::with_pre_parsed(
            Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
            b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n".to_vec(),
            Some("uprobe:opensips/1234".to_string()),
            super::super::packet::PreParsed {
                src_addr: "0.0.0.0".parse()?,
                dst_addr: "0.0.0.0".parse()?,
                src_port: 0,
                dst_port: 0,
                ip_protocol: 6,
                hep: None,
                vcon: None,
            },
        );
        assert_eq!(
            parse_packet(&pkt)?.input_origin,
            InputOrigin::Uprobe,
            "a uprobe read must never be labeled HEP: it has no address at \
             all, so no opt-in may make it transmit-eligible"
        );
        Ok(())
    }

    /// A pre-parsed (HEP-listener-origin) packet is flagged `Hep` so
    /// downstream active responses (scanner-kill) can refuse to trust its
    /// attacker-assertable addressing by default (SN-01).
    #[test]
    fn parse_packet_flags_pre_parsed_as_hep_origin() -> Result<(), TestError> {
        let pkt = Packet::with_pre_parsed(
            Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
            b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n".to_vec(),
            Some("hep:0.0.0.0:9060".to_string()),
            super::super::packet::PreParsed {
                src_addr: "192.0.2.10".parse()?,
                dst_addr: "192.0.2.20".parse()?,
                src_port: 5060,
                dst_port: 5060,
                ip_protocol: 17,
                hep: None,
                vcon: None,
            },
        );
        assert_eq!(
            parse_packet(&pkt)?.input_origin,
            InputOrigin::Hep,
            "HEP-origin must be recorded, so scanner-kill can refuse it"
        );
        Ok(())
    }

    /// A normally captured (link/IP/transport) packet is NOT flagged
    /// `Hep`, so scanner-kill remains eligible for live/pcap traffic.
    #[test]
    fn parse_packet_normal_capture_is_wire_origin() -> Result<(), TestError> {
        let data = build_eth_ipv4_udp(
            [192, 168, 1, 10],
            [192, 168, 1, 20],
            5060,
            5060,
            b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n",
        );
        let pkt = make_packet(data, DLT_EN10MB)?;
        assert!(
            parse_packet(&pkt)?.input_origin == InputOrigin::Wire,
            "live capture is not HEP-origin"
        );
        Ok(())
    }

    /// The pre-parsed short-circuit maps `ip_protocol = 6` to
    /// `TransportProto::Tcp` and passes the payload through untouched.
    #[test]
    fn parse_packet_short_circuits_when_pre_parsed_present_tcp() -> Result<(), TestError> {
        let payload = b"REGISTER sip:carol@example.com SIP/2.0\r\n\r\n".to_vec();
        let pkt = Packet::with_pre_parsed(
            Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
            payload.clone(),
            None,
            super::super::packet::PreParsed {
                src_addr: "192.168.1.10".parse()?,
                dst_addr: "192.168.1.20".parse()?,
                src_port: 5060,
                dst_port: 5061,
                ip_protocol: 6, // TCP
                hep: None,
                vcon: None,
            },
        );
        let parsed = parse_packet(&pkt)?;

        assert_eq!(parsed.transport, TransportProto::Tcp);
        assert_eq!(parsed.payload[..], payload[..]);
        Ok(())
    }

    // ── HEP's fake IP protocol numbers (issue #301) ─────────────────────
    //
    // OpenSIPS and Kamailio trace a decrypted TLS or WebSocket message over
    // HEP and name its transport with a protocol number that is not the IP
    // protocol of any packet: 22 (IPPROTO_IDP) and 50 (IPPROTO_ESP). The
    // builders below mirror what those tracers put on the wire.

    /// A decrypted SIP INVITE whose top Via names `via_transport`.
    fn traced_invite(via_transport: &str) -> Vec<u8> {
        format!(
            "INVITE sip:bob@example.com SIP/2.0\r\n\
             Via: SIP/2.0/{via_transport} 192.0.2.10:5061;branch=z9hG4bK301\r\n\
             From: <sip:alice@example.com>;tag=1\r\n\
             To: <sip:bob@example.com>\r\n\
             Call-ID: hep-301@192.0.2.10\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    /// A packet as the HEP listener builds it, with the wrapper's metadata
    /// set, so the parser knows a HEP sender asserted `ip_protocol`.
    fn hep_packet(ip_protocol: u8, payload: &[u8]) -> Result<Packet, TestError> {
        Ok(Packet::with_pre_parsed(
            Utc.with_ymd_and_hms(2026, 9, 23, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
            payload.to_vec(),
            Some("hep:192.0.2.1:9060".to_string()),
            super::super::packet::PreParsed {
                src_addr: "192.0.2.10".parse()?,
                dst_addr: "192.0.2.20".parse()?,
                src_port: 5061,
                dst_port: 5061,
                ip_protocol,
                hep: Some(super::super::packet::HepOrigin {
                    protocol: 1,
                    correlation_id: None,
                    sniffed_on_port: None,
                    json_event: false,
                    capture_id: None,
                }),
                vcon: None,
            },
        ))
    }

    /// OpenSIPS `tracer` sends 22 for a TLS leg. The message is decoded as
    /// SIP over TLS, not refused as an unsupported IP protocol.
    #[test]
    fn hep_ip_protocol_22_is_sip_over_tls() -> Result<(), TestError> {
        let payload = traced_invite("TLS");
        let parsed = parse_packet(&hep_packet(22, &payload)?)?;
        assert_eq!(parsed.transport, TransportProto::Tls);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(
            parsed.ip_protocol, 22,
            "the number the sender asserted is kept as it arrived"
        );
        Ok(())
    }

    /// OpenSIPS `tracer` sends 50 for a WS or WSS leg, and the top Via says
    /// which. With no WebSocket Via to read, 50 is WS.
    #[test]
    fn hep_ip_protocol_50_is_sip_over_websocket() -> Result<(), TestError> {
        for (via, want) in [
            ("WS", TransportProto::Ws),
            ("WSS", TransportProto::Wss),
            ("TLS", TransportProto::Ws),
        ] {
            let parsed = parse_packet(&hep_packet(50, &traced_invite(via))?)
                .map_err(|e| format!("HEP protocol 50 (Via {via}) refused: {e:?}"))?;
            assert_eq!(parsed.transport, want, "Via {via}");
        }
        Ok(())
    }

    /// Kamailio `siptrace` sends 22 for TLS, WS and WSS alike, so the number
    /// alone cannot tell them apart. The top Via of the message can: it names
    /// the transport of the hop the message travels on.
    #[test]
    fn hep_ip_protocol_22_with_a_websocket_via_is_websocket() -> Result<(), TestError> {
        for (via, want) in [
            ("WS", TransportProto::Ws),
            ("WSS", TransportProto::Wss),
            ("wss", TransportProto::Wss),
        ] {
            let parsed = parse_packet(&hep_packet(22, &traced_invite(via))?)
                .map_err(|e| format!("HEP protocol 22 (Via {via}) refused: {e:?}"))?;
            assert_eq!(parsed.transport, want, "Via {via}");
        }
        // Compact form, spacing around the slashes, and a response.
        let compact = b"SIP/2.0 200 OK\r\nv: SIP / 2.0 / WSS abc.invalid;branch=z9hG4bK1\r\n\r\n";
        assert_eq!(
            parse_packet(&hep_packet(22, compact)?)?.transport,
            TransportProto::Wss
        );
        Ok(())
    }

    /// Kamailio traces a message it SENDS with the protocol of the socket it
    /// sends from, and a WebSocket connection's socket is TCP (or TLS for
    /// WSS). A reply to a WS client therefore arrives as 6, and only its top
    /// Via says WebSocket. A 6 whose Via names anything else stays TCP: the
    /// Via may say WebSocket over a TCP socket and nothing more.
    #[test]
    fn hep_ip_protocol_6_with_a_websocket_via_is_websocket() -> Result<(), TestError> {
        for (via, want) in [
            ("WS", TransportProto::Ws),
            ("WSS", TransportProto::Wss),
            ("TCP", TransportProto::Tcp),
            ("TLS", TransportProto::Tcp),
            ("UDP", TransportProto::Tcp),
        ] {
            let parsed = parse_packet(&hep_packet(6, &traced_invite(via))?)
                .map_err(|e| format!("HEP protocol 6 (Via {via}) refused: {e:?}"))?;
            assert_eq!(parsed.transport, want, "Via {via}");
        }
        Ok(())
    }

    /// 22 with no Via, or a Via naming anything but WS or WSS, stays TLS:
    /// that is what both tracers mean by 22 when WebSocket is ruled out.
    #[test]
    fn hep_ip_protocol_22_without_a_websocket_via_stays_tls() -> Result<(), TestError> {
        for payload in [
            traced_invite("TCP"),
            traced_invite("UDP"),
            b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n".to_vec(),
            // A Via below the blank line is body, not a header.
            b"INVITE sip:b SIP/2.0\r\nTo: <sip:b>\r\n\r\nVia: SIP/2.0/WSS x\r\n".to_vec(),
            // A header whose name merely starts with "Via" is not Via.
            b"INVITE sip:b SIP/2.0\r\nViaduct: SIP/2.0/WSS x\r\n\r\n".to_vec(),
        ] {
            let parsed = parse_packet(&hep_packet(22, &payload)?)?;
            assert_eq!(
                parsed.transport,
                TransportProto::Tls,
                "{}",
                String::from_utf8_lossy(&payload)
            );
        }
        Ok(())
    }

    /// The convention belongs to HEP senders. A pre-parsed packet nothing
    /// wrapped (a uprobe read) carries a real protocol number, and 22 or 50
    /// there is still refused, never relabeled. Nor does its Via relabel a 6.
    #[test]
    fn the_hep_transport_convention_is_not_applied_without_a_hep_wrapper() -> Result<(), TestError>
    {
        let unwrapped = |p: u8| -> Result<Result<_, CaptureError>, TestError> {
            let mut pkt = hep_packet(p, &traced_invite("WSS"))?;
            pkt.interface = Some("uprobe:opensips/1234".into());
            pkt.pre_parsed.as_mut().ok_or("pre_parsed is None")?.hep = None;
            Ok(parse_packet(&pkt))
        };
        for p in [22u8, 50] {
            let err = unwrapped(p)?.err().ok_or("no HEP wrapper, no convention")?;
            assert!(
                matches!(err, CaptureError::UnsupportedIpProtocol(n) if n == p),
                "protocol {p}: {err:?}"
            );
        }
        assert_eq!(
            unwrapped(6)??.transport,
            TransportProto::Tcp,
            "a Via reading is a HEP convention too"
        );
        Ok(())
    }

    /// A number neither tracer uses stays undecodable and named, so the
    /// not-decoded tally still says which protocol a sender claimed.
    #[test]
    fn hep_with_an_unknown_ip_protocol_is_still_refused_by_number() -> Result<(), TestError> {
        for p in [0u8, 1, 41, 99, 255] {
            let err = parse_packet(&hep_packet(p, &traced_invite("TLS"))?)
                .err()
                .ok_or("an unknown HEP protocol must not be guessed")?;
            assert!(
                matches!(err, CaptureError::UnsupportedIpProtocol(n) if n == p),
                "protocol {p}: {err:?}"
            );
        }
        Ok(())
    }

    /// 17 and 132 from a HEP sender mean what they always meant, whatever
    /// the Via says: no tracer runs WebSocket over them. 6 with a Via that is
    /// not WebSocket is TCP.
    #[test]
    fn hep_real_ip_protocols_are_unchanged() -> Result<(), TestError> {
        for (p, want) in [(17u8, TransportProto::Udp), (132, TransportProto::Sctp)] {
            let parsed = parse_packet(&hep_packet(p, &traced_invite("WSS"))?)?;
            assert_eq!(parsed.transport, want, "protocol {p}");
        }
        Ok(())
    }

    /// A HEP message marked 50 is never handed to ESP decoding.
    ///
    /// Its payload here is a genuine ESP-NULL packet around a UDP INVITE,
    /// which the raw path WOULD strip to the INVITE. From a HEP sender, 50
    /// names WebSocket and the payload is the message, so it must come out
    /// whole and labeled WS. A regression guard: HEP returns from the
    /// pre-parsed branch before any ESP code, so this could not fail first.
    #[test]
    fn a_hep_message_marked_50_is_never_esp_decoded() -> Result<(), TestError> {
        let dg = udp_datagram(|n| pseudo_v4(ESP_SRC, ESP_DST, 17, n), 5060, 5062, INVITE);
        let esp = esp_null(17, &dg, 12);
        let parsed = parse_packet(&hep_packet(50, &esp)?)?;
        assert_eq!(parsed.transport, TransportProto::Ws);
        assert_eq!(
            parsed.payload[..],
            esp[..],
            "the payload must be delivered as the sender sent it, never unwrapped as ESP"
        );
        Ok(())
    }

    /// A RAW frame is not HEP. IP protocol 50 there is a real ESP packet and
    /// 22 is XNS IDP: neither becomes TLS or WS, even when the bytes behind
    /// the header are a SIP message whose Via says WSS.
    #[test]
    fn raw_frames_never_take_the_hep_transport_convention() -> Result<(), TestError> {
        let sip = traced_invite("WSS");
        for p in [22u8, 50] {
            let ip = wrap_in_ipv4(&sip, p, [192, 0, 2, 1], [192, 0, 2, 2]);
            let err = parse_packet(&make_packet(wrap_in_eth(&ip, ETHERTYPE_IPV4), DLT_EN10MB)?)
                .err()
                .ok_or("a raw frame is never relabeled")?;
            assert!(
                matches!(err, CaptureError::UnsupportedIpProtocol(n) if n == p),
                "raw protocol {p}: {err:?}"
            );
        }
        // Real ESP with NULL encryption still decodes, as the transport it
        // protects.
        let dg = udp_datagram(|n| pseudo_v4(ESP_SRC, ESP_DST, 17, n), 5060, 5062, &sip);
        let parsed = parse_packet(&esp_frame_v4(&esp_null(17, &dg, 12))?)?;
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], sip[..]);
        Ok(())
    }

    /// A 6in4 tunnel — an outer IPv4 packet with protocol 41 carrying an
    /// inner IPv6 datagram — is stripped to the inner IPv6/UDP flow so
    /// tunneled SIP is delivered rather than dropped.
    #[test]
    fn parse_6in4_ipv6_in_ipv4() -> Result<(), TestError> {
        let sip = b"OPTIONS sip:bob@example.com SIP/2.0\r\n\r\n";

        // Inner raw IPv6 + UDP (no Ethernet): 2001::1 -> 2001::2, 5060 -> 5062.
        let mut src = [0u8; 16];
        src[0] = 0x20;
        src[1] = 0x01;
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0x20;
        dst[1] = 0x01;
        dst[15] = 2;
        let udp_len: u16 = 8 + sip.len() as u16;
        let mut inner = Vec::new();
        inner.push(0x60); // version=6
        inner.extend_from_slice(&[0x00, 0x00, 0x00]); // traffic class + flow label
        inner.extend_from_slice(&udp_len.to_be_bytes()); // payload length
        inner.push(17); // next header: UDP
        inner.push(64); // hop limit
        inner.extend_from_slice(&src);
        inner.extend_from_slice(&dst);
        inner.extend_from_slice(&5060u16.to_be_bytes());
        inner.extend_from_slice(&5062u16.to_be_bytes());
        inner.extend_from_slice(&udp_len.to_be_bytes());
        inner.extend_from_slice(&[0x00, 0x00]); // checksum
        inner.extend_from_slice(sip);

        // Outer IPv4 header, protocol 41 (IPv6 encapsulation).
        let outer_total: u16 = 20 + inner.len() as u16;
        let mut outer = Vec::new();
        outer.push(0x45);
        outer.push(0x00);
        outer.extend_from_slice(&outer_total.to_be_bytes());
        outer.extend_from_slice(&[0x00, 0x09]); // identification
        outer.extend_from_slice(&[0x40, 0x00]); // DF
        outer.push(64);
        outer.push(41); // protocol: IPv6-in-IPv4 (6in4)
        outer.extend_from_slice(&[0x00, 0x00]); // checksum
        outer.extend_from_slice(&[10, 0, 0, 1]); // outer src
        outer.extend_from_slice(&[10, 0, 0, 2]); // outer dst
        outer.extend_from_slice(&inner);

        // Wrap in Ethernet.
        let mut eth = Vec::new();
        eth.extend_from_slice(&[0xAA; 6]);
        eth.extend_from_slice(&[0xBB; 6]);
        eth.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4
        eth.extend_from_slice(&outer);

        let pkt = make_packet(eth, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;

        // Inner IPv6 endpoints, not the outer IPv4 ones.
        assert_eq!(parsed.src_addr, "2001::1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "2001::2".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5062);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], sip[..]);
        Ok(())
    }

    /// A pre-parsed (HEP) packet whose IP protocol is neither UDP, TCP, nor
    /// SCTP (here ESP = 50) is rejected rather than silently mislabeled as
    /// UDP.
    #[test]
    fn parse_packet_rejects_unknown_ip_protocol_pre_parsed() -> Result<(), TestError> {
        let pkt = Packet::with_pre_parsed(
            Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
            b"not-sip".to_vec(),
            Some("hep:0.0.0.0:9060".to_string()),
            super::super::packet::PreParsed {
                src_addr: "192.0.2.10".parse()?,
                dst_addr: "192.0.2.20".parse()?,
                src_port: 5060,
                dst_port: 5060,
                ip_protocol: 50, // ESP — not a SIP transport
                hep: None,
                vcon: None,
            },
        );
        let result = parse_packet(&pkt);
        assert!(
            matches!(result, Err(CaptureError::UnsupportedIpProtocol(50))),
            "ESP must be rejected, not mislabeled as UDP; got {result:?}"
        );
        Ok(())
    }

    /// IGMP reaches the transport match under etherparse 0.21 (which added
    /// `TransportSlice::Igmp`). It must be reported as "not UDP/TCP" — not
    /// mislabeled as ICMP, and not a panic or a compile-time surprise the next
    /// time etherparse grows a variant.
    #[test]
    fn igmp_is_rejected_as_not_udp_or_tcp() -> Result<(), TestError> {
        let pkt = make_packet(
            build_eth_ipv4_igmp([192, 0, 2, 10], [224, 0, 0, 1]),
            DLT_EN10MB,
        )?;
        let result = parse_packet(&pkt);
        assert!(
            matches!(result, Err(CaptureError::NoTransport)),
            "IGMP must be rejected as not-UDP/TCP, and must not be reported as \
             ICMP; got {result:?}"
        );
        Ok(())
    }

    /// An IPv6 packet carrying a Fragment extension header (first fragment)
    /// surfaces the fragment offset, the More-Fragments flag, and the 32-bit
    /// identification. Characterizes the extension-header walk so the
    /// hot-path clone removal cannot change fragmented-IPv6 behavior.
    #[test]
    fn parse_ipv6_fragment_header_extracts_frag_fields() -> Result<(), TestError> {
        let body = b"first-fragment-body";
        let mut src = [0u8; 16];
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[15] = 2;

        let frag_payload_len = 8 + body.len(); // fragment header (8) + body
        let mut pkt = Vec::new();
        // Ethernet
        pkt.extend_from_slice(&[0xAA; 6]);
        pkt.extend_from_slice(&[0xBB; 6]);
        pkt.extend_from_slice(&[0x86, 0xDD]); // EtherType: IPv6
        // IPv6 header (40 bytes)
        pkt.push(0x60);
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&(frag_payload_len as u16).to_be_bytes());
        pkt.push(44); // next header: Fragment
        pkt.push(64); // hop limit
        pkt.extend_from_slice(&src);
        pkt.extend_from_slice(&dst);
        // Fragment header (8 bytes): next=UDP, res, offset 0 + MF=1, identification
        pkt.push(17); // next header: UDP
        pkt.push(0); // reserved
        pkt.extend_from_slice(&0x0001u16.to_be_bytes()); // offset 0, MF=1
        pkt.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes()); // identification
        pkt.extend_from_slice(body);

        let p = make_packet(pkt, DLT_EN10MB)?;
        let parsed = parse_packet(&p)?;
        assert_eq!(parsed.ip_id, Some(0xDEAD_BEEF));
        assert_eq!(parsed.fragment_offset, Some(0));
        assert!(parsed.more_fragments);
        assert_eq!(parsed.ip_protocol, 17); // UDP, after the fragment header
        Ok(())
    }

    /// RUSTSEC-2026-0596: etherparse up to 0.21.0 read past the slice when it
    /// iterated the IPv6 extension headers of a LAXLY parsed packet whose last
    /// header names a header the packet does not hold. sipnab slices every
    /// IPv6 packet with the strict `SlicedPacket::from_*`, which refuses such
    /// a chain, so the extension walk in `extract_parsed_packet` never sees it.
    /// These tests hold that: each crafted packet must come back as a decode
    /// error, never as a parsed packet.
    mod truncated_ipv6_extension_chain {
        use super::*;

        /// An IPv6 header (40 bytes) whose payload is `ext`, starting with
        /// next header `first`.
        fn ipv6_with(first: u8, ext: &[u8]) -> Vec<u8> {
            let mut ip = vec![0x60, 0x00, 0x00, 0x00];
            ip.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            ip.push(first);
            ip.push(64); // hop limit
            ip.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]); // 2001:db8::1
            ip.extend_from_slice(&[0; 11]);
            ip.push(1);
            ip.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]); // 2001:db8::2
            ip.extend_from_slice(&[0; 11]);
            ip.push(2);
            ip.extend_from_slice(ext);
            ip
        }

        /// A Hop-by-Hop Options header (8 bytes) whose next header is a
        /// Fragment header (44).
        const HOP_BY_HOP_TO_FRAGMENT: [u8; 8] = [44, 0, 1, 4, 0, 0, 0, 0];

        fn ethernet(ip: &[u8]) -> Vec<u8> {
            let mut pkt = vec![0xAA; 6];
            pkt.extend_from_slice(&[0xBB; 6]);
            pkt.extend_from_slice(&[0x86, 0xDD]);
            pkt.extend_from_slice(ip);
            pkt
        }

        fn assert_decode_error(data: Vec<u8>, link: i32, case: &str) -> Result<(), TestError> {
            let p = make_packet(data, link)?;
            let result = parse_packet(&p);
            assert!(
                matches!(result, Err(CaptureError::PacketDecode { .. })),
                "{case}: a chain naming a header the packet does not hold must be \
                 refused as a decode error; got {result:?}"
            );
            Ok(())
        }

        /// Ethernet: the chain ends right after the Hop-by-Hop header.
        #[test]
        fn ethernet_fragment_header_missing_is_refused() -> Result<(), TestError> {
            let ip = ipv6_with(0, &HOP_BY_HOP_TO_FRAGMENT);
            assert_decode_error(
                ethernet(&ip),
                DLT_EN10MB,
                "Ethernet, Fragment header missing",
            )
        }

        /// Ethernet: four of the Fragment header's eight bytes are present.
        #[test]
        fn ethernet_fragment_header_cut_in_half_is_refused() -> Result<(), TestError> {
            let mut ext = HOP_BY_HOP_TO_FRAGMENT.to_vec();
            ext.extend_from_slice(&[17, 0, 0, 1]);
            let ip = ipv6_with(0, &ext);
            assert_decode_error(ethernet(&ip), DLT_EN10MB, "Ethernet, Fragment header cut")
        }

        /// Raw IP: the same packet with no link header.
        #[test]
        fn raw_ip_fragment_header_missing_is_refused() -> Result<(), TestError> {
            let ip = ipv6_with(0, &HOP_BY_HOP_TO_FRAGMENT);
            assert_decode_error(ip, DLT_RAW, "raw IP, Fragment header missing")
        }
    }

    // ── Tunnel decapsulation ──────────────────────────────────────────
    //
    // Every case here proves the SAME SIP INVITE comes back out of a
    // different wrapper, byte for byte, with the INNER addresses and ports.
    // The refusals matter just as much: a decoder that invents a flow out of
    // an RTP payload is worse than one that misses a tunnel, so each
    // encapsulation also has a case where one field is wrong and the frame
    // must NOT be decapsulated.

    /// The one message every tunnel test recovers.
    const INVITE: &[u8] = b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n";

    /// Replace `base`'s EtherType with `ethertype` and splice `header` in
    /// between it and the network layer, keeping the two MAC addresses.
    fn splice_after_macs(base: &[u8], ethertype: u16, header: &[u8]) -> Vec<u8> {
        let mut pkt = base[0..12].to_vec();
        pkt.extend_from_slice(&ethertype.to_be_bytes());
        pkt.extend_from_slice(header);
        pkt.extend_from_slice(&base[14..]);
        pkt
    }

    /// One MPLS label stack entry ([RFC 3032 section 2.1](https://www.rfc-editor.org/rfc/rfc3032.html#section-2.1)): 20-bit label, 3-bit TC,
    /// the S bit, then TTL.
    fn mpls_label(label: u32, bottom: bool) -> [u8; 4] {
        ((label << 12) | (u32::from(bottom) << 8) | 64).to_be_bytes()
    }

    /// An NSH MD Type 1 header ([RFC 8300 section 2.2](https://www.rfc-editor.org/rfc/rfc8300.html#section-2.2)): Base + Service Path + the
    /// mandatory 16 octets of fixed context, so Length is exactly 0x6.
    fn nsh_md1_header(version: u8, md_type: u8, next_proto: u8) -> Vec<u8> {
        let mut h = vec![version << 6, 0x06, md_type, next_proto];
        h.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF]); // SPI 0, SI 255
        h.extend_from_slice(&[0u8; 16]); // fixed context headers
        h
    }

    /// Wrap a complete Ethernet frame in a Provider Backbone Bridge I-TAG
    /// ([IEEE Std 802.1Q-2014](https://standards.ieee.org/ieee/802.1Q/5801/) section 9.7): backbone MACs, EtherType 0x88E7, then the
    /// flags octet and I-SID — the rest of the 16-octet I-TAG TCI *is* the
    /// customer frame's own C-DA and C-SA.
    ///
    /// The customer frame is passed through [`with_individual_source_mac`]
    /// because IEEE Std 802.1Q-2014 section 9.7 item h) and section 20.33.1 make
    /// a group-addressed C-SA a discard
    /// condition.
    fn wrap_in_itag(customer: &[u8], isid: [u8; 3]) -> Vec<u8> {
        let inner = with_individual_source_mac(customer);
        let mut pkt = vec![0xCC; 6]; // B-DA
        pkt.extend_from_slice(&[0xDD; 6]); // B-SA
        pkt.extend_from_slice(&0x88E7u16.to_be_bytes());
        pkt.push(0x00); // I-PCP / I-DEI / UCA / Res1 / Res2 all clear
        pkt.extend_from_slice(&isid);
        pkt.extend_from_slice(&inner);
        pkt
    }

    /// Insert a MACsec SecTAG ([IEEE Std 802.1AE-2018](https://standards.ieee.org/ieee/802.1AE/7154/) section 9.3) between the source
    /// MAC and the EtherType that was there before — the transparent
    /// insertion the standard describes, with no SCI.
    fn wrap_in_macsec(base: &[u8], tci_an: u8) -> Vec<u8> {
        let mut pkt = base[0..12].to_vec();
        pkt.extend_from_slice(&0x88E5u16.to_be_bytes());
        pkt.push(tci_an); // TCI / AN
        pkt.push(0x00); // SL
        pkt.extend_from_slice(&1u32.to_be_bytes()); // PN
        pkt.extend_from_slice(&base[12..]); // the displaced EtherType onward
        pkt
    }

    /// A VXLAN header ([RFC 7348 section 5](https://www.rfc-editor.org/rfc/rfc7348.html#section-5)): I flag set, everything reserved zero.
    fn vxlan_header(vni: u32) -> [u8; 8] {
        let mut h = [0u8; 8];
        h[0] = 0x08;
        h[4..7].copy_from_slice(&vni.to_be_bytes()[1..4]);
        h
    }

    /// A GTP-U G-PDU header
    /// ([3GPP TS 29.281](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1699)
    /// section 5.1, "General format") with no optional block.
    fn gtpu_header(teid: u32, payload_len: usize) -> Vec<u8> {
        let mut h = vec![0x30, 255]; // version 1, PT 1; message type G-PDU
        h.extend_from_slice(&(payload_len as u16).to_be_bytes());
        h.extend_from_slice(&teid.to_be_bytes());
        h
    }

    /// An [RFC 4302 section 2](https://www.rfc-editor.org/rfc/rfc4302.html#section-2) Authentication Header.
    ///
    /// Payload Len is "the length of this Authentication Header in 4-octet
    /// units, minus 2" — the IPv6 extension-header convention, which is why
    /// a 24-octet AH (12 fixed + a 96-bit ICV) writes 4 and not 6 or 24.
    fn ah_header(next_header: u8, icv_len: usize) -> Vec<u8> {
        let total = 12 + icv_len;
        assert_eq!(total % 4, 0, "AH is a whole number of 4-octet units");
        let mut h = vec![next_header, (total / 4 - 2) as u8, 0x00, 0x00];
        h.extend_from_slice(&0x1122_3344u32.to_be_bytes()); // SPI
        h.extend_from_slice(&1u32.to_be_bytes()); // Sequence Number
        h.resize(total, 0xEE); // Integrity Check Value
        h
    }

    /// Wrap `payload` in an IPv4 header carrying `protocol`.
    fn wrap_in_ipv4(payload: &[u8], protocol: u8, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[0x00, 0x07]); // identification
        ip.extend_from_slice(&[0x40, 0x00]); // DF, offset 0
        ip.push(64); // TTL
        ip.push(protocol);
        ip.extend_from_slice(&[0x00, 0x00]); // checksum (0 = skip)
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        ip.extend_from_slice(payload);
        ip
    }

    /// Wrap `payload` in an Ethernet II header with `ethertype`.
    fn wrap_in_eth(payload: &[u8], ethertype: u16) -> Vec<u8> {
        let mut eth = vec![0xAA; 6];
        eth.extend_from_slice(&[0xBB; 6]);
        eth.extend_from_slice(&ethertype.to_be_bytes());
        eth.extend_from_slice(payload);
        eth
    }

    /// A GRE header ([RFC 2784 section 2.1](https://www.rfc-editor.org/rfc/rfc2784.html#section-2.1)) with every optional field absent.
    fn gre_header(protocol_type: u16) -> Vec<u8> {
        let mut gre = vec![0x00, 0x00]; // C and reserved0 clear, version 0
        gre.extend_from_slice(&protocol_type.to_be_bytes());
        gre
    }

    /// The INVITE-bearing frame every tunnel test wraps: 10.0.0.1:5060 →
    /// 10.0.0.2:5060 over Ethernet/IPv4/UDP.
    fn invite_frame() -> Vec<u8> {
        build_eth_ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 5060, 5060, INVITE)
    }

    /// The raw IPv4/UDP packet inside [`invite_frame`], without its Ethernet
    /// header.
    fn invite_packet() -> Vec<u8> {
        invite_frame()[14..].to_vec()
    }

    /// Clear the Group bit of a frame's source MAC.
    ///
    /// IEEE 802.3 clause 3.2.3 reserves that bit in the Source Address field
    /// and requires it transmitted as 0 — a frame is sent by a station, and a
    /// station never has a group address. Every inner-Ethernet decoder in
    /// `capture::tunnel` uses it as a plausibility gate, and the shared frame
    /// builders here use 0xBB (odd, i.e. group), so an *encapsulated* frame
    /// has to be corrected to be a legal one.
    fn with_individual_source_mac(frame: &[u8]) -> Vec<u8> {
        let mut f = frame.to_vec();
        f[6] &= !0x01;
        f
    }

    /// [`invite_frame`] made legal as an encapsulated frame.
    fn invite_inner_frame() -> Vec<u8> {
        with_individual_source_mac(&invite_frame())
    }

    /// Assert a parse recovered the INVITE with the inner five-tuple intact.
    #[track_caller]
    fn assert_invite_recovered(parsed: &ParsedPacket) -> Result<(), TestError> {
        assert_eq!(parsed.src_addr, "10.0.0.1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "10.0.0.2".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5060);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(&parsed.payload[..], INVITE);
        Ok(())
    }

    /// EtherType 0x8847: an MPLS-labeled frame yields the labeled packet's
    /// own five-tuple, not silence.
    #[test]
    fn parse_mpls_unicast_recovers_invite() -> Result<(), TestError> {
        let data = splice_after_macs(&invite_frame(), 0x8847, &mpls_label(16_000, true));
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// EtherType 0x8848 (RFC 5332's upstream-assigned label) walks the same
    /// stack as 0x8847.
    #[test]
    fn parse_mpls_multicast_ethertype_recovers_invite() -> Result<(), TestError> {
        let data = splice_after_macs(&invite_frame(), 0x8848, &mpls_label(16_001, true));
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// A two-label stack (the carrier norm: transport label over service
    /// label) is walked to the bottom of stack.
    #[test]
    fn parse_mpls_two_label_stack_recovers_invite() -> Result<(), TestError> {
        let mut stack = mpls_label(16_000, false).to_vec();
        stack.extend_from_slice(&mpls_label(16_001, true));
        let data = splice_after_macs(&invite_frame(), 0x8847, &stack);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// MPLS behind a VLAN tag — the ordinary shape on a carrier access port —
    /// still reaches the labeled packet.
    #[test]
    fn parse_vlan_then_mpls_recovers_invite() -> Result<(), TestError> {
        let mpls = splice_after_macs(&invite_frame(), 0x8847, &mpls_label(16_000, true));
        let data = prepend_vlan_tag(&mpls, ETHERTYPE_VLAN, 0x0064);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// The Implicit NULL label (3) "should never actually appear in the
    /// encapsulation" ([RFC 3032 section 2.1](https://www.rfc-editor.org/rfc/rfc3032.html#section-2.1)), so a stack containing it is not a
    /// label stack and must not be walked.
    #[test]
    fn parse_mpls_implicit_null_label_is_refused() -> Result<(), TestError> {
        let data = splice_after_macs(&invite_frame(), 0x8847, &mpls_label(3, true));
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::NotIp { .. }),
            "implicit NULL must not be decapsulated, got {err:?}"
        );
        Ok(())
    }

    /// EtherType 0x894F: an NSH-encapsulated IPv4 packet is recovered.
    #[test]
    fn parse_nsh_recovers_invite() -> Result<(), TestError> {
        let data = splice_after_macs(&invite_frame(), 0x894F, &nsh_md1_header(0, 0x1, 0x1));
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// [RFC 8300 section 2.2](https://www.rfc-editor.org/rfc/rfc8300.html#section-2.2) reserves version 01b precisely because it would alias
    /// IPv4's first nibble; a non-zero version is refused.
    #[test]
    fn parse_nsh_nonzero_version_is_refused() -> Result<(), TestError> {
        let data = splice_after_macs(&invite_frame(), 0x894F, &nsh_md1_header(1, 0x1, 0x1));
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::NotIp { .. }),
            "NSH version 1 must not be decapsulated, got {err:?}"
        );
        Ok(())
    }

    /// An NSH Length that contradicts its MD Type locates the payload
    /// nowhere, so the frame is refused rather than guessed at.
    #[test]
    fn parse_nsh_md_type_length_mismatch_is_refused() -> Result<(), TestError> {
        let mut hdr = nsh_md1_header(0, 0x1, 0x1);
        hdr[1] = 0x05; // MD Type 0x1 requires Length 0x6
        let data = splice_after_macs(&invite_frame(), 0x894F, &hdr);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::NotIp { .. }),
            "an MD-Type/Length mismatch must not be decapsulated, got {err:?}"
        );
        Ok(())
    }

    /// EtherType 0x88E7: the customer frame inside a PBB I-TAG is walked as a
    /// complete Ethernet frame.
    #[test]
    fn parse_pbb_itag_recovers_invite() -> Result<(), TestError> {
        let data = wrap_in_itag(&invite_frame(), [0x00, 0x00, 0x64]);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// The wildcard I-SID (0xFFFFFF) "shall not be ... transmitted in an
    /// I-TAG header" (Table 9-3), so these octets are not an I-TAG.
    #[test]
    fn parse_pbb_itag_wildcard_isid_is_refused() -> Result<(), TestError> {
        let data = wrap_in_itag(&invite_frame(), [0xFF, 0xFF, 0xFF]);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::NotIp { .. }),
            "a wildcard I-SID must not be decapsulated, got {err:?}"
        );
        Ok(())
    }

    /// EtherType 0x88E5 with E and C clear is integrity-only MACsec: the User
    /// Data is plaintext and the walk resumes at the displaced EtherType.
    #[test]
    fn parse_macsec_integrity_only_recovers_invite() -> Result<(), TestError> {
        let data = wrap_in_macsec(&invite_frame(), 0x00);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// MACsec is a transparent insertion, so the walk that resumes after the
    /// SecTAG must be the SAME walk — VLAN tags inside the Secure Data are
    /// ordinary tags ([IEEE Std 802.1AE-2018](https://standards.ieee.org/ieee/802.1AE/7154/) section 6.2), not a second dialect.
    #[test]
    fn parse_macsec_over_inner_vlan_recovers_invite() -> Result<(), TestError> {
        let tagged = prepend_vlan_tag(&invite_frame(), ETHERTYPE_VLAN, 0x0064);
        let data = wrap_in_macsec(&tagged, 0x00);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// With the C bit set the Secure Data cannot be recovered from the frame
    /// alone. That is a diagnosis, not a decode failure, and it must never
    /// produce a flow.
    #[test]
    fn parse_macsec_encrypted_is_reported_not_invented() -> Result<(), TestError> {
        let data = wrap_in_macsec(&invite_frame(), TCI_E_C_SET);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::NotIp { what, .. } if what == MACSEC_OPAQUE),
            "encrypted MACsec must be named, got {err:?}"
        );
        Ok(())
    }

    /// TCI with both E (0x08) and C (0x04) set: confidentiality.
    const TCI_E_C_SET: u8 = 0x0C;

    /// IP protocol 137 is MPLS-in-IP (RFC 4023): the label stack begins at
    /// the byte after the IP header, and the offset handed to the decoder is
    /// absolute within the frame.
    #[test]
    fn parse_mpls_in_ip_recovers_invite() -> Result<(), TestError> {
        let mut mpls = mpls_label(16_000, true).to_vec();
        mpls.extend_from_slice(&invite_packet());
        let ip = wrap_in_ipv4(&mpls, 137, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// AH (IP protocol 51) authenticates without encrypting. In tunnel mode
    /// the protected payload is a whole IP packet, and it is readable.
    #[test]
    fn parse_ah_tunnel_mode_recovers_invite() -> Result<(), TestError> {
        let mut ah = ah_header(4, 12); // Next Header 4 = IPv4-in-IPv4
        ah.extend_from_slice(&invite_packet());
        let ip = wrap_in_ipv4(&ah, 51, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// In transport mode AH protects the transport header of the same
    /// datagram: the addresses stay outer, the ports and payload are inner,
    /// and `ip_protocol` names what AH actually protects rather than 51.
    #[test]
    fn parse_ah_transport_mode_recovers_invite() -> Result<(), TestError> {
        let udp = &invite_packet()[20..]; // UDP header + INVITE
        let mut ah = ah_header(17, 12);
        ah.extend_from_slice(udp);
        let ip = wrap_in_ipv4(&ah, 51, [10, 0, 0, 1], [10, 0, 0, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        assert_eq!(parsed.ip_protocol, 17);
        Ok(())
    }

    /// A longer ICV moves the protected payload: the Payload Length field is
    /// in 4-octet units minus 2, and reading it any other way lands on the
    /// wrong byte. A 32-octet AH (12 fixed + a 160-bit ICV) writes 6.
    #[test]
    fn parse_ah_longer_icv_still_finds_payload() -> Result<(), TestError> {
        let mut ah = ah_header(4, 20);
        assert_eq!(ah[1], 6, "32-octet AH writes Payload Len 6");
        ah.extend_from_slice(&invite_packet());
        let ip = wrap_in_ipv4(&ah, 51, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// Two stacked Authentication Headers. `etherparse` walks exactly one, so
    /// this is the case sipnab's own RFC 4302 traversal has to cover — and
    /// where reading Payload Len in anything but 4-octet-units-minus-2 lands
    /// in the middle of an ICV.
    #[test]
    fn parse_nested_ah_tunnel_mode_recovers_invite() -> Result<(), TestError> {
        let mut inner_ah = ah_header(4, 12); // protects an IPv4 packet
        inner_ah.extend_from_slice(&invite_packet());
        let mut outer_ah = ah_header(51, 20); // protects another AH
        outer_ah.extend_from_slice(&inner_ah);
        let ip = wrap_in_ipv4(&outer_ah, 51, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// Stacked AH in transport mode: the addresses stay outer, and the
    /// protocol reported is the one AH protects.
    #[test]
    fn parse_nested_ah_transport_mode_recovers_invite() -> Result<(), TestError> {
        let mut inner_ah = ah_header(17, 12); // protects UDP
        inner_ah.extend_from_slice(&invite_packet()[20..]);
        let mut outer_ah = ah_header(51, 12);
        outer_ah.extend_from_slice(&inner_ah);
        let ip = wrap_in_ipv4(&outer_ah, 51, [10, 0, 0, 1], [10, 0, 0, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        assert_eq!(parsed.ip_protocol, 17);
        Ok(())
    }

    /// A Payload Len that runs past the captured bytes is refused, not
    /// followed: the field is attacker-controlled.
    #[test]
    fn parse_nested_ah_overlong_payload_len_is_refused() -> Result<(), TestError> {
        let mut inner_ah = ah_header(4, 12);
        inner_ah[1] = 0xFF; // 1028 octets of AH in a frame that has far less
        inner_ah.extend_from_slice(&invite_packet());
        let mut outer_ah = ah_header(51, 12);
        outer_ah.extend_from_slice(&inner_ah);
        let ip = wrap_in_ipv4(&outer_ah, 51, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(
                err,
                CaptureError::TooShort {
                    what: "IP Authentication Header",
                    ..
                }
            ),
            "an overlong AH must be refused, got {err:?}"
        );
        Ok(())
    }

    /// A Payload Len describing a header shorter than AH's own mandatory
    /// fields would move the walk backwards. [RFC 4302 section 2](https://www.rfc-editor.org/rfc/rfc4302.html#section-2) fixes those fields at
    /// 12 octets, so Payload Len 0 (an 8-octet AH) cannot be one.
    #[test]
    fn parse_nested_ah_undersized_header_is_refused() -> Result<(), TestError> {
        let mut inner_ah = ah_header(4, 12);
        inner_ah[1] = 0x00; // claims an 8-octet AH
        inner_ah.extend_from_slice(&invite_packet());
        let mut outer_ah = ah_header(51, 12);
        outer_ah.extend_from_slice(&inner_ah);
        let ip = wrap_in_ipv4(&outer_ah, 51, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(
                err,
                CaptureError::TooShort {
                    what: "IP Authentication Header",
                    ..
                }
            ),
            "an undersized AH must be refused, got {err:?}"
        );
        Ok(())
    }

    /// A stack of Authentication Headers spends the same budget every other
    /// encapsulation does, so an attacker cannot chain them without limit.
    #[test]
    fn stacked_ah_headers_exhaust_the_budget() -> Result<(), TestError> {
        let mut ah = ah_header(4, 12);
        ah.extend_from_slice(&invite_packet());
        for _ in 0..6 {
            let mut outer = ah_header(51, 12);
            outer.extend_from_slice(&ah);
            ah = outer;
        }
        let ip = wrap_in_ipv4(&ah, 51, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(
                err,
                CaptureError::EncapTooDeep {
                    kind: "AH",
                    limit: 5
                }
            ),
            "stacked AH must share the frame's budget, got {err:?}"
        );
        Ok(())
    }

    /// A fragment of an AH-protected datagram must key on protocol 51 — the
    /// number its IP header states — because that is what its sibling
    /// fragments key on and reassembly joins them by it.
    ///
    /// `etherparse` walks an Authentication Header whenever the IPv4 header
    /// names protocol 51, fragment or not, so on a non-first fragment it
    /// reads payload bytes as a header. Those bytes are the middle of a
    /// datagram, and the number it recovers from them is not the datagram's.
    #[test]
    fn ah_fragment_keys_on_the_header_protocol() -> Result<(), TestError> {
        let mut body = ah_header(17, 12); // bytes that *look* like an AH
        body.extend_from_slice(&invite_packet()[20..]);
        let mut data = wrap_in_eth(
            &wrap_in_ipv4(&body, 51, [10, 0, 0, 1], [10, 0, 0, 2]),
            ETHERTYPE_IPV4,
        );
        data[20..22].copy_from_slice(&0x2000u16.to_be_bytes()); // MF set
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert!(parsed.more_fragments);
        assert_eq!(parsed.ip_protocol, 51, "a fragment keys on its own header");
        Ok(())
    }

    /// A protected protocol that is neither an IP packet nor a transport
    /// header sipnab reads is named rather than guessed at.
    #[test]
    fn parse_nested_ah_unknown_protected_protocol_is_named() -> Result<(), TestError> {
        let mut inner_ah = ah_header(50, 12); // AH over ESP
        inner_ah.extend_from_slice(&invite_packet());
        let mut outer_ah = ah_header(51, 12);
        outer_ah.extend_from_slice(&inner_ah);
        let ip = wrap_in_ipv4(&outer_ah, 51, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::UnsupportedIpProtocol(50)),
            "expected the protected protocol in the error, got {err:?}"
        );
        Ok(())
    }

    /// ESP (protocol 50) whose payload carries no NULL-encryption trailer
    /// stays undecodable — traversing it would report ciphertext as a SIP
    /// message — and is named by its protocol number rather than counted as
    /// an anonymous frame.
    #[test]
    fn parse_esp_is_not_traversed() -> Result<(), TestError> {
        let mut esp = 0x1122_3344u32.to_be_bytes().to_vec(); // SPI
        esp.extend_from_slice(&1u32.to_be_bytes()); // Sequence Number
        esp.extend_from_slice(&invite_packet());
        let ip = wrap_in_ipv4(&esp, 50, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::UnsupportedIpProtocol(50)),
            "ESP must stay opaque and named, got {err:?}"
        );
        Ok(())
    }

    // ── ESP with NULL encryption (RFC 2410) ─────────────────────────────
    //
    // IMS protects the UE-to-P-CSCF leg with IPsec ESP (3GPP TS 33.203), and
    // test networks commonly run it with NULL encryption and HMAC-96
    // integrity: the SIP is in the clear, behind an 8-octet header and ahead
    // of a trailer. These builders are written from RFC 4303 and share nothing
    // with the decoder.

    /// The Internet checksum of `pseudo` followed by `segment`.
    fn inet_checksum(pseudo: &[u8], segment: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut add = |bytes: &[u8]| {
            let (chunks, remainder) = bytes.as_chunks::<2>();
            for c in chunks {
                sum += u32::from(u16::from_be_bytes(*c));
            }
            if let [last] = remainder {
                sum += u32::from(*last) << 8;
            }
        };
        add(pseudo);
        add(segment);
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn pseudo_v4(src: [u8; 4], dst: [u8; 4], proto: u8, len: usize) -> Vec<u8> {
        let mut p = src.to_vec();
        p.extend_from_slice(&dst);
        p.push(0);
        p.push(proto);
        p.extend_from_slice(&(len as u16).to_be_bytes());
        p
    }

    fn pseudo_v6(src: [u8; 16], dst: [u8; 16], proto: u8, len: usize) -> Vec<u8> {
        let mut p = src.to_vec();
        p.extend_from_slice(&dst);
        p.extend_from_slice(&(len as u32).to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, proto]);
        p
    }

    /// A TCP segment (PSH|ACK) carrying `payload`, checksummed over `pseudo`.
    fn tcp_segment(
        pseudo: impl Fn(usize) -> Vec<u8>,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut t = sport.to_be_bytes().to_vec();
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&1_000u32.to_be_bytes()); // seq
        t.extend_from_slice(&2_000u32.to_be_bytes()); // ack
        t.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        t.extend_from_slice(payload);
        let ck = inet_checksum(&pseudo(t.len()), &t);
        t[16..18].copy_from_slice(&ck.to_be_bytes());
        t
    }

    /// A UDP datagram carrying `payload`, checksummed over `pseudo`.
    fn udp_datagram(
        pseudo: impl Fn(usize) -> Vec<u8>,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let len = 8 + payload.len();
        let mut u = sport.to_be_bytes().to_vec();
        u.extend_from_slice(&dport.to_be_bytes());
        u.extend_from_slice(&(len as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(payload);
        let ck = inet_checksum(&pseudo(len), &u);
        u[6..8].copy_from_slice(&ck.to_be_bytes());
        u
    }

    /// An ESP packet with NULL encryption: SPI, sequence number, the
    /// protected `inner`, [RFC 4303 section 2.4](https://www.rfc-editor.org/rfc/rfc4303.html#section-2.4) default padding (1, 2, 3, ...)
    /// to a 4-octet boundary, Pad Length, Next Header, and an `icv_len`
    /// octet Integrity Check Value.
    fn esp_null(next_header: u8, inner: &[u8], icv_len: usize) -> Vec<u8> {
        let mut e = 0xc0ff_ee01u32.to_be_bytes().to_vec(); // SPI
        e.extend_from_slice(&7u32.to_be_bytes()); // sequence number
        e.extend_from_slice(inner);
        let pad = (4 - (inner.len() + 2) % 4) % 4;
        for i in 1..=pad {
            e.push(i as u8);
        }
        e.push(pad as u8);
        e.push(next_header);
        e.extend(std::iter::repeat_n(0x5a, icv_len));
        e
    }

    const ESP_SRC: [u8; 4] = [192, 0, 2, 10];
    const ESP_DST: [u8; 4] = [192, 0, 2, 20];

    fn esp_frame_v4(esp: &[u8]) -> Result<Packet, TestError> {
        let ip = wrap_in_ipv4(esp, 50, ESP_SRC, ESP_DST);
        make_packet(wrap_in_eth(&ip, ETHERTYPE_IPV4), DLT_EN10MB)
    }

    /// SIP over TCP inside NULL-encrypted ESP, the shape IMS Gm takes: the
    /// transport header and the SIP come out, keyed on the OUTER addresses
    /// (transport mode keeps them), with the transport's own protocol.
    #[test]
    fn parse_esp_null_recovers_tcp_sip() -> Result<(), TestError> {
        let seg = tcp_segment(|n| pseudo_v4(ESP_SRC, ESP_DST, 6, n), 5060, 43687, INVITE);
        let parsed = parse_packet(&esp_frame_v4(&esp_null(6, &seg, 12))?)?;
        assert_eq!(parsed.transport, TransportProto::Tcp);
        assert_eq!(parsed.src_addr, IpAddr::from(ESP_SRC));
        assert_eq!(parsed.dst_addr, IpAddr::from(ESP_DST));
        assert_eq!((parsed.src_port, parsed.dst_port), (5060, 43687));
        assert_eq!(&parsed.payload[..], INVITE);
        assert_eq!(parsed.ip_protocol, 6, "the protected protocol, not 50");
        assert_eq!(parsed.tcp_seq, Some(1_000));
        Ok(())
    }

    /// UDP inside ESP-NULL, with a 16-octet ICV (HMAC-SHA-256-128), and with
    /// a UDP checksum of zero, which IPv4 permits.
    #[test]
    fn parse_esp_null_recovers_udp_sip_with_either_icv_length() -> Result<(), TestError> {
        let dg = udp_datagram(|n| pseudo_v4(ESP_SRC, ESP_DST, 17, n), 5060, 5062, INVITE);
        for icv in [12, 16] {
            let parsed = parse_packet(&esp_frame_v4(&esp_null(17, &dg, icv))?)
                .map_err(|e| format!("ESP-NULL UDP, ICV {icv}: {e:?}"))?;
            assert_eq!(parsed.transport, TransportProto::Udp);
            assert_eq!((parsed.src_port, parsed.dst_port), (5060, 5062));
            assert_eq!(&parsed.payload[..], INVITE);
        }
        let mut no_ck = dg.clone();
        no_ck[6..8].copy_from_slice(&[0, 0]);
        let parsed = parse_packet(&esp_frame_v4(&esp_null(17, &no_ck, 12))?)?;
        assert_eq!(&parsed.payload[..], INVITE);
        Ok(())
    }

    /// ESP-NULL over IPv6, checksummed with the IPv6 pseudo-header.
    #[test]
    fn parse_esp_null_over_ipv6() -> Result<(), TestError> {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let seg = tcp_segment(|n| pseudo_v6(src, dst, 6, n), 5060, 40000, INVITE);
        let esp = esp_null(6, &seg, 12);
        let mut ip6 = vec![0x60, 0, 0, 0];
        ip6.extend_from_slice(&(esp.len() as u16).to_be_bytes());
        ip6.push(50);
        ip6.push(64);
        ip6.extend_from_slice(&src);
        ip6.extend_from_slice(&dst);
        ip6.extend_from_slice(&esp);
        let parsed = parse_packet(&make_packet(wrap_in_eth(&ip6, ETHERTYPE_IPV6), DLT_EN10MB)?)?;
        assert_eq!(parsed.transport, TransportProto::Tcp);
        assert_eq!(&parsed.payload[..], INVITE);
        Ok(())
    }

    /// Encrypted ESP is named, never guessed at. The bytes here are what a
    /// cipher produces: nothing in them forms a NULL trailer and a transport
    /// header whose checksum holds.
    #[test]
    fn parse_encrypted_esp_is_named_not_guessed() -> Result<(), TestError> {
        let mut esp = 0x0102_0304u32.to_be_bytes().to_vec();
        esp.extend_from_slice(&9u32.to_be_bytes());
        let mut x: u32 = 0x9e37_79b9;
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            esp.push(x as u8);
        }
        let err = parse_packet(&esp_frame_v4(&esp)?)
            .err()
            .ok_or("ciphertext")?;
        assert!(
            matches!(err, CaptureError::UnsupportedIpProtocol(50)),
            "{err:?}"
        );
        Ok(())
    }

    /// Each structural check refuses on its own: a trailer that looks right
    /// around a segment whose checksum fails, padding that is not RFC 4303's
    /// 1, 2, 3, ... sequence, and a Next Header that is not TCP or UDP. Any one
    /// of them letting a frame through would invent a SIP message.
    #[test]
    fn parse_esp_null_refuses_when_any_check_fails() -> Result<(), TestError> {
        // One octet longer than INVITE, so the trailer needs padding and the
        // padding check has something to refuse.
        let payload = [INVITE, b"X"].concat();
        let seg = tcp_segment(|n| pseudo_v4(ESP_SRC, ESP_DST, 6, n), 5060, 43687, &payload);
        let good = esp_null(6, &seg, 12);
        assert!(
            parse_packet(&esp_frame_v4(&good)?).is_ok(),
            "the unaltered packet decodes"
        );

        let mut bad_checksum = good.clone();
        bad_checksum[8 + 20] ^= 0x01; // one bit of the SIP
        let mut bad_padding = good.clone();
        let pad_len_at = good.len() - 12 - 2;
        assert!(
            good[pad_len_at] > 0,
            "the fixture pads, so the padding can be bent"
        );
        bad_padding[pad_len_at - 1] ^= 0x40;
        let mut bad_next = good.clone();
        bad_next[good.len() - 12 - 1] = 4; // IP-in-IP: not a transport this decodes
        for (what, esp) in [
            ("segment checksum", bad_checksum),
            ("padding", bad_padding),
            ("next header", bad_next),
        ] {
            let err = parse_packet(&esp_frame_v4(&esp)?).err().ok_or(what)?;
            assert!(
                matches!(err, CaptureError::UnsupportedIpProtocol(50)),
                "{what}: {err:?}"
            );
        }
        Ok(())
    }

    /// [RFC 4303 section 2.4](https://www.rfc-editor.org/rfc/rfc4303.html#section-2.4) has the trailer end on a 4-octet boundary; a
    /// trailer that does not is refused even when everything else fits. And
    /// a UDP checksum of zero means "none" only over IPv4 -- over IPv6 it is
    /// not a checksum at all ([RFC 8200 section 8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1)), so it proves nothing.
    #[test]
    fn parse_esp_null_refuses_a_misaligned_trailer_and_an_unchecksummed_ipv6_datagram()
    -> Result<(), TestError> {
        // 58 octets of segment + Pad Length + Next Header = 60, then one more
        // octet of payload makes 61 with no padding: valid pattern, wrong end.
        let payload = [INVITE, b"X"].concat();
        let seg = tcp_segment(|n| pseudo_v4(ESP_SRC, ESP_DST, 6, n), 5060, 43687, &payload);
        let mut misaligned = 0xc0ff_ee01u32.to_be_bytes().to_vec();
        misaligned.extend_from_slice(&7u32.to_be_bytes());
        misaligned.extend_from_slice(&seg);
        misaligned.extend_from_slice(&[0, 6]);
        misaligned.extend(std::iter::repeat_n(0x5a, 12));
        let err = parse_packet(&esp_frame_v4(&misaligned)?)
            .err()
            .ok_or("misaligned trailer")?;
        assert!(
            matches!(err, CaptureError::UnsupportedIpProtocol(50)),
            "{err:?}"
        );

        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut dg = udp_datagram(|n| pseudo_v6(src, dst, 17, n), 5060, 5062, INVITE);
        dg[6..8].copy_from_slice(&[0, 0]);
        let esp = esp_null(17, &dg, 12);
        let mut ip6 = vec![0x60, 0, 0, 0];
        ip6.extend_from_slice(&(esp.len() as u16).to_be_bytes());
        ip6.push(50);
        ip6.push(64);
        ip6.extend_from_slice(&src);
        ip6.extend_from_slice(&dst);
        ip6.extend_from_slice(&esp);
        let err = parse_packet(&make_packet(wrap_in_eth(&ip6, ETHERTYPE_IPV6), DLT_EN10MB)?)
            .err()
            .ok_or("zero UDP checksum over IPv6")?;
        assert!(
            matches!(err, CaptureError::UnsupportedIpProtocol(50)),
            "{err:?}"
        );
        Ok(())
    }

    /// An IP protocol sipnab does not read is named by its number. It used to
    /// leave as a bare "no transport", and the report could only say "IP
    /// protocol not recorded" — for every ESP frame of an IMS capture.
    #[test]
    fn an_unread_ip_protocol_is_named_by_its_number() -> Result<(), TestError> {
        let ip = wrap_in_ipv4(b"\x02\x01\x00\x2c", 89, ESP_SRC, ESP_DST); // OSPF
        let err = parse_packet(&make_packet(wrap_in_eth(&ip, ETHERTYPE_IPV4), DLT_EN10MB)?)
            .err()
            .ok_or("OSPF")?;
        assert!(
            matches!(err, CaptureError::UnsupportedIpProtocol(89)),
            "{err:?}"
        );
        Ok(())
    }

    /// GRE Protocol Type 0x6558 is Transparent Ethernet Bridging
    /// ([RFC 7637 section 3.2](https://www.rfc-editor.org/rfc/rfc7637.html#section-3.2)): the payload is a whole Ethernet frame, so the Ethernet walk is
    /// re-entered rather than the IP walk.
    #[test]
    fn parse_gre_teb_recovers_invite() -> Result<(), TestError> {
        let mut gre = gre_header(0x6558);
        gre.extend_from_slice(&invite_inner_frame());
        let ip = wrap_in_ipv4(&gre, 47, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// A GRE Protocol Type sipnab does not decode is still named in the
    /// error rather than guessed at.
    #[test]
    fn parse_gre_unknown_protocol_is_still_named() -> Result<(), TestError> {
        let mut gre = gre_header(0x6559); // one past TEB
        gre.extend_from_slice(&invite_inner_frame());
        let ip = wrap_in_ipv4(&gre, 47, [192, 0, 2, 1], [192, 0, 2, 2]);
        let data = wrap_in_eth(&ip, ETHERTYPE_IPV4);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::UnsupportedGreProtocol(0x6559)),
            "expected the protocol type in the error, got {err:?}"
        );
        Ok(())
    }

    /// UDP 4789: the VXLAN payload is a full Ethernet frame.
    #[test]
    fn parse_vxlan_recovers_invite() -> Result<(), TestError> {
        let mut vx = vxlan_header(0x00_1234).to_vec();
        vx.extend_from_slice(&invite_inner_frame());
        let data = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 32_768, 4789, &vx);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// UDP 2152: a GTP-U G-PDU carries a bare IP packet, which is how VoLTE
    /// signaling crosses S1-U / N3.
    #[test]
    fn parse_gtpu_recovers_invite() -> Result<(), TestError> {
        let inner = invite_packet();
        let mut gtp = gtpu_header(0xDEAD_BEEF, inner.len());
        gtp.extend_from_slice(&inner);
        let data = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 2152, 2152, &gtp);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// A tunnel port appearing as the SOURCE port is an ordinary ephemeral
    /// port, not a tunnel. Only the destination port may claim a payload.
    #[test]
    fn parse_udp_tunnel_port_as_source_is_not_decapsulated() -> Result<(), TestError> {
        let mut vx = vxlan_header(0x00_1234).to_vec();
        vx.extend_from_slice(&invite_inner_frame());
        let data = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 4789, 5060, &vx);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_eq!(parsed.src_addr, "192.0.2.1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_port, 5060);
        assert_eq!(&parsed.payload[..], &vx[..]);
        Ok(())
    }

    /// A VXLAN header whose reserved bits are not zero is an RTP payload that
    /// happened to land on port 4789. It must stay an RTP payload.
    #[test]
    fn parse_vxlan_nonzero_reserved_stays_plain_udp() -> Result<(), TestError> {
        let mut vx = vxlan_header(0x00_1234).to_vec();
        vx[3] = 0x01; // a reserved octet RFC 7348 §5 requires to be zero
        vx.extend_from_slice(&invite_inner_frame());
        let data = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 32_768, 4789, &vx);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_eq!(parsed.src_addr, "192.0.2.1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_port, 4789);
        assert_eq!(&parsed.payload[..], &vx[..]);
        Ok(())
    }

    /// A non-first fragment's payload is not a tunnel header, and neither is
    /// a first fragment's tail. A fragmented datagram on a tunnel port stays
    /// a fragment, so reassembly — not decapsulation — gets it.
    #[test]
    fn parse_fragmented_tunnel_port_is_not_decapsulated() -> Result<(), TestError> {
        let mut vx = vxlan_header(0x00_1234).to_vec();
        vx.extend_from_slice(&invite_inner_frame());
        let mut data = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 32_768, 4789, &vx);
        data[20..22].copy_from_slice(&0x2000u16.to_be_bytes()); // MF set, offset 0
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_eq!(parsed.src_addr, "192.0.2.1".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 0, "a fragment has no transport header");
        assert!(parsed.more_fragments);
        Ok(())
    }

    /// Octets that sit inside the IP datagram but past the end of the UDP one
    /// — Ethernet's minimum-length padding, a trailer, an FCS a capture stack
    /// kept — are not part of the tunnel payload.
    ///
    /// Every length check the decapsulators run is a comparison against the
    /// payload they were handed: GTP-U's declared length, the inner header's
    /// Total Length. Hand them the tail of the frame and each of those reads
    /// the extra octets as payload the header failed to account for, and
    /// refuses a frame that is perfectly good. The UDP **Length** field is the
    /// only bound that is tight, which is why `udp.payload()` is what the
    /// dispatch is given.
    #[test]
    fn parse_gtpu_ignores_octets_past_the_udp_length() -> Result<(), TestError> {
        let inner = invite_packet();
        let mut gtp = gtpu_header(7, inner.len());
        gtp.extend_from_slice(&inner);
        let mut data = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 2152, 2152, &gtp);
        // Four octets after the UDP datagram, still inside the IP one.
        const TRAILER: usize = 4;
        let total = u16::from_be_bytes([data[16], data[17]]) + TRAILER as u16;
        data[16..18].copy_from_slice(&total.to_be_bytes());
        data.resize(data.len() + TRAILER, 0x00);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// The Ethernet payload the UDP tunnels hand back re-enters the same
    /// walk, VLAN tags and all.
    #[test]
    fn parse_vxlan_over_inner_vlan_recovers_invite() -> Result<(), TestError> {
        let tagged = prepend_vlan_tag(&invite_inner_frame(), ETHERTYPE_QINQ, 0x0064);
        let mut vx = vxlan_header(0x00_1234).to_vec();
        vx.extend_from_slice(&tagged);
        let data = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 32_768, 4789, &vx);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// A first fragment carries only the *head* of whatever it wraps, and a
    /// non-first fragment carries the middle of it. Neither is a tunnel
    /// header, so a fragmented datagram is handed to reassembly whole rather
    /// than decapsulated from a partial header.
    ///
    /// Decapsulating one would report the inner addresses for the first
    /// fragment and the outer addresses for the rest, which both scatters the
    /// datagram across `--cores` workers and reassembles it under the wrong
    /// key.
    #[test]
    fn parse_fragmented_ip_in_ip_is_not_decapsulated() -> Result<(), TestError> {
        let mut data = wrap_in_eth(
            &wrap_in_ipv4(&invite_packet(), 4, [192, 0, 2, 1], [192, 0, 2, 2]),
            ETHERTYPE_IPV4,
        );
        data[20..22].copy_from_slice(&0x2000u16.to_be_bytes()); // MF set, offset 0
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_eq!(parsed.src_addr, "192.0.2.1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_addr, "192.0.2.2".parse::<IpAddr>()?);
        assert_eq!(parsed.src_port, 0, "a fragment has no transport header");
        assert!(parsed.more_fragments);
        assert_eq!(parsed.ip_protocol, 4);
        Ok(())
    }

    // ── One shared recursion budget ───────────────────────────────────

    /// Wrap `frame` in `n` layers of IPv4-in-IPv4, outermost last.
    fn nest_ip_in_ip(packet: &[u8], n: usize) -> Vec<u8> {
        let mut cur = packet.to_vec();
        for _ in 0..n {
            cur = wrap_in_ipv4(&cur, 4, [172, 16, 0, 1], [172, 16, 0, 2]);
        }
        cur
    }

    /// Five encapsulations of the same kind are within budget.
    #[test]
    fn five_ip_in_ip_layers_are_within_budget() -> Result<(), TestError> {
        let data = wrap_in_eth(&nest_ip_in_ip(&invite_packet(), 5), ETHERTYPE_IPV4);
        let parsed = parse_packet(&make_packet(data, DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// Six are not — attacker-controlled nesting terminates.
    #[test]
    fn six_ip_in_ip_layers_exhaust_the_budget() -> Result<(), TestError> {
        let data = wrap_in_eth(&nest_ip_in_ip(&invite_packet(), 6), ETHERTYPE_IPV4);
        let err = parse_packet(&make_packet(data, DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::EncapTooDeep { limit: 5, .. }),
            "expected the depth limit, got {err:?}"
        );
        Ok(())
    }

    /// Build MACsec → MPLS → GTP-U → `ip_layers` × IP-in-IP → the INVITE.
    ///
    /// Four different encapsulation kinds plus a tunable IP-in-IP stack, so
    /// the same fixture proves both halves of the budget rule.
    fn mixed_encapsulation(ip_layers: usize) -> Vec<u8> {
        let inner = nest_ip_in_ip(&invite_packet(), ip_layers);
        let mut gtp = gtpu_header(1, inner.len());
        gtp.extend_from_slice(&inner);
        let udp = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 2152, 2152, &gtp);
        let mpls = splice_after_macs(&udp, 0x8847, &mpls_label(16_000, true));
        wrap_in_macsec(&mpls, 0x00)
    }

    /// MACsec + MPLS + GTP-U + two IP-in-IP layers is five encapsulations of
    /// five different kinds, and it parses — the budget is a depth limit, not
    /// a per-kind one.
    #[test]
    fn five_mixed_encapsulations_are_within_budget() -> Result<(), TestError> {
        let parsed = parse_packet(&make_packet(mixed_encapsulation(1), DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// A sixth layer of any kind exhausts the SAME budget: a frame cannot buy
    /// extra depth by varying the encapsulation it uses.
    #[test]
    fn six_mixed_encapsulations_exhaust_the_budget() -> Result<(), TestError> {
        let err = parse_packet(&make_packet(mixed_encapsulation(2), DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::EncapTooDeep { limit: 5, .. }),
            "a mixed stack must share one budget, got {err:?}"
        );
        Ok(())
    }

    /// An MPLS-in-IP packet under `ip_layers` of IP-in-IP.
    ///
    /// Costs `ip_layers + 2` units of budget: one per IP-in-IP hop, one for
    /// the label stack, one for the packet it exposes.
    fn mpls_in_ip_under(ip_layers: usize) -> Vec<u8> {
        let mut mpls = mpls_label(16_000, true).to_vec();
        mpls.extend_from_slice(&invite_packet());
        let inner = wrap_in_ipv4(&mpls, 137, [192, 0, 2, 1], [192, 0, 2, 2]);
        wrap_in_eth(&nest_ip_in_ip(&inner, ip_layers), ETHERTYPE_IPV4)
    }

    /// A GRE-TEB frame under `ip_layers` of IP-in-IP; same accounting as
    /// [`mpls_in_ip_under`].
    fn gre_teb_under(ip_layers: usize) -> Vec<u8> {
        let mut gre = gre_header(0x6558);
        gre.extend_from_slice(&invite_inner_frame());
        let inner = wrap_in_ipv4(&gre, 47, [192, 0, 2, 1], [192, 0, 2, 2]);
        wrap_in_eth(&nest_ip_in_ip(&inner, ip_layers), ETHERTYPE_IPV4)
    }

    /// The label stack itself costs a unit, so three IP-in-IP hops over
    /// MPLS-in-IP is exactly five layers and parses …
    #[test]
    fn mpls_in_ip_within_budget_parses() -> Result<(), TestError> {
        let parsed = parse_packet(&make_packet(mpls_in_ip_under(3), DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// … and a fourth hop is a sixth layer, which is refused. Without the
    /// label stack's own charge this frame would be five and would parse.
    #[test]
    fn mpls_in_ip_spends_from_the_shared_budget() -> Result<(), TestError> {
        let err = parse_packet(&make_packet(mpls_in_ip_under(4), DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::EncapTooDeep { limit: 5, .. }),
            "MPLS-in-IP must spend a unit of the frame's budget, got {err:?}"
        );
        Ok(())
    }

    /// The same accounting for GRE-TEB: the bridged frame costs a unit.
    #[test]
    fn gre_teb_within_budget_parses() -> Result<(), TestError> {
        let parsed = parse_packet(&make_packet(gre_teb_under(3), DLT_EN10MB)?)?;
        assert_invite_recovered(&parsed)?;
        Ok(())
    }

    /// One hop deeper is refused; without GRE-TEB's charge it would parse.
    #[test]
    fn gre_teb_spends_from_the_shared_budget() -> Result<(), TestError> {
        let err = parse_packet(&make_packet(gre_teb_under(4), DLT_EN10MB)?)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::EncapTooDeep { limit: 5, .. }),
            "GRE-TEB must spend a unit of the frame's budget, got {err:?}"
        );
        Ok(())
    }

    // ── peek_host_pair: the `--cores` shard key ───────────────────────

    /// The peek follows link-layer encapsulation, so an MPLS frame shards on
    /// the same host pair the full parse reports.
    #[test]
    fn peek_follows_mpls_like_the_full_parse() -> Result<(), TestError> {
        let data = splice_after_macs(&invite_frame(), 0x8847, &mpls_label(16_000, true));
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            peek_host_pair(&pkt),
            Some((parsed.src_addr, parsed.dst_addr))
        );
        Ok(())
    }

    /// An EtherType the walk does not decode yields no shard key at all —
    /// not an offset for the caller to read addresses from.
    ///
    /// The distinction is not academic. A destination MAC beginning `0x4…` or
    /// `0x6…` is an ordinary unicast address, and a peek that handed back an
    /// offset into a frame it could not decode would read the version nibble
    /// out of that MAC, agree with itself that this is IPv4, and return a host
    /// pair assembled from link-layer bytes. Those addresses were never on the
    /// wire, and they would key a shard — and every report keyed off it.
    #[test]
    fn peek_refuses_an_undecodable_ethertype() -> Result<(), TestError> {
        let mut data = vec![0x40; 6]; // dst MAC whose first nibble reads as IPv4
        data.extend_from_slice(&[0xBA; 6]); // src MAC
        data.extend_from_slice(&0x0806u16.to_be_bytes()); // ARP
        // A well-formed ARP request, so the refusal is "no IP layer" rather
        // than a decode failure that would mask what is under test.
        data.extend_from_slice(&[0x00, 0x01]); // htype: Ethernet
        data.extend_from_slice(&[0x08, 0x00]); // ptype: IPv4
        data.extend_from_slice(&[6, 4]); // hlen, plen
        data.extend_from_slice(&[0x00, 0x01]); // oper: request
        data.extend_from_slice(&[0xBA; 6]); // sender hardware address
        data.extend_from_slice(&[10, 0, 0, 1]); // sender protocol address
        data.extend_from_slice(&[0x00; 6]); // target hardware address
        data.extend_from_slice(&[10, 0, 0, 2]); // target protocol address
        let pkt = make_packet(data, DLT_EN10MB)?;
        assert_eq!(peek_host_pair(&pkt), None, "no key from undecoded bytes");
        assert!(
            matches!(
                parse_packet(&pkt),
                Err(CaptureError::NotIp {
                    ethertype: Some(ETHERTYPE_ARP),
                    ..
                })
            ),
            "and the full parse agrees there is no IP layer"
        );
        Ok(())
    }

    /// The peek follows MACsec too: the SecTAG is on every frame of a flow,
    /// including every fragment of one datagram.
    #[test]
    fn peek_follows_macsec_like_the_full_parse() -> Result<(), TestError> {
        let data = wrap_in_macsec(&invite_frame(), 0x00);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            peek_host_pair(&pkt),
            Some((parsed.src_addr, parsed.dst_addr))
        );
        Ok(())
    }

    /// The peek deliberately does NOT follow a UDP tunnel: it reports the
    /// TUNNEL endpoints while the full parse reports the inner ones. Every
    /// frame of the tunnel — including fragments that carry no VXLAN header
    /// at all — therefore shards to one worker.
    #[test]
    fn peek_stays_outer_for_udp_tunnels() -> Result<(), TestError> {
        let mut vx = vxlan_header(0x00_1234).to_vec();
        vx.extend_from_slice(&invite_inner_frame());
        let data = build_eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 32_768, 4789, &vx);
        let pkt = make_packet(data, DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(parsed.src_addr, "10.0.0.1".parse::<IpAddr>()?);
        assert_eq!(
            peek_host_pair(&pkt),
            Some((
                "192.0.2.1".parse::<IpAddr>()?,
                "192.0.2.2".parse::<IpAddr>()?
            )),
            "the peek must key on the tunnel endpoints"
        );
        Ok(())
    }

    /// The same for a network-layer tunnel: GRE's inner packet is invisible
    /// to the peek by design.
    #[test]
    fn peek_stays_outer_for_gre() -> Result<(), TestError> {
        let mut gre = gre_header(0x0800);
        gre.extend_from_slice(&invite_packet());
        let ip = wrap_in_ipv4(&gre, 47, [192, 0, 2, 1], [192, 0, 2, 2]);
        let pkt = make_packet(wrap_in_eth(&ip, ETHERTYPE_IPV4), DLT_EN10MB)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(parsed.src_addr, "10.0.0.1".parse::<IpAddr>()?);
        assert_eq!(
            peek_host_pair(&pkt),
            Some((
                "192.0.2.1".parse::<IpAddr>()?,
                "192.0.2.2".parse::<IpAddr>()?
            ))
        );
        Ok(())
    }

    // ── Linux cooked capture (DLT_LINUX_SLL / SLL2) ───────────────────
    //
    // `tcpdump -i any` is what an operator reaches for on a box whose access
    // interface is not the one they can name, and on a BNG/BRAS that access
    // interface carries PPPoE. sipnab decoded PPPoE behind Ethernet and
    // skipped a fixed header length for SLL / SLL2, so the exact combination
    // the operator produces — PPPoE inside a cooked-capture frame — reached
    // the IP slicer at the PPPoE header and came back "not IP".

    /// The [RFC 7042 section 2.1.2](https://www.rfc-editor.org/rfc/rfc7042.html#section-2.1.2) documentation MAC, in the 8-byte SLL address field.
    const SLL_ADDRESS: [u8; 8] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01, 0x00, 0x00];

    /// ARPHRD_ETHER — the type an `-i any` capture of an Ethernet-backed
    /// interface carries, and the one that makes the protocol field an
    /// EtherType.
    const ARPHRD_ETHER: u16 = 1;

    /// Wrap `payload` in a Linux SLL (cooked capture v1) header.
    ///
    /// libpcap's `LINKTYPE_LINUX_SLL`: packet type (2), ARPHRD_ type (2),
    /// address length (2), address (8), **protocol type (2, at offset 14)**,
    /// then the payload at 16. The protocol field's offset is the whole point
    /// of these helpers — SLL2 puts its at 0 — so it is written last here and
    /// first in [`linux_sll2`], where the layouts put them.
    fn linux_sll(payload: &[u8], arphrd: u16, proto: u16) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(16 + payload.len());
        pkt.extend_from_slice(&0u16.to_be_bytes()); // LINUX_SLL_HOST
        pkt.extend_from_slice(&arphrd.to_be_bytes());
        pkt.extend_from_slice(&6u16.to_be_bytes()); // address length
        pkt.extend_from_slice(&SLL_ADDRESS);
        pkt.extend_from_slice(&proto.to_be_bytes()); // offset 14
        pkt.extend_from_slice(payload);
        pkt
    }

    /// Wrap `payload` in a Linux SLL2 header.
    ///
    /// libpcap's `LINKTYPE_LINUX_SLL2`: **protocol type (2, at offset 0)**,
    /// reserved MBZ (2), interface index (4), ARPHRD_ type (2, at offset 8),
    /// packet type (1), address length (1), address (8), then the payload at
    /// 20.
    fn linux_sll2(payload: &[u8], arphrd: u16, proto: u16) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(20 + payload.len());
        pkt.extend_from_slice(&proto.to_be_bytes()); // offset 0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // reserved, MBZ
        pkt.extend_from_slice(&2u32.to_be_bytes()); // interface index
        pkt.extend_from_slice(&arphrd.to_be_bytes()); // offset 8
        pkt.push(0); // packet type
        pkt.push(6); // address length
        pkt.extend_from_slice(&SLL_ADDRESS);
        pkt.extend_from_slice(payload);
        pkt
    }

    /// A PPPoE Session frame's bytes from the PPPoE header onward — what a
    /// cooked-capture frame carries after its protocol field says 0x8864.
    fn pppoe_body(base: &[u8], ppp_proto: &[u8]) -> Vec<u8> {
        pppoe_session(base, ppp_proto)[14..].to_vec()
    }

    /// PPPoE inside SLL — `tcpdump -i any` on a BNG — decapsulates, and the
    /// shard peek agrees with the full parse.
    #[test]
    fn pppoe_inside_linux_sll_decapsulates() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);

        let frame = linux_sll(&pppoe_body(&base, &[0x00, 0x21]), ARPHRD_ETHER, 0x8864);
        let pkt = make_packet(frame, DLT_LINUX_SLL)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(parsed.src_addr, IpAddr::V4(a));
        assert_eq!(parsed.dst_addr, IpAddr::V4(b));
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5062);
        assert_eq!(parsed.transport, TransportProto::Udp);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        Ok(())
    }

    /// The same for SLL2, and for IPv6 behind PPP protocol 0x0057.
    #[test]
    fn pppoe_inside_linux_sll2_decapsulates() -> Result<(), TestError> {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);

        let frame = linux_sll2(&pppoe_body(&base, &[0x00, 0x21]), ARPHRD_ETHER, 0x8864);
        let pkt = make_packet(frame, DLT_LINUX_SLL2)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(parsed.src_addr, IpAddr::V4(a));
        assert_eq!(parsed.dst_addr, IpAddr::V4(b));
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));

        let a6: Ipv6Addr = "2001:db8::1".parse()?;
        let b6: Ipv6Addr = "2001:db8::2".parse()?;
        let base6 = build_eth_ipv6_udp(a6.octets(), b6.octets(), 5060, 5062, payload);
        let frame6 = linux_sll2(&pppoe_body(&base6, &[0x00, 0x57]), ARPHRD_ETHER, 0x8864);
        let pkt6 = make_packet(frame6, DLT_LINUX_SLL2)?;
        let parsed6 = parse_packet(&pkt6)?;
        assert_eq!(parsed6.src_addr, IpAddr::V6(a6));
        assert_eq!(parsed6.dst_addr, IpAddr::V6(b6));
        assert_eq!(
            peek_host_pair(&pkt6),
            Some((IpAddr::V6(a6), IpAddr::V6(b6)))
        );
        Ok(())
    }

    /// SLL reads its protocol field at offset 14 and SLL2 reads its at offset
    /// 0 — the two layouts are not the same, and copying one arm onto the
    /// other is the mistake this test exists to catch.
    ///
    /// Each frame carries a decoy 0x8864 at the *other* link type's protocol
    /// offset and a real 0x0800 at its own, so an arm that reads the wrong
    /// offset sees "PPPoE" where the frame says "IPv4" and decapsulates six
    /// bytes that are not a PPPoE header.
    #[test]
    fn sll_and_sll2_read_the_protocol_field_at_their_own_offset() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let want = Some((IpAddr::V4(a), IpAddr::V4(b)));
        let payload = b"OPTIONS sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);
        let ip = &base[14..];

        // SLL: real protocol at 14; bytes 0..2 are the packet type, and an
        // arm that read the protocol there (the SLL2 offset) would see 0x8864.
        let mut sll = linux_sll(ip, ARPHRD_ETHER, 0x0800);
        sll[0..2].copy_from_slice(&0x8864u16.to_be_bytes());
        let pkt = make_packet(sll, DLT_LINUX_SLL)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), want);

        // SLL2: real protocol at 0; bytes 14..16 are inside the link-layer
        // address, which is where the SLL offset would look.
        let mut sll2 = linux_sll2(ip, ARPHRD_ETHER, 0x0800);
        sll2[14..16].copy_from_slice(&0x8864u16.to_be_bytes());
        let pkt2 = make_packet(sll2, DLT_LINUX_SLL2)?;
        let parsed2 = parse_packet(&pkt2)?;
        assert_eq!(parsed2.src_port, 5060);
        assert_eq!(parsed2.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt2), want);
        Ok(())
    }

    /// A VLAN tag re-inserted into an SLL frame moves the payload four bytes,
    /// and the shard peek must move with it.
    ///
    /// libpcap re-inserts a hardware-stripped tag at `SLL_HDR_LEN - 2`
    /// (`set_vlan_offset` in `pcap-linux.c`), so the SLL protocol field
    /// becomes the TPID and the payload begins with the TCI and the protocol
    /// the tag encapsulates. `etherparse` has always followed that; the peek
    /// skipped a flat 16 bytes and returned `None`, which is the `--cores`
    /// split brain in its quiet form: every frame on a tagged cooked capture
    /// shards to worker 0.
    #[test]
    fn sll_vlan_tag_moves_the_payload_for_peek_and_parse_alike() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let want = Some((IpAddr::V4(a), IpAddr::V4(b)));
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);

        // One tag: TCI (VID 100) then the encapsulated EtherType.
        let mut tagged = vec![0x00, 0x64];
        tagged.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        tagged.extend_from_slice(&base[14..]);
        let pkt = make_packet(
            linux_sll(&tagged, ARPHRD_ETHER, ETHERTYPE_VLAN),
            DLT_LINUX_SLL,
        )?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), want);

        // The access shape that matters: the subscriber VLAN outside PPPoE.
        let mut tagged_pppoe = vec![0x00, 0x64];
        tagged_pppoe.extend_from_slice(&0x8864u16.to_be_bytes());
        tagged_pppoe.extend_from_slice(&pppoe_body(&base, &[0x00, 0x21]));
        let pkt = make_packet(
            linux_sll(&tagged_pppoe, ARPHRD_ETHER, ETHERTYPE_VLAN),
            DLT_LINUX_SLL,
        )?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), want);
        Ok(())
    }

    /// A frame `-i any` captured on a GRE tunnel interface (ARPHRD_IPGRE 778,
    /// ARPHRD_IP6GRE 823) parses. Its protocol field is a GRE protocol type,
    /// and [RFC 2784 section 2.4](https://www.rfc-editor.org/rfc/rfc2784.html#section-2.4) defines those as the EtherTypes, so IPv4 is
    /// 0x0800 there as on Ethernet. Dropping these frames hid every packet
    /// on a tunnel interface, the ng requests a proxy sends a remote rtpengine
    /// engine through a GRE tunnel among them.
    #[test]
    fn sll_frames_from_a_gre_tunnel_interface_parse() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let eth = build_eth_ipv4_udp(
            Ipv4Addr::new(198, 51, 100, 1).octets(),
            Ipv4Addr::new(198, 51, 100, 2).octets(),
            40000,
            2223,
            b"c1 d7:command4:pinge",
        );
        // The IP packet alone: a tunnel interface has no Ethernet header.
        let ip = eth.get(14..).ok_or("an Ethernet header")?;
        for arphrd in [778u16, 823] {
            for (frame, link) in [
                (linux_sll(ip, arphrd, 0x0800), DLT_LINUX_SLL),
                (linux_sll2(ip, arphrd, 0x0800), DLT_LINUX_SLL2),
            ] {
                let pkt = make_packet(frame, link)?;
                let pp = parse_packet(&pkt)?;
                assert_eq!(
                    (pp.dst_addr.to_string(), pp.dst_port),
                    ("198.51.100.2".to_string(), 2223),
                    "ARPHRD {arphrd} (link type {link}) carries an IPv4 packet"
                );
                assert!(
                    peek_host_pair(&pkt).is_some(),
                    "ARPHRD {arphrd} (link type {link}): the shard peek agrees"
                );
            }
        }
        Ok(())
    }

    /// The protocol field is only an EtherType for the ARPHRD_ types where
    /// libpcap says it is.
    ///
    /// For ARPHRD_NETLINK (824) it is a Netlink protocol type, and for
    /// ARPHRD_IEEE80211_RADIOTAP (803) and ARPHRD_FRAD (770) it is ignored
    /// entirely. Reading 0x8864 there and decapsulating six bytes as a PPPoE
    /// header would manufacture a flow out of a Netlink message. (A GRE
    /// protocol type, for ARPHRD_IPGRE and ARPHRD_IP6GRE, IS an EtherType:
    /// see `sll_frames_from_a_gre_tunnel_interface_parse`.)
    #[test]
    fn sll_protocol_field_is_not_an_ethertype_for_every_arphrd_type() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let base = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n",
        );
        let body = pppoe_body(&base, &[0x00, 0x21]);

        for arphrd in [770u16, 803, 824] {
            let pkt = make_packet(linux_sll(&body, arphrd, 0x8864), DLT_LINUX_SLL)?;
            assert!(
                parse_packet(&pkt).is_err(),
                "ARPHRD {arphrd} does not carry an EtherType in its protocol field"
            );
            assert_eq!(peek_host_pair(&pkt), None, "ARPHRD {arphrd} (SLL)");

            let pkt2 = make_packet(linux_sll2(&body, arphrd, 0x8864), DLT_LINUX_SLL2)?;
            assert!(
                parse_packet(&pkt2).is_err(),
                "ARPHRD {arphrd} does not carry an EtherType in its protocol field"
            );
            assert_eq!(peek_host_pair(&pkt2), None, "ARPHRD {arphrd} (SLL2)");
        }
        Ok(())
    }

    /// An SLL frame whose ARPHRD_ type `etherparse` refuses still parses.
    ///
    /// `etherparse` only knows five ARPHRD_ values; `ARPHRD_PPP` (512) — what
    /// `-i any` stamps on a frame from `ppp0` — is not one of them, so the
    /// whole header comes back as an error and the manual header skip is the
    /// only thing that reads the frame. It predates this work and must
    /// survive it.
    #[test]
    fn sll_frames_etherparse_rejects_still_parse_through_the_manual_skip() -> Result<(), TestError>
    {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let payload = b"REGISTER sip:example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);

        // ARPHRD_PPP = 512.
        let pkt = make_packet(linux_sll(&base[14..], 512, ETHERTYPE_IPV4), DLT_LINUX_SLL)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));
        Ok(())
    }

    /// Every truncation point in a PPPoE-in-SLL / SLL2 frame yields an error
    /// or `None`, never a panic and never a read past the captured bytes.
    #[test]
    fn sll_pppoe_truncated_frames_yield_none_not_panic() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let base = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n",
        );
        let body = pppoe_body(&base, &[0x00, 0x21]);
        let v1 = linux_sll(&body, ARPHRD_ETHER, 0x8864);
        let v2 = linux_sll2(&body, ARPHRD_ETHER, 0x8864);

        // `ip_off` is where the walk must land: cooked header + 6-byte PPPoE
        // header + 2-byte PPP Protocol field. A frame cut before
        // `ip_off + 20` cannot hold the IPv4 destination address, so the peek
        // has nothing legitimate to report and any host pair it returns was
        // read out of bytes that are not addresses.
        for (frame, link_type, ip_off) in
            [(&v1, DLT_LINUX_SLL, 16 + 8), (&v2, DLT_LINUX_SLL2, 20 + 8)]
        {
            assert!(
                frame.len() > ip_off + 20,
                "the fixture must be longer than the truncation sweep"
            );
            for cut in 0..(ip_off + 20) {
                let pkt = make_packet(frame[..cut].to_vec(), link_type)?;
                assert!(
                    parse_packet(&pkt).is_err(),
                    "link type {link_type} truncated to {cut} bytes must not parse"
                );
                assert_eq!(
                    peek_host_pair(&pkt),
                    None,
                    "link type {link_type} truncated to {cut} bytes must peek None"
                );
            }
            // …and the untruncated frame does parse, so the sweep above is not
            // passing on a decoder that refuses everything.
            let whole = make_packet(frame.to_vec(), link_type)?;
            assert_eq!(parse_packet(&whole)?.src_port, 5060);
        }
        Ok(())
    }

    /// An offset past the end of the frame is `TooShort`, not a panic.
    ///
    /// Capture data is attacker-controlled and every link-layer walk in this
    /// file hands [`slice_ip_at`] an offset computed from it, so the one place
    /// they all funnel through is the one that must not index. The two error
    /// shapes are asserted apart because they mean different things to an
    /// operator: a frame shorter than its own headers is a snaplen, and bytes
    /// that are not an IP header are a framing this parser got wrong.
    #[test]
    fn slice_ip_at_refuses_an_offset_past_the_frame() -> Result<(), TestError> {
        let frame = [0x45u8, 0x00, 0x00, 0x14];
        assert!(
            matches!(
                slice_ip_at(&frame, 64, "test frame"),
                Err(CaptureError::TooShort {
                    need: 64,
                    got: 4,
                    ..
                })
            ),
            "an offset past the end must be TooShort, never an index"
        );
        assert!(matches!(
            slice_ip_at(&[0x00, 0x01], 0, "test frame"),
            Err(CaptureError::PacketDecode { .. })
        ));
        Ok(())
    }

    /// Stack `count` VLAN tags into a cooked frame, returning the protocol
    /// field to declare and the payload to put behind it.
    ///
    /// In a cooked capture the outermost TPID *is* the protocol field, and
    /// each tag body is `TCI | next protocol` — which is why this returns a
    /// pair rather than prefixing bytes the way the Ethernet helper does.
    fn sll_vlan_stack(inner: &[u8], inner_proto: u16, count: usize) -> (u16, Vec<u8>) {
        if count == 0 {
            return (inner_proto, inner.to_vec());
        }
        let mut payload = Vec::new();
        for i in 0..count {
            payload.extend_from_slice(&100u16.to_be_bytes()); // TCI: VID 100
            let next = if i + 1 == count {
                inner_proto
            } else {
                ETHERTYPE_VLAN
            };
            payload.extend_from_slice(&next.to_be_bytes());
        }
        payload.extend_from_slice(inner);
        (ETHERTYPE_VLAN, payload)
    }

    /// The cooked-capture tag walk is bounded at the same three tags the
    /// Ethernet walk allows.
    ///
    /// Unbounded, the walk terminates only by running off the end of the
    /// buffer, so a 64 KB frame of nothing but tags costs ~16k iterations
    /// over attacker-controlled bytes, per packet, on the capture hot path.
    /// Three is also `etherparse`'s `SlicedPacket::LINK_EXTS_CAP`, so a
    /// deeper stack is already invisible to the full parse and matching the
    /// bound is what keeps the peek and the parse agreeing.
    #[test]
    fn the_cooked_capture_vlan_walk_is_bounded() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let want = Some((IpAddr::V4(a), IpAddr::V4(b)));
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, b"x");
        let pppoe = pppoe_body(&base, &[0x00, 0x21]);

        for depth in 0..=3usize {
            let (proto, payload) = sll_vlan_stack(&base[14..], ETHERTYPE_IPV4, depth);
            let pkt = make_packet(linux_sll(&payload, ARPHRD_ETHER, proto), DLT_LINUX_SLL)?;
            assert_eq!(peek_host_pair(&pkt), want, "{depth} tags must still peek");

            let (proto, payload) = sll_vlan_stack(&pppoe, 0x8864, depth);
            let pkt = make_packet(linux_sll(&payload, ARPHRD_ETHER, proto), DLT_LINUX_SLL)?;
            let parsed = parse_packet(&pkt)
                .map_err(|e| format!("{depth} tags + PPPoE must still parse: {e}"))?;
            assert_eq!(
                (parsed.src_addr, parsed.dst_addr),
                (IpAddr::V4(a), IpAddr::V4(b))
            );
            assert_eq!(peek_host_pair(&pkt), want, "{depth} tags + PPPoE");
        }

        // One past the bound, and a frame that is nothing but tags.
        for depth in [4usize, 4096] {
            let (proto, payload) = sll_vlan_stack(&base[14..], ETHERTYPE_IPV4, depth);
            let pkt = make_packet(linux_sll(&payload, ARPHRD_ETHER, proto), DLT_LINUX_SLL)?;
            assert_eq!(
                peek_host_pair(&pkt),
                None,
                "{depth} tags must not be walked"
            );

            let (proto, payload) = sll_vlan_stack(&pppoe, 0x8864, depth);
            let pkt = make_packet(linux_sll(&payload, ARPHRD_ETHER, proto), DLT_LINUX_SLL)?;
            assert!(
                parse_packet(&pkt).is_err(),
                "{depth} tags + PPPoE must not parse"
            );
            assert_eq!(peek_host_pair(&pkt), None, "{depth} tags + PPPoE");
        }
        Ok(())
    }

    /// PPPoE inside a cooked frame spends from the same per-frame
    /// encapsulation budget the Ethernet walk charges it from.
    ///
    /// Five nested IP-in-IP layers are exactly the budget
    /// (`MAX_ENCAP_DEPTH`), so the pair below differs only in whether the
    /// PPPoE header was charged: the plain cooked frame parses, and the
    /// identical stack behind a PPPoE header is one layer too deep. Without
    /// the charge a frame could buy an extra layer of nesting simply by
    /// arriving cooked instead of on the wire.
    #[test]
    fn pppoe_inside_a_cooked_frame_spends_from_the_frame_budget() -> Result<(), TestError> {
        let deep = nest_ip_in_ip(&invite_packet(), 5);

        let plain = make_packet(
            linux_sll(&deep, ARPHRD_ETHER, ETHERTYPE_IPV4),
            DLT_LINUX_SLL,
        )?;
        parse_packet(&plain)?;

        let body = pppoe_body(&wrap_in_eth(&deep, ETHERTYPE_IPV4), &[0x00, 0x21]);
        let via_pppoe = make_packet(linux_sll(&body, ARPHRD_ETHER, 0x8864), DLT_LINUX_SLL)?;
        let err = parse_packet(&via_pppoe)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(
            matches!(err, CaptureError::EncapTooDeep { limit: 5, .. }),
            "PPPoE must cost a layer inside a cooked frame too, got {err:?}"
        );
        Ok(())
    }

    // ── Bare-IP link types (DLT_IPV4 / DLT_IPV6) ──────────────────────

    /// DLT_IPV4 (228) and DLT_IPV6 (229) carry a bare IP datagram, and both
    /// the full parse and the shard peek read it.
    #[test]
    fn bare_ip_link_types_parse_and_peek() -> Result<(), TestError> {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);
        let pkt = make_packet(base[14..].to_vec(), DLT_IPV4)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));

        let a6: Ipv6Addr = "2001:db8::1".parse()?;
        let b6: Ipv6Addr = "2001:db8::2".parse()?;
        let base6 = build_eth_ipv6_udp(a6.octets(), b6.octets(), 5060, 5062, payload);
        let pkt6 = make_packet(base6[14..].to_vec(), DLT_IPV6)?;
        let parsed6 = parse_packet(&pkt6)?;
        assert_eq!(
            (parsed6.src_addr, parsed6.dst_addr),
            (IpAddr::V6(a6), IpAddr::V6(b6))
        );
        assert_eq!(parsed6.payload[..], payload[..]);
        assert_eq!(
            peek_host_pair(&pkt6),
            Some((IpAddr::V6(a6), IpAddr::V6(b6)))
        );
        Ok(())
    }

    /// Each bare-IP link type refuses the version it does not declare.
    ///
    /// libpcap: LINKTYPE_IPV4 "should only be used for traffic that consists
    /// solely of IPv4 packets, and in which IPv6 packets should be considered
    /// errors", and LINKTYPE_IPV6 says the same with the versions swapped.
    /// DLT_RAW (12) is the mixed framing and keeps taking both.
    #[test]
    fn bare_ip_link_types_refuse_the_version_they_do_not_declare() -> Result<(), TestError> {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let v4 = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            payload,
        )[14..]
            .to_vec();
        let a6: Ipv6Addr = "2001:db8::1".parse()?;
        let b6: Ipv6Addr = "2001:db8::2".parse()?;
        let v6 = build_eth_ipv6_udp(a6.octets(), b6.octets(), 5060, 5062, payload)[14..].to_vec();

        for (data, link_type) in [(&v6, DLT_IPV4), (&v4, DLT_IPV6)] {
            let pkt = make_packet(data.clone(), link_type)?;
            assert!(
                parse_packet(&pkt).is_err(),
                "link type {link_type} declares one IP version and must refuse the other"
            );
            assert_eq!(peek_host_pair(&pkt), None, "link type {link_type}");
        }

        // DLT_RAW takes either, unchanged.
        for data in [&v4, &v6] {
            let pkt = make_packet(data.clone(), DLT_RAW)?;
            assert_eq!(parse_packet(&pkt)?.src_port, 5060);
        }

        // An empty frame is short, not mis-versioned.
        for link_type in [DLT_IPV4, DLT_IPV6] {
            let pkt = make_packet(Vec::new(), link_type)?;
            assert!(parse_packet(&pkt).is_err());
            assert_eq!(peek_host_pair(&pkt), None);
        }
        Ok(())
    }

    // ── PPP link types (DLT_PPP / DLT_PPP_SERIAL / DLT_PPP_ETHER) ─────

    /// DLT_PPP_ETHER (51) frames begin at the PPPoE header itself.
    ///
    /// libpcap: "Packets are PPPoE session packets, containing the Ethernet
    /// payload without an Ethernet header or CRC, as per section 4 of
    /// RFC 2516" — so it is the PPPoE decapsulator sipnab already owns,
    /// pointed at offset 0.
    #[test]
    fn ppp_ether_frames_start_at_the_pppoe_header() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let base = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload);

        let pkt = make_packet(pppoe_body(&base, &[0x00, 0x21]), DLT_PPP_ETHER)?;
        let parsed = parse_packet(&pkt)?;
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (IpAddr::V4(a), IpAddr::V4(b))
        );
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.payload[..], payload[..]);
        assert_eq!(peek_host_pair(&pkt), Some((IpAddr::V4(a), IpAddr::V4(b))));

        // A Discovery-stage frame is not session data here either.
        let discovery = wrap_in_pppoe(&base, 0x8863, 0x11, 0x09, &[0x00, 0x21])[14..].to_vec();
        let pkt = make_packet(discovery, DLT_PPP_ETHER)?;
        assert!(parse_packet(&pkt).is_err());
        assert_eq!(peek_host_pair(&pkt), None);
        Ok(())
    }

    /// DLT_PPP (9) takes the HDLC address/control octets or their absence;
    /// DLT_PPP_SERIAL (50) requires them.
    ///
    /// libpcap on LINKTYPE_PPP: "If the first 2 octets are 0xff and 0x03, it's
    /// PPP in HDLC-like framing … otherwise it's PPP without framing, and the
    /// packet begins with the PPP header." On LINKTYPE_PPP_HDLC: the frames
    /// "include the address and control fields as specified by Section 3.1 of
    /// RFC1662".
    #[test]
    fn ppp_link_types_handle_the_hdlc_address_and_control_octets() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 10);
        let b = Ipv4Addr::new(198, 51, 100, 20);
        let want = Some((IpAddr::V4(a), IpAddr::V4(b)));
        let payload = b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n";
        let ip = build_eth_ipv4_udp(a.octets(), b.octets(), 5060, 5062, payload)[14..].to_vec();

        // PPP Protocol 0x0021 = IPv4, with and without `ff 03` in front.
        let mut framed = vec![0xFF, 0x03, 0x00, 0x21];
        framed.extend_from_slice(&ip);
        let mut bare = vec![0x00, 0x21];
        bare.extend_from_slice(&ip);

        for (frame, link_type) in [
            (&framed, DLT_PPP),
            (&bare, DLT_PPP),
            (&framed, DLT_PPP_SERIAL),
        ] {
            let pkt = make_packet(frame.clone(), link_type)?;
            let parsed = parse_packet(&pkt)
                .map_err(|e| format!("link type {link_type} frame should parse: {e}"))?;
            assert_eq!(
                (parsed.src_addr, parsed.dst_addr),
                (IpAddr::V4(a), IpAddr::V4(b))
            );
            assert_eq!(parsed.src_port, 5060);
            assert_eq!(parsed.payload[..], payload[..]);
            assert_eq!(peek_host_pair(&pkt), want, "link type {link_type}");
        }

        // DLT_PPP_SERIAL without the address and control fields is not a
        // frame of that link type, and is refused rather than guessed at.
        let pkt = make_packet(bare.clone(), DLT_PPP_SERIAL)?;
        assert!(parse_packet(&pkt).is_err());
        assert_eq!(peek_host_pair(&pkt), None);
        Ok(())
    }

    /// A PPP frame carrying something that is not IP is never read as IP.
    ///
    /// LCP (0xC021), IPCP (0x8021), CHAP (0xC223) and Compressed Datagram
    /// (0x00FD) are all real PPP traffic on a live link, and each would slice
    /// as a plausible IPv4 header if the protocol field were not checked.
    #[test]
    fn ppp_link_types_reject_non_ip_protocols() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let ip = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n",
        )[14..]
            .to_vec();

        for proto in [[0xC0u8, 0x21], [0x80, 0x21], [0xC2, 0x23], [0x00, 0xFD]] {
            let mut frame = vec![0xFF, 0x03];
            frame.extend_from_slice(&proto);
            frame.extend_from_slice(&ip);
            for link_type in [DLT_PPP, DLT_PPP_SERIAL] {
                let pkt = make_packet(frame.clone(), link_type)?;
                assert!(
                    parse_packet(&pkt).is_err(),
                    "PPP protocol {proto:02X?} on link type {link_type} is not IP"
                );
                assert_eq!(peek_host_pair(&pkt), None, "PPP protocol {proto:02X?}");
            }
        }
        Ok(())
    }

    /// Every truncation point in a PPP-framed frame yields an error or
    /// `None`, never a panic.
    #[test]
    fn ppp_link_type_truncated_frames_yield_none_not_panic() -> Result<(), TestError> {
        use std::net::Ipv4Addr;
        let base = build_eth_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 10).octets(),
            Ipv4Addr::new(198, 51, 100, 20).octets(),
            5060,
            5062,
            b"INVITE sip:echo@example.com SIP/2.0\r\n\r\n",
        );
        let mut framed = vec![0xFF, 0x03, 0x00, 0x21];
        framed.extend_from_slice(&base[14..]);
        let pppoe = pppoe_body(&base, &[0x00, 0x21]);

        // `ip_off`: 2 HDLC octets + 2 PPP Protocol octets for the PPP link
        // types, and the 6-byte PPPoE header + 2-byte Protocol field for
        // DLT_PPP_ETHER. Below `ip_off + 20` the IPv4 destination address is
        // not in the frame, so a host pair from the peek is a fabrication.
        for (frame, link_type, ip_off) in [
            (&framed, DLT_PPP, 4),
            (&framed, DLT_PPP_SERIAL, 4),
            (&pppoe, DLT_PPP_ETHER, 8),
        ] {
            for cut in 0..(ip_off + 20) {
                let pkt = make_packet(frame[..cut].to_vec(), link_type)?;
                assert!(
                    parse_packet(&pkt).is_err(),
                    "link type {link_type} truncated to {cut} bytes must not parse"
                );
                assert_eq!(
                    peek_host_pair(&pkt),
                    None,
                    "link type {link_type} truncated to {cut} bytes must peek None"
                );
            }
            let whole = make_packet(frame.to_vec(), link_type)?;
            assert_eq!(parse_packet(&whole)?.src_port, 5060);
        }
        Ok(())
    }
}

/// What one ICMP error says about one SIP request that went unanswered.
///
/// The two addresses are the point of the type. `unreachable_addr` is the
/// quoted datagram's destination — the endpoint that did not answer, and the
/// address a finding should name. `reported_by` is the ICMP message's own
/// source — the router or host that noticed, which is frequently a different
/// device and is not itself faulty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpEvidence {
    /// Capture time of the ICMP error.
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// The endpoint that did not answer: the quoted datagram's destination.
    pub unreachable_addr: std::net::IpAddr,
    /// The port that was not listening, when the quote reached the transport
    /// header. `None` for a quote truncated before it.
    pub unreachable_port: Option<u16>,
    /// Who reported the failure: the ICMP message's source. A router on the
    /// path, not necessarily `unreachable_addr`.
    pub reported_by: std::net::IpAddr,
    /// Raw ICMP type byte.
    pub icmp_type: u8,
    /// Raw ICMP code byte.
    pub icmp_code: u8,
    /// The network's own words for this type/code, e.g. `port unreachable`.
    pub description: &'static str,
    /// `Call-ID` recovered from the quoted prefix. `None` when the quote
    /// stopped before that header, which makes the evidence unattributable —
    /// counted, never silently dropped.
    pub call_id: Option<String>,
    /// Method of the quoted request, when its start line was quoted.
    pub method: Option<String>,
    /// `CSeq` header of the quoted request, verbatim, when quoted.
    pub cseq: Option<String>,
    /// Whether the quote is known to be shorter than the datagram it quotes.
    pub truncated: bool,
    /// Bytes of the original SIP message the quote actually carried.
    pub quoted_bytes: usize,
}

/// Every ICMP error recorded against one dialog.
///
/// `errors` is exact; `samples` is capped. Two fields rather than one `Vec`
/// because a corpus run showed the difference mattering: 720 of 3,232 real
/// errors fell past the per-dialog sample cap, and a finding that counted the
/// retained samples would have reported "8 times" for a peer that failed
/// thirty. The count is what a reader acts on; the samples are what shows
/// them one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DialogIcmpEvidence {
    /// How many ICMP errors quoted this dialog's requests. Exact, whatever the
    /// retention cap.
    pub errors: u64,
    /// Retained errors, oldest first, capped by `pipeline::MAX_ICMP_PER_CALL_ID`
    /// (not linkable from here: the cap lives with the store, this is the type
    /// the store hands back, and wasm builds this without building that).
    pub samples: Vec<IcmpEvidence>,
}
