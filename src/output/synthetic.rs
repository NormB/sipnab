// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Synthetic packet construction for exporting parsed SIP messages
//! back to pcap files.
//!
//! Lives in the output layer (not the TUI) so packet reconstruction is
//! reusable by any export path and the TUI stays a pure presentation
//! layer over the capture/output APIs.

use std::net::{IpAddr, Ipv6Addr};

/// The section comment every export of [`build_synthetic_packet`] frames
/// carries: the frames were rebuilt, what that means, and what is missing.
///
/// # Why one function
///
/// Two surfaces write these frames to a file that leaves the box — MCP's
/// `export_capture` and the TUI's save dialog — and #106 gave only the first
/// one a note. The person who opens the file in Wireshark is the same person
/// either way, and has no other way to learn that the MAC addresses, IP ids
/// and checksums were invented. One paragraph, parameterized by the surface
/// that asked, so a correction to one export cannot leave the other stating
/// the old claim.
///
/// # Arguments
///
/// * `via` — the surface that produced the file, as a noun phrase that
///   follows "via" (`"the MCP export_capture tool"`, `"the TUI save dialog"`).
/// * `messages` — how many SIP messages the file holds.
///
/// # Returns
///
/// The comment text, for `PcapWriter::with_provenance`.
#[must_use]
pub fn rebuilt_frames_note(via: &str, messages: usize) -> String {
    format!(
        "Produced by sipnab {} via {via}.\n\
         \n\
         THE FRAMES IN THIS FILE WERE REBUILT, NOT COPIED. sipnab retains \
         parsed SIP messages rather than captured frames, so each packet here \
         is a synthetic Ethernet/IP/UDP frame constructed around one \
         message's bytes. The SIP layer is byte-faithful; the link, IP and \
         transport headers are reconstructed from the addresses and ports \
         sipnab recorded, and MAC addresses, IP identification, checksums, \
         fragmentation and TCP state are not what was on the wire.\n\
         \n\
         Non-SIP traffic present in the original capture — RTP, RTCP, DNS, \
         ICMP — is NOT in this file. Do not read packet counts here as \
         capture-level counts.\n\
         \n\
         {messages} message(s) written.",
        env!("CARGO_PKG_VERSION"),
    )
}

/// Build a synthetic Ethernet + IP + UDP packet from a SIP message's own bytes.
///
/// The link-layer type is DLT_EN10MB (1). IP addresses and ports come from
/// the SipMessage metadata: IPv4 when both addresses are, IPv6 otherwise, an
/// IPv4 address among them as its IPv4-mapped form.
///
/// # Arguments
///
/// * `msg` — Source message; its bytes to the end of its body become the UDP
///   payload, and its addresses/ports/timestamp fill the headers.
///
/// # Returns
///
/// A `Packet` with zeroed MACs and TTL 64. Over IPv4 it has the DF flag and
/// zero IP/UDP checksums (readers skip verification); over IPv6, which allows
/// no zero UDP checksum, that checksum is right. A payload longer than one
/// datagram can carry is cut to what fits. Pure — nothing is written to disk
/// here.
pub fn build_synthetic_packet(msg: &crate::sip::SipMessage) -> crate::capture::Packet {
    // Truncate an oversized SIP payload to what fits so the IP/UDP length
    // fields match the bytes actually appended — a saturated length with the
    // full payload appended leaves the header and content disagreeing, and a
    // reader would misframe the packet.
    let (ip_header, ports_only) = match (msg.src_addr, msg.dst_addr) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => (Ok((src, dst)), 28),
        (src, dst) => (Err((as_v6(src), as_v6(dst))), 8),
    };
    let room = u16::MAX as usize - ports_only;
    let own = msg.own_bytes();
    let payload = own.get(..room).unwrap_or(own);
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(14 + 40 + udp_len as usize);

    // Ethernet header (14 bytes), both MACs zero.
    pkt.extend_from_slice(&[0x00; 12]);
    match ip_header {
        Ok((src, dst)) => {
            pkt.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4
            // IPv4 header (20 bytes, no options)
            pkt.push(0x45); // version=4, IHL=5
            pkt.push(0x00); // DSCP/ECN
            pkt.extend_from_slice(&(20 + udp_len).to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x00]); // identification
            pkt.extend_from_slice(&[0x40, 0x00]); // flags=DF, fragment offset=0
            pkt.push(64); // TTL
            pkt.push(17); // protocol: UDP
            pkt.extend_from_slice(&[0x00, 0x00]); // checksum (skip)
            pkt.extend_from_slice(&src.octets());
            pkt.extend_from_slice(&dst.octets());
        }
        Err((src, dst)) => {
            pkt.extend_from_slice(&[0x86, 0xdd]); // EtherType: IPv6
            // IPv6 header (40 bytes)
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version=6
            pkt.extend_from_slice(&udp_len.to_be_bytes());
            pkt.push(17); // next header: UDP
            pkt.push(64); // hop limit
            pkt.extend_from_slice(&src.octets());
            pkt.extend_from_slice(&dst.octets());
        }
    }

    // UDP header (8 bytes)
    let udp_at = pkt.len();
    pkt.extend_from_slice(&msg.src_port.to_be_bytes());
    pkt.extend_from_slice(&msg.dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // checksum
    pkt.extend_from_slice(payload);
    if let Err((src, dst)) = ip_header {
        let sum = udp_checksum_v6(src, dst, &pkt[udp_at..]);
        pkt[udp_at + 6..udp_at + 8].copy_from_slice(&sum.to_be_bytes());
    }

    let len = pkt.len();
    crate::capture::Packet::new(msg.timestamp, pkt, len, len, None, 1) // DLT_EN10MB
}

/// `addr` as an IPv6 address, an IPv4 one in its IPv4-mapped form.
fn as_v6(addr: IpAddr) -> Ipv6Addr {
    match addr {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// The UDP checksum of `datagram`, whose own checksum field is zero, between
/// two IPv6 addresses ([RFC 8200 section 8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1)).
fn udp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, datagram: &[u8]) -> u16 {
    let words = |bytes: &[u8]| -> u64 {
        bytes
            .chunks(2)
            .map(|w| u64::from(w[0]) << 8 | w.get(1).map_or(0, |b| u64::from(*b)))
            .sum()
    };
    // The pseudo-header: both addresses, the length and the protocol.
    let mut sum = words(&src.octets()) + words(&dst.octets()) + words(datagram);
    sum += datagram.len() as u64 + 17;
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    match !(sum as u16) {
        // Zero means "no checksum", so a sum of zero is sent as all ones.
        0 => 0xffff,
        sum => sum,
    }
}

/// Test for u16 saturation on oversized payloads.
#[cfg(test)]
mod tests {
    use super::*;

    /// A 70 kB payload saturates the IP total-length field at `u16::MAX`
    /// instead of panicking.
    #[test]
    fn build_synthetic_packet_large_payload_no_panic() {
        // Verify that a SIP message with a raw payload exceeding 65535 bytes
        // does not panic due to u16 overflow in UDP/IP length fields.
        // The fix uses u16 saturation (unwrap_or(u16::MAX) / saturating_add).
        use crate::capture::parse::TransportProto;
        use crate::sip::SipMessage;
        use chrono::Utc;
        use std::net::{IpAddr, Ipv4Addr};

        let large_body = vec![b'X'; 70_000]; // > u16::MAX (65535)
        let msg = SipMessage {
            frame: None,
            raw: large_body.into(),
            is_request: true,
            method: Some(crate::sip::SipMethod::Invite),
            status_code: None,
            reason: None,
            request_uri: Some("sip:test@example.com".to_string()),
            headers: Default::default(),
            body: Default::default(),
            parse_error: false,
            timestamp: Utc::now(),
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
            dscp: None,
            input_origin: None,
            is_retransmission: false,
            also_seen_by: 0,
            cache: Default::default(),
        };

        // This must not panic — the u16 fields saturate instead of overflowing.
        let pkt = build_synthetic_packet(&msg);

        // Sanity: packet should contain the Ethernet + IP + UDP headers plus payload
        assert!(pkt.data.len() > 42, "packet must contain headers + payload");
        // IP total length field (bytes 16-17 of the packet, offset 14+2 into Ethernet)
        let ip_total = u16::from_be_bytes([pkt.data[16], pkt.data[17]]);
        // With saturation, udp_len = u16::MAX and ip_total_len = 20.saturating_add(u16::MAX) = u16::MAX
        assert_eq!(
            ip_total,
            u16::MAX,
            "IP total length should saturate to u16::MAX"
        );
        // The IP total-length field must match the actual IP-layer bytes: an
        // oversized payload is truncated to fit, not appended past the
        // saturated length (which would leave the header and content
        // disagreeing and a reader misframing the packet).
        assert_eq!(
            pkt.data.len() - 14,
            ip_total as usize,
            "IP total length must equal the actual IP packet size"
        );
    }

    /// An IPv6 call keeps its addresses: both used to become `0.0.0.0`, so a
    /// saved IPv6 call read back as traffic from nowhere to nowhere.
    #[test]
    fn a_rebuilt_ipv6_message_keeps_its_addresses_and_carries_a_right_checksum()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw = b"OPTIONS sip:b@example.com SIP/2.0\r\nCall-ID: v6@example.com\r\n\r\n";
        for (src, dst) in [
            ("2001:db8::1", "2001:db8::2"),
            ("::ffff:192.0.2.1", "2001:db8::2"),
        ] {
            let msg = crate::sip::parser::parse_sip_bytes(
                &bytes::Bytes::from_static(raw),
                chrono::Utc::now(),
                src.parse()?,
                dst.parse()?,
                5060,
                5070,
                crate::capture::parse::TransportProto::Udp,
            )?;
            let pkt = build_synthetic_packet(&msg);
            let back = crate::capture::parse::parse_packet(&pkt)?;
            assert_eq!(back.src_addr, src.parse::<IpAddr>()?, "source address");
            assert_eq!(back.dst_addr, dst.parse::<IpAddr>()?, "destination");
            assert_eq!((back.src_port, back.dst_port), (5060, 5070), "ports");
            assert_eq!(&back.payload[..], &raw[..], "the message, byte for byte");
            // Summed with its own checksum in place, a right datagram gives
            // zero, which `udp_checksum_v6` reports as all ones.
            let (src, dst) = (as_v6(src.parse()?), as_v6(dst.parse()?));
            let sum = udp_checksum_v6(src, dst, &pkt.data[14 + 40..]);
            assert_eq!(sum, 0xffff, "the datagram with its own checksum");
        }
        Ok(())
    }
}
