// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A call's RTP streams for the one-stream export tests of every surface:
//! the CLI's core, REST and MCP read the same store this builds.
//!
//! Each stream carries a constant payload byte, so a decoded G.711 stream is
//! one sample value repeated, and a file that holds another stream's audio
//! shows a second value. Addresses are RFC 5737 documentation addresses; the
//! Call-ID is under example.com.

use crate::capture::parse::{InputOrigin, ParsedPacket, TransportProto};
use crate::rtp::stream::StreamKey;
use crate::rtp::stream_store::StreamStore;
use chrono::{DateTime, TimeDelta};
use std::net::SocketAddr;

/// Any error a fixture can return; `?` converts into it.
pub(crate) type FixtureError = Box<dyn std::error::Error>;

/// The Call-ID every fixture call uses.
pub(crate) const CALL: &str = "one-stream@example.com";

/// G.711 mu-law payload type.
pub(crate) const PCMU: u8 = 0;
/// G.711 A-law payload type.
pub(crate) const PCMA: u8 = 8;
/// GSM payload type: a codec sipnab does not decode.
pub(crate) const GSM: u8 = 3;

/// One RTP stream of the fixture call.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Leg {
    /// Sender socket.
    pub(crate) src: SocketAddr,
    /// Receiver socket.
    pub(crate) dst: SocketAddr,
    /// SSRC.
    pub(crate) ssrc: u32,
    /// RTP payload type.
    pub(crate) pt: u8,
    /// The byte every payload is filled with.
    pub(crate) byte: u8,
}

impl Leg {
    /// The key of this leg's stream.
    pub(crate) fn key(&self) -> StreamKey {
        StreamKey {
            ssrc: self.ssrc,
            src: self.src,
            dst: self.dst,
            session: 0,
        }
    }
}

/// A socket from its text.
///
/// # Errors
///
/// When `text` is not a socket address.
pub(crate) fn sock(text: &str) -> Result<SocketAddr, FixtureError> {
    Ok(text.parse()?)
}

/// A PCMU leg.
///
/// # Errors
///
/// When a socket text does not parse.
pub(crate) fn leg(ssrc: u32, src: &str, dst: &str, byte: u8) -> Result<Leg, FixtureError> {
    Ok(Leg {
        src: sock(src)?,
        dst: sock(dst)?,
        ssrc,
        pt: PCMU,
        byte,
    })
}

/// The four legs of the fixture call: the caller's stream A (SSRC 0xA001),
/// the answer B (0xB002), a second sender that reuses SSRC 0xA001 from
/// another socket (A-law), and a GSM stream (0xC003) nothing decodes.
///
/// # Errors
///
/// When a socket text does not parse.
pub(crate) fn legs() -> Result<[Leg; 4], FixtureError> {
    Ok([
        leg(0xA001, "192.0.2.10:40000", "198.51.100.20:50000", 0x11)?,
        leg(0xB002, "198.51.100.20:50000", "192.0.2.10:40000", 0x22)?,
        Leg {
            pt: PCMA,
            ..leg(0xA001, "203.0.113.30:40002", "198.51.100.20:50002", 0x33)?
        },
        Leg {
            pt: GSM,
            ..leg(0xC003, "203.0.113.40:40004", "198.51.100.20:50004", 0x44)?
        },
    ])
}

/// Feed ten packets of `l`, 20 ms apart, through `store`, as a capture does.
///
/// # Errors
///
/// When the RTP header does not parse, or the timestamp is out of range.
pub(crate) fn feed(store: &mut StreamStore, l: &Leg) -> Result<(), FixtureError> {
    let start = DateTime::from_timestamp(1_764_590_400, 0).ok_or("a valid timestamp")?;
    for i in 0..10u16 {
        let seq = 1000u16.wrapping_add(i);
        let ts = u32::from(i) * 160;
        let mut data = vec![0x80, l.pt & 0x7F];
        data.extend_from_slice(&seq.to_be_bytes());
        data.extend_from_slice(&ts.to_be_bytes());
        data.extend_from_slice(&l.ssrc.to_be_bytes());
        data.extend_from_slice(&[l.byte; 160]);
        let rtp = crate::rtp::parser::parse_rtp_header(&data)
            .map_err(|e| format!("rtp header: {e:?}"))?;
        let at = start + TimeDelta::milliseconds(i64::from(i) * 20);
        let parsed = ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: at,
            src_addr: l.src.ip(),
            dst_addr: l.dst.ip(),
            src_port: l.src.port(),
            dst_port: l.dst.port(),
            transport: TransportProto::Udp,
            payload: bytes::Bytes::from(data),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: InputOrigin::Wire,
            hep: None,
        };
        store.process_rtp(&parsed, &rtp, at);
    }
    Ok(())
}

/// Fill `store` with `legs`, each linked to [`CALL`], payload retained when
/// `retain`.
///
/// # Errors
///
/// As [`feed`].
pub(crate) fn fill(
    store: &mut StreamStore,
    legs: &[Leg],
    retain: bool,
) -> Result<(), FixtureError> {
    store.set_audio_capture(retain);
    for l in legs {
        feed(store, l)?;
        store.link_to_dialog(l.dst.ip(), l.dst.port(), CALL);
        store.link_to_dialog(l.src.ip(), l.src.port(), CALL);
    }
    Ok(())
}

/// A store holding the fixture call's four legs, payload retained when
/// `retain`.
///
/// # Errors
///
/// As [`feed`].
pub(crate) fn store(retain: bool) -> Result<StreamStore, FixtureError> {
    let mut store = StreamStore::new(64);
    fill(&mut store, &legs()?, retain)?;
    Ok(store)
}

/// A dialog store holding the INVITE of `call_id`.
///
/// # Errors
///
/// When the INVITE does not parse.
pub(crate) fn dialogs_with(
    call_id: &str,
) -> Result<crate::sip::dialog_store::DialogStore, FixtureError> {
    let raw = crate::test_utils::build_sip_message(
        "INVITE sip:bob@example.com SIP/2.0",
        &[
            "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKone",
            "From: <sip:alice@example.com>;tag=a1",
            "To: <sip:bob@example.com>",
            &format!("Call-ID: {call_id}"),
            "CSeq: 1 INVITE",
            "Content-Length: 0",
        ],
        b"",
    );
    let at = DateTime::from_timestamp(1_764_590_399, 0).ok_or("a valid timestamp")?;
    let msg = crate::sip::parser::parse_sip(
        &raw,
        at,
        sock("192.0.2.10:5060")?.ip(),
        sock("198.51.100.20:5060")?.ip(),
        5060,
        5060,
        TransportProto::Udp,
    )
    .map_err(|e| format!("parse: {e:?}"))?;
    let mut ds = crate::sip::dialog_store::DialogStore::new(16, false);
    ds.process_message(msg);
    Ok(ds)
}

/// The distinct sample values of a 16-bit PCM WAV.
///
/// # Errors
///
/// When `wav` is not a 16-bit PCM WAV.
pub(crate) fn values(wav: &[u8]) -> Result<std::collections::BTreeSet<i16>, FixtureError> {
    Ok(crate::rtp::wav::pcm_samples(wav)
        .ok_or("a 16-bit PCM WAV")?
        .into_iter()
        .collect())
}

/// The channel count in a WAV's `fmt ` chunk.
///
/// # Errors
///
/// When `wav` holds no well-formed `fmt ` chunk.
pub(crate) fn channels(wav: &[u8]) -> Result<u16, FixtureError> {
    let mut at = 12;
    while let Some(head) = wav.get(at..at + 8) {
        let size = usize::try_from(u32::from_le_bytes(head[4..8].try_into()?))?;
        if &head[..4] == b"fmt " {
            let b: [u8; 2] = wav.get(at + 10..at + 12).ok_or("a fmt body")?.try_into()?;
            return Ok(u16::from_le_bytes(b));
        }
        at += 8 + size + (size & 1);
    }
    Err("no fmt chunk".into())
}

/// The one sample a G.711 payload byte decodes to.
#[must_use]
pub(crate) fn g711(pt: u8, byte: u8) -> i16 {
    if pt == PCMA {
        crate::rtp::g711::alaw_to_pcm(byte)
    } else {
        crate::rtp::g711::ulaw_to_pcm(byte)
    }
}
