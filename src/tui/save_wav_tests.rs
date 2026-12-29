// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which RTP streams a TUI WAV save carries (issue #969).
//!
//! The RTP Streams list and the Stream Detail view save the ONE stream the
//! operator selected, by its stream key (SSRC, source and destination
//! socket, session). The call list and the call flow save the whole call.
//! A call can hold any number of streams: a conference starts with more than
//! two, and a re-INVITE, an SSRC change or a transfer adds more later, so
//! these tests build calls of one to six streams, one of which starts
//! partway through.
//!
//! Each stream carries a constant G.711 byte, so its decoded audio is one
//! sample value repeated, and a file holding any other stream's audio shows
//! a second value. Codecs whose decoded samples are not constant (G.722) are
//! checked byte for byte against the decode of the selected stream alone.
//!
//! Addresses are RFC 5737 documentation addresses; the Call-ID is under
//! example.com.

use super::{StreamScope, save_to_wav_path, stream_export_scope};
use crate::capture::parse::{InputOrigin, ParsedPacket, TransportProto};
use crate::rtp::stream::StreamKey;
use crate::sip::parser::parse_sip;
use crate::tui::{App, SaveFormat, View};
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use crossterm::event::KeyCode;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Any error a test can return; `?` converts into it.
pub(super) type TestError = Box<dyn std::error::Error>;

/// The Call-ID every fixture call uses.
pub(super) const CALL: &str = "conf-969@example.com";

/// G.711 mu-law payload type.
pub(super) const PCMU: u8 = 0;
/// G.711 A-law payload type.
pub(super) const PCMA: u8 = 8;
/// G.722 payload type.
pub(super) const G722: u8 = 9;
/// GSM payload type: a codec sipnab does not decode.
pub(super) const GSM: u8 = 3;

/// One RTP stream of a fixture call.
#[derive(Clone, Copy)]
pub(super) struct Leg {
    /// Sender socket.
    pub(super) src: SocketAddr,
    /// Receiver socket.
    pub(super) dst: SocketAddr,
    /// SSRC.
    pub(super) ssrc: u32,
    /// RTP payload type.
    pub(super) pt: u8,
    /// The byte every payload is filled with.
    pub(super) byte: u8,
    /// Packets sent, 20 ms apart.
    pub(super) packets: u16,
    /// Milliseconds after the call's start at which the first packet arrives.
    pub(super) start_ms: i64,
}

/// A socket on an RFC 5737 documentation address.
pub(super) fn sock(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
}

/// The n-th party's media socket, spread over the three RFC 5737 ranges.
pub(super) fn party(n: u8) -> SocketAddr {
    match n % 3 {
        0 => sock(192, 0, 2, 10 + n, 40000 + u16::from(n) * 2),
        1 => sock(198, 51, 100, 10 + n, 40000 + u16::from(n) * 2),
        _ => sock(203, 0, 113, 10 + n, 40000 + u16::from(n) * 2),
    }
}

/// The conference bridge's media socket for party `n`.
pub(super) fn bridge(n: u8) -> SocketAddr {
    sock(198, 51, 100, 200, 50000 + u16::from(n) * 2)
}

/// A PCMU stream from party `n` to the bridge, filled with `byte`.
pub(super) fn leg(n: u8, byte: u8) -> Leg {
    Leg {
        src: party(n),
        dst: bridge(n),
        ssrc: 0x0000_A000 + u32::from(n),
        pt: PCMU,
        byte,
        packets: 10,
        start_ms: 0,
    }
}

/// The bridge's stream back to party `n` (the other direction of leg `n`).
pub(super) fn back(n: u8, byte: u8) -> Leg {
    Leg {
        src: bridge(n),
        dst: party(n),
        ssrc: 0x0000_B000 + u32::from(n),
        ..leg(n, byte)
    }
}

/// The fixed start of every fixture call.
pub(super) fn t0() -> Result<DateTime<Utc>, TestError> {
    Ok(Utc
        .with_ymd_and_hms(2026, 12, 1, 12, 0, 0)
        .single()
        .ok_or("valid fixture timestamp")?)
}

/// A SIP message of the fixture call, sent from 192.0.2.1 to 198.51.100.1.
fn sip(first: &str, to_tag: &str, ts: DateTime<Utc>) -> Result<crate::sip::SipMessage, TestError> {
    let raw = format!(
        "{first}\r\nFrom: <sip:alice@example.com>;tag=f1\r\n\
         To: <sip:conf@example.com>{to_tag}\r\nCall-ID: {CALL}\r\n\
         CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    );
    Ok(parse_sip(
        raw.as_bytes(),
        ts,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        5060,
        5060,
        TransportProto::Udp,
    )
    .map_err(|e| format!("parse SIP: {e:?}"))?)
}

/// An app holding the fixture call (when `dialog`) with audio retention on.
pub(super) fn empty_app(dialog: bool) -> Result<App, TestError> {
    let start = t0()?;
    let app = if dialog {
        App::with_processed_messages(vec![
            sip("INVITE sip:conf@example.com SIP/2.0", "", start)?,
            sip("SIP/2.0 200 OK", ";tag=t2", start + TimeDelta::seconds(1))?,
        ])
    } else {
        App::new_test()
    };
    app.stream_store.write().set_audio_capture(true);
    Ok(app)
}

/// Feed `l`'s packets through the stream store, as a capture does.
pub(super) fn feed(app: &App, l: &Leg) -> Result<(), TestError> {
    let start = t0()?;
    for i in 0..l.packets {
        let seq = 1000u16.wrapping_add(i);
        let ts = u32::from(i) * 160;
        let mut data = vec![0x80, l.pt & 0x7F];
        data.extend_from_slice(&seq.to_be_bytes());
        data.extend_from_slice(&ts.to_be_bytes());
        data.extend_from_slice(&l.ssrc.to_be_bytes());
        data.extend_from_slice(&[l.byte; 160]);
        let rtp = crate::rtp::parser::parse_rtp_header(&data)
            .map_err(|e| format!("rtp header: {e:?}"))?;
        let at = start + TimeDelta::milliseconds(l.start_ms + i64::from(i) * 20);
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
        app.stream_store.write().process_rtp(&parsed, &rtp, at);
    }
    Ok(())
}

/// Link `l`'s stream to the fixture call.
pub(super) fn link(app: &App, l: &Leg) {
    let mut store = app.stream_store.write();
    store.link_to_dialog(l.dst.ip(), l.dst.port(), CALL);
    store.link_to_dialog(l.src.ip(), l.src.port(), CALL);
}

/// An app holding the fixture call and `legs`, each linked to it, with the
/// caches synced as a tick does.
pub(super) fn call_app(legs: &[Leg]) -> Result<App, TestError> {
    let mut app = empty_app(true)?;
    for l in legs {
        feed(&app, l)?;
        link(&app, l);
    }
    app.sync_caches();
    Ok(app)
}

/// The key of `l`'s stream.
pub(super) fn key_of(l: &Leg) -> StreamKey {
    StreamKey {
        ssrc: l.ssrc,
        src: l.src,
        dst: l.dst,
        session: 0,
    }
}

/// Show the RTP Streams list and highlight `key`'s row.
pub(super) fn select_in_list(app: &mut App, key: &StreamKey) -> Result<(), TestError> {
    app.current_view = View::StreamList;
    app.sync_caches();
    let row = app
        .stream_displayed
        .keys
        .iter()
        .position(|k| k == key)
        .ok_or_else(|| format!("stream {key:?} is not listed"))?;
    app.stream_list.move_to_top();
    for _ in 0..row {
        app.stream_list.move_down(app.stream_displayed.keys.len());
    }
    assert_eq!(
        crate::tui::controllers::get_selected_stream_key(app).as_ref(),
        Some(key),
        "the highlighted row must be the stream asked for"
    );
    Ok(())
}

/// A WAV save's status message and the file it wrote, if any.
struct Saved {
    /// The status line.
    msg: String,
    /// The file's bytes, `None` when no file was written.
    wav: Option<Vec<u8>>,
}

/// Save a WAV from `app`'s current view into a fresh temp directory.
fn save(app: &App) -> Result<Saved, TestError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("out.wav");
    let msg = save_to_wav_path(app, path.to_str().ok_or("utf-8 temp path")?);
    let wav = std::fs::read(&path).ok();
    Ok(Saved { msg, wav })
}

/// Save and require a file.
fn save_file(app: &App) -> Result<(String, Vec<u8>), TestError> {
    let s = save(app)?;
    let wav = s
        .wav
        .ok_or_else(|| format!("no WAV written; status: {}", s.msg))?;
    Ok((s.msg, wav))
}

/// The `fmt ` chunk's channel count and sample rate.
fn format_of(wav: &[u8]) -> Result<(u16, u32), TestError> {
    let mut at = 12;
    while at + 8 <= wav.len() {
        let size = u32::from_le_bytes(wav[at + 4..at + 8].try_into()?) as usize;
        if &wav[at..at + 4] == b"fmt " {
            let body = &wav[at + 8..at + 8 + size];
            let channels = u16::from_le_bytes(body[2..4].try_into()?);
            let rate = u32::from_le_bytes(body[4..8].try_into()?);
            return Ok((channels, rate));
        }
        at += 8 + size + (size & 1);
    }
    Err("no fmt chunk".into())
}

/// The decoded sample of a G.711 byte under payload type `pt`.
fn g711(pt: u8, byte: u8) -> i16 {
    if pt == PCMA {
        crate::rtp::g711::alaw_to_pcm(byte)
    } else {
        crate::rtp::g711::ulaw_to_pcm(byte)
    }
}

/// Assert `wav` is a mono file holding exactly `l`'s audio: every sample is
/// `l`'s value and there are as many as `l` sent.
fn assert_only(wav: &[u8], l: &Leg, what: &str) -> Result<(), TestError> {
    let (channels, rate) = format_of(wav)?;
    assert_eq!(channels, 1, "{what}: one stream exports as mono");
    assert_eq!(rate, 8000, "{what}: G.711 exports at 8 kHz");
    let samples = crate::rtp::wav::pcm_samples(wav).ok_or("16-bit PCM WAV")?;
    let want = g711(l.pt, l.byte);
    let other: Vec<i16> = samples.iter().copied().filter(|s| *s != want).collect();
    assert!(
        other.is_empty(),
        "{what}: the file holds audio of another stream ({} of {} samples are not {want}; first {:?})",
        other.len(),
        samples.len(),
        other.first()
    );
    assert_eq!(
        samples.len(),
        usize::from(l.packets) * 160,
        "{what}: the file holds exactly the selected stream's samples"
    );
    Ok(())
}

/// The WAV that decoding `key`'s stream alone produces, its note judged
/// against the fixture call's streams, as a one-stream save judges it.
fn alone(app: &App, key: &StreamKey) -> Result<Vec<u8>, TestError> {
    let store = app.stream_store.read();
    let s = store.get(key).ok_or("stream in store")?;
    let call: Vec<_> = store.streams_for(CALL).collect();
    Ok(crate::rtp::audio_export::decode_selected_audio(&[s], &call)
        .map_err(|e| format!("decode alone: {e:?}"))?
        .wav)
}

/// Distinct sample values in `wav`.
fn values(wav: &[u8]) -> Result<std::collections::BTreeSet<i16>, TestError> {
    Ok(crate::rtp::wav::pcm_samples(wav)
        .ok_or("16-bit PCM WAV")?
        .into_iter()
        .collect())
}

// ── The scope rule ───────────────────────────────────────────────────

/// A key for the pure scope tests.
fn some_key() -> StreamKey {
    key_of(&leg(1, 0x11))
}

/// Stream Detail saves its own stream, whatever the call list highlights.
#[test]
fn scope_stream_detail_is_its_stream() {
    let k = some_key();
    assert_eq!(
        stream_export_scope(&View::StreamDetail(k.clone()), None, Some(CALL.to_string())),
        StreamScope::Stream(k),
        "Stream Detail must save the stream it shows"
    );
}

/// The RTP Streams list saves the highlighted stream, not the call.
#[test]
fn scope_stream_list_is_the_highlighted_stream() {
    let k = some_key();
    assert_eq!(
        stream_export_scope(&View::StreamList, Some(k.clone()), Some(CALL.to_string())),
        StreamScope::Stream(k),
        "the stream list must save the highlighted stream"
    );
}

/// An empty stream list has nothing to save, and must not fall back to the
/// call list's call or to every stream.
#[test]
fn scope_empty_stream_list_is_no_stream() {
    assert_eq!(
        stream_export_scope(&View::StreamList, None, Some(CALL.to_string())),
        StreamScope::NoStream,
        "an empty stream list must not export the call list's call"
    );
    assert_eq!(
        stream_export_scope(&View::StreamList, None, None),
        StreamScope::NoStream,
        "an empty stream list must not export every stream"
    );
}

/// The call flow saves the whole call it shows.
#[test]
fn scope_call_flow_is_the_whole_call() {
    assert_eq!(
        stream_export_scope(
            &View::CallFlow(CALL.to_string()),
            Some(some_key()),
            Some("other@example.com".to_string())
        ),
        StreamScope::Call(CALL.to_string()),
        "the call flow saves its own call"
    );
}

/// The call list saves the highlighted call.
#[test]
fn scope_call_list_is_the_highlighted_call() {
    assert_eq!(
        stream_export_scope(&View::CallList, Some(some_key()), Some(CALL.to_string())),
        StreamScope::Call(CALL.to_string()),
        "the call list saves the highlighted call, never a stream"
    );
}

/// The call list with no call highlighted saves every stream (unchanged).
#[test]
fn scope_call_list_without_a_call_is_all() {
    assert_eq!(
        stream_export_scope(&View::CallList, None, None),
        StreamScope::All,
        "no call and no stream view: every stream"
    );
}

// ── Success: the selected stream, and only it ───────────────────────

/// The report's case: two legs, leg A selected, only A in the file.
#[test]
fn two_legs_pcmu_select_a_saves_only_a() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &a, "leg A")
}

/// The report's case: two legs, leg B selected, only B in the file.
#[test]
fn two_legs_pcmu_select_b_saves_only_b() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &b, "leg B")
}

/// A-law: leg A alone.
#[test]
fn two_legs_pcma_select_a_saves_only_a() -> Result<(), TestError> {
    let a = Leg {
        pt: PCMA,
        ..leg(1, 0x25)
    };
    let b = Leg {
        pt: PCMA,
        ..back(1, 0xD5)
    };
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &a, "A-law leg A")
}

/// A-law: leg B alone.
#[test]
fn two_legs_pcma_select_b_saves_only_b() -> Result<(), TestError> {
    let a = Leg {
        pt: PCMA,
        ..leg(1, 0x25)
    };
    let b = Leg {
        pt: PCMA,
        ..back(1, 0xD5)
    };
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &b, "A-law leg B")
}

/// G.722: the file is byte for byte the selected stream decoded alone, and
/// differs from the other leg decoded alone.
#[test]
fn two_legs_g722_saves_the_selected_stream_byte_for_byte() -> Result<(), TestError> {
    let a = Leg {
        pt: G722,
        ..leg(1, 0x3C)
    };
    let b = Leg {
        pt: G722,
        ..back(1, 0xC3)
    };
    let mut app = call_app(&[a, b])?;
    for (want, other) in [(&a, &b), (&b, &a)] {
        select_in_list(&mut app, &key_of(want))?;
        let (_, wav) = save_file(&app)?;
        assert_eq!(
            wav,
            alone(&app, &key_of(want))?,
            "G.722: the file must be the selected stream decoded alone"
        );
        assert_ne!(
            wav,
            alone(&app, &key_of(other))?,
            "G.722: the two legs must be distinguishable for this test to mean anything"
        );
        assert_eq!(format_of(&wav)?, (1, 16000), "G.722 exports mono at 16 kHz");
    }
    Ok(())
}

/// Mixed codecs: the A-law leg of a mu-law/A-law call.
#[test]
fn mixed_codecs_select_the_alaw_leg() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let b = Leg {
        pt: PCMA,
        ..back(1, 0xD5)
    };
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &b, "A-law leg of a mixed call")
}

/// A three-party conference: each of the three streams saves alone.
#[test]
fn conference_of_three_saves_each_stream_alone() -> Result<(), TestError> {
    let legs = [leg(1, 0x11), leg(2, 0x22), leg(3, 0x33)];
    let mut app = call_app(&legs)?;
    for l in &legs {
        select_in_list(&mut app, &key_of(l))?;
        let (_, wav) = save_file(&app)?;
        assert_only(&wav, l, &format!("conference stream 0x{:08X}", l.ssrc))?;
    }
    Ok(())
}

/// A conference of six streams (three parties, both directions): each saves
/// alone.
#[test]
fn conference_of_six_saves_each_stream_alone() -> Result<(), TestError> {
    let legs = [
        leg(1, 0x11),
        back(1, 0x91),
        leg(2, 0x22),
        back(2, 0xA2),
        leg(3, 0x33),
        back(3, 0xB3),
    ];
    let mut app = call_app(&legs)?;
    for l in &legs {
        select_in_list(&mut app, &key_of(l))?;
        let (_, wav) = save_file(&app)?;
        assert_only(&wav, l, &format!("stream 0x{:08X} of six", l.ssrc))?;
    }
    Ok(())
}

/// A party who joins three seconds in: its stream saves alone, with no
/// lead-in silence from the call's earlier start.
#[test]
fn stream_that_joins_partway_saves_alone() -> Result<(), TestError> {
    let late = Leg {
        start_ms: 3000,
        ..leg(3, 0x33)
    };
    let legs = [leg(1, 0x11), back(1, 0x91), late];
    let mut app = call_app(&legs)?;
    select_in_list(&mut app, &key_of(&late))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &late, "the stream that joined partway")
}

/// An SSRC change on one socket pair (a re-INVITE or transfer) is a second
/// stream; selecting the second saves only the second.
#[test]
fn ssrc_change_mid_call_saves_only_the_selected_ssrc() -> Result<(), TestError> {
    let first = leg(1, 0x11);
    let second = Leg {
        ssrc: 0x0000_C001,
        byte: 0x55,
        start_ms: 2000,
        ..first
    };
    let mut app = call_app(&[first, second, back(1, 0x91)])?;
    select_in_list(&mut app, &key_of(&second))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &second, "the SSRC after the change")?;
    select_in_list(&mut app, &key_of(&first))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &first, "the SSRC before the change")
}

/// The status line names the saved stream by the SSRC the list draws.
#[test]
fn status_names_the_saved_stream() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    let (msg, _) = save_file(&app)?;
    // docs/recipes-audio.md "Export a WAV from the TUI" quotes this prefix.
    assert!(
        msg.starts_with(
            "Stream 0x0000B001 (198.51.100.200:50002 -> 198.51.100.11:40002): \
             Exported 0.2s of mu-law audio"
        ),
        "the status must name the stream it saved, as the list draws it; got: {msg}"
    );
    assert!(
        !msg.contains("stereo"),
        "one stream is not a stereo export; got: {msg}"
    );
    Ok(())
}

/// One stream of a call whose other direction was captured: the status
/// line and the file's note do not say the capture saw one direction only.
#[test]
fn one_stream_of_a_two_way_call_is_not_called_one_way() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    let (msg, _) = save_file(&app)?;
    assert!(
        !msg.contains("ONE direction"),
        "leg A goes the other way; got: {msg}"
    );
    Ok(())
}

/// One stream of a call that has no stream going back is still called
/// one-way.
#[test]
fn one_stream_of_a_one_way_call_is_still_called_one_way() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (msg, _) = save_file(&app)?;
    assert!(
        msg.contains("ONE direction"),
        "nothing goes back to party 1; got: {msg}"
    );
    Ok(())
}

/// Stream Detail, opened with Enter from the list, saves that stream.
#[test]
fn stream_detail_saves_its_stream() -> Result<(), TestError> {
    let legs = [leg(1, 0x11), leg(2, 0x22), leg(3, 0x33)];
    let mut app = call_app(&legs)?;
    select_in_list(&mut app, &key_of(&legs[1]))?;
    app.handle_key(KeyCode::Enter);
    assert_eq!(
        app.current_view,
        View::StreamDetail(key_of(&legs[1])),
        "Enter opens the highlighted stream"
    );
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &legs[1], "Stream Detail")
}

/// The whole key path: highlight, F2, Enter. The file holds only the
/// highlighted stream and the save dialog offered WAV.
#[test]
fn f2_enter_from_the_stream_list_saves_the_highlighted_stream() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    app.handle_key(KeyCode::F(2));
    assert_eq!(app.save.format, SaveFormat::Wav, "F2 here offers WAV");
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("leg-b.wav");
    app.save.path = path.to_str().ok_or("utf-8 temp path")?.to_string();
    app.save.cursor = app.save.path.len();
    app.handle_key(KeyCode::Enter);
    let wav = std::fs::read(&path).map_err(|e| {
        format!(
            "no file after F2, Enter ({e}); status: {:?}",
            app.status_error
        )
    })?;
    assert_only(&wav, &b, "F2 from the stream list")
}

/// The whole-call export stays reachable from the call list: a two-leg call
/// saves as stereo with both legs.
#[test]
fn call_list_still_saves_the_whole_call_in_stereo() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    let mut app = call_app(&[a, b])?;
    app.current_view = View::CallList;
    let (msg, wav) = save_file(&app)?;
    assert_eq!(
        format_of(&wav)?.0,
        2,
        "the whole call is stereo; got: {msg}"
    );
    let v = values(&wav)?;
    assert!(
        v.contains(&g711(PCMU, a.byte)) && v.contains(&g711(PCMU, b.byte)),
        "the whole-call export holds both legs; values: {v:?}"
    );
    Ok(())
}

/// The whole-call export of a conference of three, from the call flow,
/// carries two streams and says in its status that the third is not in it.
#[test]
fn whole_call_of_three_says_what_it_left_out() -> Result<(), TestError> {
    let legs = [leg(1, 0x11), leg(2, 0x22), leg(3, 0x33)];
    let mut app = call_app(&legs)?;
    app.current_view = View::CallFlow(CALL.to_string());
    let (msg, wav) = save_file(&app)?;
    assert_eq!(format_of(&wav)?.0, 2, "a WAV carries two channels");
    assert!(
        msg.contains("1 of 3 stream(s) on this call are NOT in this file"),
        "the whole-call export must say which part of the call it omits; got: {msg}"
    );
    Ok(())
}

/// The whole-call export of five streams names two of them carried and
/// three omitted.
#[test]
fn whole_call_of_five_says_three_are_left_out() -> Result<(), TestError> {
    let legs = [
        leg(1, 0x11),
        leg(2, 0x22),
        leg(3, 0x33),
        back(1, 0x91),
        back(2, 0xA2),
    ];
    let mut app = call_app(&legs)?;
    app.current_view = View::CallFlow(CALL.to_string());
    let (msg, _) = save_file(&app)?;
    assert!(
        msg.contains("3 of 5 stream(s) on this call are NOT in this file"),
        "five streams, two channels: three omitted, and said; got: {msg}"
    );
    Ok(())
}

/// A stream linked to no call saves alone from the list.
#[test]
fn stream_with_no_call_saves_alone() -> Result<(), TestError> {
    let mut app = empty_app(false)?;
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    feed(&app, &a)?;
    feed(&app, &b)?;
    select_in_list(&mut app, &key_of(&a))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &a, "a stream with no call")
}

// ── Failure: nothing written, never another stream's audio ──────────

/// An empty stream list saves nothing, though the call list has a call.
#[test]
fn empty_stream_list_saves_nothing() -> Result<(), TestError> {
    let mut app = empty_app(true)?;
    app.current_view = View::StreamList;
    app.sync_caches();
    let s = save(&app)?;
    assert!(
        s.wav.is_none(),
        "nothing selected, nothing written: {}",
        s.msg
    );
    assert!(
        s.msg.contains("No RTP stream selected"),
        "the status must say why; got: {}",
        s.msg
    );
    Ok(())
}

/// A search that hides every stream leaves nothing selected; the save must
/// not export the hidden streams.
#[test]
fn search_that_hides_every_stream_saves_nothing() -> Result<(), TestError> {
    let mut app = call_app(&[leg(1, 0x11), back(1, 0x99)])?;
    app.current_view = View::StreamList;
    app.search_query = "no-such-stream".to_string();
    app.sync_caches();
    assert!(
        app.stream_displayed.keys.is_empty(),
        "the search must hide every stream for this test"
    );
    let s = save(&app)?;
    assert!(
        s.wav.is_none(),
        "hidden streams must not be saved: {}",
        s.msg
    );
    assert!(s.msg.contains("No RTP stream selected"), "got: {}", s.msg);
    Ok(())
}

/// The selected stream's codec is one sipnab does not decode: the save is
/// refused and the other leg is NOT written in its place.
#[test]
fn undecodable_selected_stream_is_refused_not_replaced() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let gsm = Leg {
        pt: GSM,
        ..back(1, 0x99)
    };
    let mut app = call_app(&[a, gsm])?;
    select_in_list(&mut app, &key_of(&gsm))?;
    let s = save(&app)?;
    assert!(
        s.wav.is_none(),
        "the other leg was written in place of the selected GSM stream: {}",
        s.msg
    );
    assert!(s.msg.starts_with("WAV export failed"), "got: {}", s.msg);
    Ok(())
}

/// A GSM-only call: the selected stream is refused.
#[test]
fn undecodable_only_stream_is_refused() -> Result<(), TestError> {
    let gsm = Leg {
        pt: GSM,
        ..leg(1, 0x99)
    };
    let mut app = call_app(&[gsm])?;
    select_in_list(&mut app, &key_of(&gsm))?;
    let s = save(&app)?;
    assert!(s.wav.is_none(), "nothing decodable: {}", s.msg);
    assert!(s.msg.starts_with("WAV export failed"), "got: {}", s.msg);
    Ok(())
}

/// The selected stream kept no audio (retention was off when it ran); the
/// other leg did. The save is refused, not filled with the other leg.
#[test]
fn selected_stream_with_no_audio_is_refused_not_replaced() -> Result<(), TestError> {
    let mut app = empty_app(true)?;
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    app.stream_store.write().set_audio_capture(false);
    feed(&app, &b)?;
    app.stream_store.write().set_audio_capture(true);
    feed(&app, &a)?;
    link(&app, &a);
    link(&app, &b);
    select_in_list(&mut app, &key_of(&b))?;
    let s = save(&app)?;
    assert!(
        s.wav.is_none(),
        "leg A was written in place of the empty leg B: {}",
        s.msg
    );
    assert!(s.msg.starts_with("WAV export failed"), "got: {}", s.msg);
    Ok(())
}

/// In a conference, a stream with no audio is refused alone.
#[test]
fn conference_stream_with_no_audio_is_refused() -> Result<(), TestError> {
    let mut app = empty_app(true)?;
    let legs = [leg(1, 0x11), leg(2, 0x22), leg(3, 0x33)];
    feed(&app, &legs[0])?;
    app.stream_store.write().set_audio_capture(false);
    feed(&app, &legs[1])?;
    app.stream_store.write().set_audio_capture(true);
    feed(&app, &legs[2])?;
    for l in &legs {
        link(&app, l);
    }
    select_in_list(&mut app, &key_of(&legs[1]))?;
    let s = save(&app)?;
    assert!(s.wav.is_none(), "no audio, no file: {}", s.msg);
    Ok(())
}

/// Stream Detail of a stream no longer in memory saves nothing and says so.
#[test]
fn stream_detail_of_a_stream_gone_from_memory_saves_nothing() -> Result<(), TestError> {
    let mut app = call_app(&[leg(1, 0x11), back(1, 0x99)])?;
    app.current_view = View::StreamDetail(key_of(&leg(2, 0x22)));
    let s = save(&app)?;
    assert!(
        s.wav.is_none(),
        "another stream was written in place of the missing one: {}",
        s.msg
    );
    assert!(s.msg.contains("Stream not found"), "got: {}", s.msg);
    Ok(())
}

/// A destination in a directory that does not exist names the OS error.
#[test]
fn selected_stream_to_a_missing_directory_names_the_error() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    let msg = save_to_wav_path(&app, "/nonexistent_dir_969/sub/out.wav");
    assert!(msg.starts_with("WAV export failed"), "got: {msg}");
    assert!(msg.contains("No such file or directory"), "got: {msg}");
    Ok(())
}

/// A destination that is a directory is refused.
#[test]
fn selected_stream_to_a_directory_is_refused() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    select_in_list(&mut app, &key_of(&a))?;
    let dir = tempfile::tempdir()?;
    let msg = save_to_wav_path(&app, dir.path().to_str().ok_or("utf-8 temp path")?);
    assert!(msg.starts_with("WAV export failed"), "got: {msg}");
    Ok(())
}

/// F2, Enter on an empty list writes no file.
#[test]
fn f2_enter_on_an_empty_list_writes_nothing() -> Result<(), TestError> {
    let mut app = empty_app(true)?;
    app.current_view = View::StreamList;
    app.handle_key(KeyCode::F(2));
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("none.wav");
    app.save.path = path.to_str().ok_or("utf-8 temp path")?.to_string();
    app.save.cursor = app.save.path.len();
    app.handle_key(KeyCode::Enter);
    assert!(!path.exists(), "nothing selected, nothing written");
    let status = app.status_error.clone().unwrap_or_default();
    assert!(status.contains("No RTP stream selected"), "got: {status}");
    Ok(())
}

/// The call list's whole-call export of a call with no streams still says so.
#[test]
fn whole_call_with_no_streams_still_says_so() -> Result<(), TestError> {
    let mut app = empty_app(true)?;
    app.current_view = View::CallList;
    app.sync_caches();
    let s = save(&app)?;
    assert!(s.wav.is_none(), "no streams, no file: {}", s.msg);
    assert!(
        s.msg.contains("No RTP streams associated with this dialog"),
        "got: {}",
        s.msg
    );
    Ok(())
}

/// A GSM stream in a stereo-capable call does not turn the selected G.711
/// stream's save into a refusal or a two-channel file.
#[test]
fn undecodable_neighbor_does_not_affect_the_selected_stream() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let gsm = Leg {
        pt: GSM,
        ..back(1, 0x99)
    };
    let mut app = call_app(&[a, gsm])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (msg, wav) = save_file(&app)?;
    assert_only(&wav, &a, "G.711 beside GSM")?;
    assert!(
        !msg.contains("GSM"),
        "a stream not asked for is not part of this file's story; got: {msg}"
    );
    Ok(())
}

// ── Edge ─────────────────────────────────────────────────────────────

/// A call with one stream: the list saves it, mono.
#[test]
fn single_leg_call_saves_its_one_stream() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &a, "single-leg call")
}

/// A call with one stream, saved whole from the call list: mono, that stream.
#[test]
fn single_leg_call_whole_call_is_mono() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    app.current_view = View::CallList;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &a, "single-leg whole call")
}

/// Selection changed before saving: A, then B. Each save holds the stream
/// highlighted at that moment.
#[test]
fn selection_change_before_saving_follows_the_highlight() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x99));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (_, first) = save_file(&app)?;
    select_in_list(&mut app, &key_of(&b))?;
    let (_, second) = save_file(&app)?;
    assert_only(&first, &a, "before the change")?;
    assert_only(&second, &b, "after the change")
}

/// Selection moved with the arrow keys, then F2: the stream under the
/// highlight is saved.
#[test]
fn arrow_keys_then_f2_saves_the_new_highlight() -> Result<(), TestError> {
    let legs = [leg(1, 0x11), leg(2, 0x22), leg(3, 0x33)];
    let mut app = call_app(&legs)?;
    select_in_list(&mut app, &key_of(&legs[0]))?;
    app.handle_key(KeyCode::Down);
    app.handle_key(KeyCode::Down);
    app.handle_key(KeyCode::Up);
    let want = crate::tui::controllers::get_selected_stream_key(&app).ok_or("a row")?;
    let l = legs
        .iter()
        .find(|l| key_of(l) == want)
        .ok_or("highlight is a fixture stream")?;
    app.handle_key(KeyCode::F(2));
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("moved.wav");
    app.save.path = path.to_str().ok_or("utf-8 temp path")?.to_string();
    app.save.cursor = app.save.path.len();
    app.handle_key(KeyCode::Enter);
    let wav = std::fs::read(&path)?;
    assert_only(&wav, l, "after Down, Down, Up")
}

/// The list shows every stream of a six-stream call, not two, and every row
/// can be selected.
#[test]
fn stream_list_lists_and_selects_every_stream() -> Result<(), TestError> {
    let legs = [
        leg(1, 0x11),
        back(1, 0x91),
        leg(2, 0x22),
        back(2, 0xA2),
        leg(3, 0x33),
        back(3, 0xB3),
    ];
    let mut app = call_app(&legs)?;
    app.current_view = View::StreamList;
    app.sync_caches();
    assert_eq!(
        app.stream_displayed.keys.len(),
        6,
        "all six streams are listed"
    );
    for l in &legs {
        select_in_list(&mut app, &key_of(l))?;
    }
    Ok(())
}

/// The last row (End) of a five-stream list saves the last stream.
#[test]
fn end_key_selects_and_saves_the_last_stream() -> Result<(), TestError> {
    let legs = [
        leg(1, 0x11),
        leg(2, 0x22),
        leg(3, 0x33),
        leg(4, 0x44),
        leg(5, 0x55),
    ];
    let mut app = call_app(&legs)?;
    app.current_view = View::StreamList;
    app.handle_key(KeyCode::End);
    let last = app.stream_displayed.keys.last().cloned().ok_or("rows")?;
    assert_eq!(
        crate::tui::controllers::get_selected_stream_key(&app),
        Some(last.clone()),
        "End highlights the last row"
    );
    let l = legs
        .iter()
        .find(|l| key_of(l) == last)
        .ok_or("fixture stream")?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, l, "the last of five")
}

/// Same payload byte on two streams: the selected one is identified by its
/// length, which differs from the other's.
#[test]
fn identical_audio_is_told_apart_by_length() -> Result<(), TestError> {
    let a = Leg {
        packets: 4,
        ..leg(1, 0x11)
    };
    let b = Leg {
        packets: 12,
        ..back(1, 0x11)
    };
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &a, "four packets, not twelve and not sixteen")
}

/// One SSRC on two socket pairs (a relay's arriving and leaving copies):
/// the selected record saves alone.
#[test]
fn same_ssrc_on_two_socket_pairs_saves_the_selected_record() -> Result<(), TestError> {
    let arriving = Leg {
        packets: 6,
        ..leg(1, 0x11)
    };
    let leaving = Leg {
        src: bridge(7),
        dst: party(7),
        packets: 9,
        ..arriving
    };
    let mut app = call_app(&[arriving, leaving])?;
    select_in_list(&mut app, &key_of(&leaving))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &leaving, "the leaving copy")
}

/// A stream of one packet saves 20 ms.
#[test]
fn one_packet_stream_saves_twenty_ms() -> Result<(), TestError> {
    let a = Leg {
        packets: 1,
        ..leg(1, 0x11)
    };
    let mut app = call_app(&[a, back(1, 0x99)])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &a, "one packet")
}

/// A search that narrows the list to one stream saves that stream.
#[test]
fn search_narrowed_list_saves_the_shown_stream() -> Result<(), TestError> {
    let legs = [leg(1, 0x11), leg(2, 0x22), leg(3, 0x33)];
    let mut app = call_app(&legs)?;
    app.current_view = View::StreamList;
    app.search_query = "0x0000a002".to_string();
    app.sync_caches();
    assert_eq!(
        app.stream_displayed.keys,
        vec![key_of(&legs[1])],
        "the search shows one stream"
    );
    app.stream_list.move_to_top();
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &legs[1], "the one stream the search shows")
}

/// Stream Detail, Esc back to the list: the highlight and the save are the
/// same stream as before.
#[test]
fn back_from_detail_keeps_the_saved_stream() -> Result<(), TestError> {
    let legs = [leg(1, 0x11), leg(2, 0x22), leg(3, 0x33)];
    let mut app = call_app(&legs)?;
    select_in_list(&mut app, &key_of(&legs[2]))?;
    app.handle_key(KeyCode::Enter);
    app.handle_key(KeyCode::Esc);
    assert_eq!(
        app.current_view,
        View::StreamList,
        "Esc returns to the list"
    );
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &legs[2], "after Enter, Esc")
}

/// A stream that arrives after the highlight was set: the save holds the
/// stream the highlight is on when the save runs, and only it.
#[test]
fn stream_arriving_after_selection_saves_the_highlighted_one() -> Result<(), TestError> {
    let legs = [leg(1, 0x11), leg(2, 0x22)];
    let mut app = call_app(&legs)?;
    select_in_list(&mut app, &key_of(&legs[1]))?;
    let late = Leg {
        start_ms: 5000,
        ..leg(3, 0x33)
    };
    feed(&app, &late)?;
    link(&app, &late);
    // A tick on a busy capture: the list's churn floor has passed.
    app.elapse_churn_floors_for_test();
    app.sync_caches();
    assert_eq!(
        app.stream_displayed.keys.len(),
        3,
        "the new stream is listed"
    );
    let shown = crate::tui::controllers::get_selected_stream_key(&app).ok_or("a row")?;
    let l = [legs[0], legs[1], late]
        .into_iter()
        .find(|l| key_of(l) == shown)
        .ok_or("fixture stream")?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &l, "the highlighted stream after a new one arrived")
}

/// G.722 beside G.711: the selected G.711 leg is 8 kHz mono, not resampled
/// to the G.722 leg's 16 kHz.
#[test]
fn g711_leg_beside_g722_keeps_its_own_rate() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let b = Leg {
        pt: G722,
        ..back(1, 0xC3)
    };
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &a, "G.711 beside G.722")
}

/// G.722 beside G.711: the selected G.722 leg is 16 kHz mono and is the
/// G.722 stream decoded alone.
#[test]
fn g722_leg_beside_g711_saves_alone() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let b = Leg {
        pt: G722,
        ..back(1, 0xC3)
    };
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    let (_, wav) = save_file(&app)?;
    assert_eq!(format_of(&wav)?, (1, 16000), "G.722 alone is 16 kHz mono");
    assert_eq!(
        wav,
        alone(&app, &key_of(&b))?,
        "the file is the G.722 stream alone"
    );
    Ok(())
}

/// Stream Detail ignores the call list's highlight entirely: with the call
/// list on a different call, the detail's stream is still the one saved.
#[test]
fn stream_detail_ignores_the_call_list_highlight() -> Result<(), TestError> {
    let mut app = empty_app(false)?;
    let a = leg(1, 0x11);
    let b = back(1, 0x99);
    feed(&app, &a)?;
    feed(&app, &b)?;
    app.current_view = View::StreamDetail(key_of(&b));
    app.sync_caches();
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &b, "Stream Detail with no call in the call list")
}

/// The stream list scoped to one call (`r` from a call flow) saves the
/// highlighted stream of that call.
#[test]
fn stream_list_scoped_to_a_call_saves_the_highlighted_stream() -> Result<(), TestError> {
    let legs = [leg(1, 0x11), back(1, 0x91), leg(2, 0x22)];
    let mut app = call_app(&legs)?;
    app.open_stream_list_for(vec![CALL.to_string()]);
    select_in_list(&mut app, &key_of(&legs[1]))?;
    let (_, wav) = save_file(&app)?;
    assert_only(&wav, &legs[1], "the call-scoped stream list")
}
