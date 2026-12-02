// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The one rule that picks one RTP stream for an audio export.
//!
//! Streams are built by key alone: the rule reads nothing else. Addresses
//! are RFC 5737 and RFC 3849 documentation addresses.

use super::{MAX_LISTED, SelectError, StreamSelector, describe_key, parse_ssrc, select};
use crate::rtp::parser::RtpHeader;
use crate::rtp::stream::{RtpStream, StreamKey};
use std::net::SocketAddr;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// The scope every refusal in these tests names.
const SCOPE: &str = "call 'select@example.com'";

/// A socket from its text.
fn sock(text: &str) -> Result<SocketAddr, TestError> {
    Ok(text.parse()?)
}

/// A stream key.
fn key(ssrc: u32, src: &str, dst: &str, session: u32) -> Result<StreamKey, TestError> {
    Ok(StreamKey {
        ssrc,
        src: sock(src)?,
        dst: sock(dst)?,
        session,
    })
}

/// A stream with `key` and one PCMU packet.
fn stream(key: StreamKey) -> Result<RtpStream, TestError> {
    let header = RtpHeader {
        version: 2,
        padding: false,
        extension: false,
        csrc_count: 0,
        marker: false,
        payload_type: 0,
        sequence: 1,
        timestamp: 160,
        ssrc: key.ssrc,
        payload_offset: 12,
    };
    let at = chrono::DateTime::from_timestamp(1_764_590_400, 0).ok_or("a valid timestamp")?;
    Ok(RtpStream::new(key, &header, at))
}

/// A call of four streams: two directions of a call, and two streams that
/// share SSRC 0xA001 with the first, from other sockets and a later session.
fn call() -> Result<Vec<RtpStream>, TestError> {
    Ok(vec![
        stream(key(0xA001, "192.0.2.10:40000", "198.51.100.20:50000", 0)?)?,
        stream(key(0xB002, "198.51.100.20:50000", "192.0.2.10:40000", 0)?)?,
        stream(key(0xA001, "203.0.113.30:40002", "198.51.100.20:50002", 0)?)?,
        stream(key(0xA001, "192.0.2.10:40000", "198.51.100.20:50000", 1)?)?,
    ])
}

/// The selector `from_parts` builds, which must be one.
fn parts(
    ssrc: Option<&str>,
    src: Option<&str>,
    dst: Option<&str>,
    session: Option<u32>,
) -> Result<StreamSelector, TestError> {
    Ok(StreamSelector::from_parts(ssrc, src, dst, session)?.ok_or("a selector")?)
}

/// The refusal `from_parts` gives, which must be one.
fn refusal(
    ssrc: Option<&str>,
    src: Option<&str>,
    dst: Option<&str>,
    session: Option<u32>,
) -> Result<(&'static str, String), TestError> {
    match StreamSelector::from_parts(ssrc, src, dst, session) {
        Err(SelectError::Invalid { param, message }) => Ok((param, message)),
        other => Err(format!("expected an Invalid refusal, got {other:?}").into()),
    }
}

// ── parse: success ────────────────────────────────────────────────────

#[test]
fn ssrc_parses_with_the_0x_prefix() -> Result<(), TestError> {
    assert_eq!(parse_ssrc("0x0000A001")?, 0xA001, "0x-prefixed hex");
    Ok(())
}

#[test]
fn ssrc_parses_without_a_prefix() -> Result<(), TestError> {
    assert_eq!(parse_ssrc("a001")?, 0xA001, "bare hex, lower case");
    Ok(())
}

#[test]
fn ssrc_parses_with_an_upper_case_prefix_and_digits() -> Result<(), TestError> {
    assert_eq!(parse_ssrc("0XDEADBEEF")?, 0xDEAD_BEEF, "0X and upper case");
    Ok(())
}

#[test]
fn ssrc_parses_with_leading_zeros_past_eight_digits() -> Result<(), TestError> {
    assert_eq!(
        parse_ssrc("000000000A001")?,
        0xA001,
        "leading zeros do not change the value"
    );
    Ok(())
}

#[test]
fn from_parts_builds_every_part() -> Result<(), TestError> {
    let s = parts(
        Some("0xA001"),
        Some("192.0.2.10:40000"),
        Some("198.51.100.20:50000"),
        Some(1),
    )?;
    assert_eq!(
        s,
        StreamSelector {
            ssrc: 0xA001,
            src: Some(sock("192.0.2.10:40000")?),
            dst: Some(sock("198.51.100.20:50000")?),
            session: Some(1),
        },
        "every part is kept"
    );
    Ok(())
}

#[test]
fn from_parts_reads_ipv6_sockets() -> Result<(), TestError> {
    let s = parts(Some("a001"), Some("[2001:db8::10]:5004"), None, None)?;
    assert_eq!(s.src, Some(sock("[2001:db8::10]:5004")?), "an IPv6 socket");
    Ok(())
}

// ── parse: failure ────────────────────────────────────────────────────

#[test]
fn an_empty_ssrc_is_refused() {
    let why = parse_ssrc("").err().unwrap_or_default();
    assert!(why.contains("''"), "the refusal quotes the text: {why}");
    assert!(why.contains("hex"), "the refusal says hex: {why}");
}

#[test]
fn a_bare_prefix_is_refused() {
    let why = parse_ssrc("0x").err().unwrap_or_default();
    assert!(why.contains("'0x'"), "the refusal quotes the text: {why}");
}

#[test]
fn a_non_hex_ssrc_is_refused() {
    let why = parse_ssrc("0xG001").err().unwrap_or_default();
    assert!(
        why.contains("'0xG001'"),
        "the refusal quotes the text: {why}"
    );
    assert!(why.contains("hex"), "the refusal says hex: {why}");
}

#[test]
fn a_signed_ssrc_is_refused() {
    let why = parse_ssrc("+A001").err().unwrap_or_default();
    assert!(
        why.contains("'+A001'"),
        "a sign is not a hex digit, though from_str_radix takes it: {why}"
    );
}

#[test]
fn an_ssrc_past_32_bits_is_refused() {
    let why = parse_ssrc("0x1FFFFFFFF").err().unwrap_or_default();
    assert!(
        why.contains("0xFFFFFFFF"),
        "the refusal names the largest SSRC: {why}"
    );
}

#[test]
fn a_decimal_looking_ssrc_with_spaces_is_refused() {
    let why = parse_ssrc(" 41001").err().unwrap_or_default();
    assert!(why.contains("' 41001'"), "no trimming: {why}");
}

#[test]
fn src_without_ssrc_is_refused_naming_ssrc() -> Result<(), TestError> {
    let (param, message) = refusal(None, Some("192.0.2.10:40000"), None, None)?;
    assert_eq!(param, "ssrc", "the missing part is the SSRC: {message}");
    assert!(message.contains("src"), "the refusal names src: {message}");
    Ok(())
}

#[test]
fn dst_without_ssrc_is_refused_naming_ssrc() -> Result<(), TestError> {
    let (param, message) = refusal(None, None, Some("198.51.100.20:50000"), None)?;
    assert_eq!(param, "ssrc", "the missing part is the SSRC: {message}");
    assert!(message.contains("dst"), "the refusal names dst: {message}");
    Ok(())
}

#[test]
fn session_without_ssrc_is_refused_naming_ssrc() -> Result<(), TestError> {
    let (param, message) = refusal(None, None, None, Some(1))?;
    assert_eq!(param, "ssrc", "the missing part is the SSRC: {message}");
    assert!(
        message.contains("session"),
        "the refusal names session: {message}"
    );
    Ok(())
}

#[test]
fn a_bad_ssrc_is_refused_naming_ssrc() -> Result<(), TestError> {
    let (param, message) = refusal(Some("xyz"), None, None, None)?;
    assert_eq!(param, "ssrc", "the bad part: {message}");
    assert!(message.contains("'xyz'"), "quoted: {message}");
    Ok(())
}

#[test]
fn a_src_without_a_port_is_refused_naming_src() -> Result<(), TestError> {
    let (param, message) = refusal(Some("a001"), Some("192.0.2.10"), None, None)?;
    assert_eq!(param, "src", "the bad part: {message}");
    assert!(message.contains("'192.0.2.10'"), "quoted: {message}");
    assert!(
        message.contains("IP:port"),
        "the refusal says what is accepted: {message}"
    );
    Ok(())
}

#[test]
fn a_bad_dst_is_refused_naming_dst() -> Result<(), TestError> {
    let (param, message) = refusal(Some("a001"), None, Some("host.example.com:5004"), None)?;
    assert_eq!(param, "dst", "the bad part: {message}");
    assert!(
        message.contains("'host.example.com:5004'"),
        "quoted: {message}"
    );
    Ok(())
}

// ── select: success ───────────────────────────────────────────────────

#[test]
fn a_unique_ssrc_selects_its_stream() -> Result<(), TestError> {
    let call = call()?;
    let got = select(&parts(Some("b002"), None, None, None)?, &call, SCOPE)?;
    assert_eq!(got.key, call[1].key, "the one stream with SSRC 0xB002");
    Ok(())
}

#[test]
fn src_tells_apart_streams_sharing_an_ssrc() -> Result<(), TestError> {
    let call = call()?;
    let got = select(
        &parts(Some("a001"), Some("203.0.113.30:40002"), None, None)?,
        &call,
        SCOPE,
    )?;
    assert_eq!(got.key, call[2].key, "the stream from 203.0.113.30");
    Ok(())
}

#[test]
fn dst_tells_apart_streams_sharing_an_ssrc() -> Result<(), TestError> {
    let call = call()?;
    let got = select(
        &parts(Some("a001"), None, Some("198.51.100.20:50002"), None)?,
        &call,
        SCOPE,
    )?;
    assert_eq!(got.key, call[2].key, "the stream to port 50002");
    Ok(())
}

#[test]
fn session_tells_apart_streams_sharing_ssrc_and_sockets() -> Result<(), TestError> {
    let call = call()?;
    let got = select(
        &parts(
            Some("a001"),
            Some("192.0.2.10:40000"),
            Some("198.51.100.20:50000"),
            Some(1),
        )?,
        &call,
        SCOPE,
    )?;
    assert_eq!(got.key, call[3].key, "session 1");
    Ok(())
}

#[test]
fn the_exact_selector_picks_its_own_stream_from_every_stream() -> Result<(), TestError> {
    let call = call()?;
    for s in &call {
        let got = select(&StreamSelector::exact(&s.key), &call, SCOPE)?;
        assert_eq!(got.key, s.key, "the exact selector of {:?}", s.key);
    }
    Ok(())
}

#[test]
fn src_and_session_zero_select_the_first_session() -> Result<(), TestError> {
    let call = call()?;
    let got = select(
        &parts(Some("a001"), Some("192.0.2.10:40000"), None, Some(0))?,
        &call,
        SCOPE,
    )?;
    assert_eq!(got.key, call[0].key, "session 0 of that socket");
    Ok(())
}

// ── select: failure ───────────────────────────────────────────────────

#[test]
fn an_unknown_ssrc_is_not_found_and_lists_the_streams() -> Result<(), TestError> {
    let call = call()?;
    match select(&parts(Some("c003"), None, None, None)?, &call, SCOPE) {
        Err(SelectError::NotFound(why)) => {
            assert!(why.contains(SCOPE), "the scope is named: {why}");
            assert!(why.contains("0x0000C003"), "the selector is named: {why}");
            assert!(
                why.contains("0x0000B002 198.51.100.20:50000 -> 192.0.2.10:40000 session 0"),
                "the streams in scope are listed: {why}"
            );
        }
        other => return Err(format!("expected NotFound, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn a_shared_ssrc_alone_is_ambiguous_and_lists_the_matches() -> Result<(), TestError> {
    let call = call()?;
    match select(&parts(Some("a001"), None, None, None)?, &call, SCOPE) {
        Err(SelectError::Ambiguous(why)) => {
            assert!(why.contains("3 streams"), "the count is given: {why}");
            assert!(
                why.contains("203.0.113.30:40002 -> 198.51.100.20:50002"),
                "each match is listed: {why}"
            );
            assert!(
                !why.contains("0x0000B002"),
                "a stream that does not match is not listed: {why}"
            );
            assert!(
                why.contains("src") && why.contains("dst") && why.contains("session"),
                "the refusal says how to narrow it: {why}"
            );
        }
        other => return Err(format!("expected Ambiguous, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn a_known_ssrc_from_another_socket_is_not_found() -> Result<(), TestError> {
    let call = call()?;
    let got = select(
        &parts(Some("b002"), Some("192.0.2.10:40000"), None, None)?,
        &call,
        SCOPE,
    );
    assert!(
        matches!(got, Err(SelectError::NotFound(ref why)) if why.contains("src 192.0.2.10:40000")),
        "the selector's src is named in the refusal: {got:?}"
    );
    Ok(())
}

#[test]
fn a_session_no_stream_has_is_not_found() -> Result<(), TestError> {
    let call = call()?;
    let got = select(&parts(Some("b002"), None, None, Some(7))?, &call, SCOPE);
    assert!(
        matches!(got, Err(SelectError::NotFound(ref why)) if why.contains("session 7")),
        "the selector's session is named: {got:?}"
    );
    Ok(())
}

#[test]
fn src_still_ambiguous_across_sessions_is_ambiguous() -> Result<(), TestError> {
    let call = call()?;
    let got = select(
        &parts(Some("a001"), Some("192.0.2.10:40000"), None, None)?,
        &call,
        SCOPE,
    );
    assert!(
        matches!(got, Err(SelectError::Ambiguous(ref why)) if why.contains("2 streams")),
        "two sessions share that SSRC and socket pair: {got:?}"
    );
    Ok(())
}

#[test]
fn an_empty_scope_is_not_found_and_says_it_holds_no_streams() -> Result<(), TestError> {
    let none: Vec<RtpStream> = Vec::new();
    let got = select(&parts(Some("a001"), None, None, None)?, &none, SCOPE);
    assert!(
        matches!(got, Err(SelectError::NotFound(ref why)) if why.contains("no RTP streams")),
        "an empty scope says so rather than listing nothing: {got:?}"
    );
    Ok(())
}

// ── edge ──────────────────────────────────────────────────────────────

#[test]
fn no_part_given_is_the_whole_call() -> Result<(), TestError> {
    assert_eq!(
        StreamSelector::from_parts(None, None, None, None)?,
        None,
        "no selector: the export stays the whole call"
    );
    Ok(())
}

#[test]
fn ssrc_zero_is_a_valid_ssrc() -> Result<(), TestError> {
    assert_eq!(parse_ssrc("0")?, 0, "SSRC 0 is a value RTP allows");
    Ok(())
}

#[test]
fn the_largest_ssrc_is_valid() -> Result<(), TestError> {
    assert_eq!(parse_ssrc("ffffffff")?, u32::MAX, "0xFFFFFFFF");
    Ok(())
}

#[test]
fn the_exact_selector_carries_every_part_of_the_key() -> Result<(), TestError> {
    let k = key(0xA001, "192.0.2.10:40000", "198.51.100.20:50000", 1)?;
    let s = StreamSelector::exact(&k);
    assert_eq!(
        (s.ssrc, s.src, s.dst, s.session),
        (k.ssrc, Some(k.src), Some(k.dst), Some(k.session)),
        "all four parts"
    );
    Ok(())
}

#[test]
fn matches_needs_every_given_part() -> Result<(), TestError> {
    let k = key(0xA001, "192.0.2.10:40000", "198.51.100.20:50000", 1)?;
    let mut s = StreamSelector::exact(&k);
    assert!(s.matches(&k), "the exact selector matches its key");
    s.session = Some(0);
    assert!(!s.matches(&k), "a different session does not match");
    s.session = None;
    s.dst = Some(sock("198.51.100.20:50002")?);
    assert!(!s.matches(&k), "a different dst does not match");
    s.dst = None;
    s.src = Some(sock("192.0.2.11:40000")?);
    assert!(!s.matches(&k), "a different src does not match");
    s.src = None;
    assert!(s.matches(&k), "the SSRC alone matches");
    s.ssrc = 0xA002;
    assert!(!s.matches(&k), "a different SSRC does not match");
    Ok(())
}

#[test]
fn the_selector_text_names_only_the_given_parts() -> Result<(), TestError> {
    assert_eq!(
        parts(Some("a001"), None, None, None)?.to_string(),
        "ssrc 0x0000A001",
        "the SSRC alone"
    );
    assert_eq!(
        parts(
            Some("a001"),
            Some("192.0.2.10:40000"),
            Some("198.51.100.20:50000"),
            Some(2)
        )?
        .to_string(),
        "ssrc 0x0000A001, src 192.0.2.10:40000, dst 198.51.100.20:50000, session 2",
        "every part, in key order"
    );
    Ok(())
}

#[test]
fn a_key_is_described_with_its_ssrc_sockets_and_session() -> Result<(), TestError> {
    let k = key(0xA001, "[2001:db8::10]:5004", "198.51.100.20:50000", 3)?;
    assert_eq!(
        describe_key(&k),
        "0x0000A001 [2001:db8::10]:5004 -> 198.51.100.20:50000 session 3",
        "the one written form of a key"
    );
    Ok(())
}

#[test]
fn a_refusal_lists_at_most_max_listed_streams_and_counts_the_rest() -> Result<(), TestError> {
    let many: Vec<RtpStream> = (0..20u16)
        .map(|n| {
            stream(key(
                0xA001,
                &format!("192.0.2.10:{}", 40000 + n * 2),
                "198.51.100.20:50000",
                0,
            )?)
        })
        .collect::<Result<_, _>>()?;
    let got = select(&parts(Some("a001"), None, None, None)?, &many, SCOPE);
    let Err(SelectError::Ambiguous(why)) = got else {
        return Err(format!("expected Ambiguous, got {got:?}").into());
    };
    assert_eq!(
        why.matches(" -> ").count(),
        MAX_LISTED,
        "at most MAX_LISTED streams are listed: {why}"
    );
    assert!(why.contains("and 4 more"), "the rest are counted: {why}");
    Ok(())
}

#[test]
fn a_refusal_lists_streams_in_key_order() -> Result<(), TestError> {
    let mut call = call()?;
    call.reverse();
    let got = select(&parts(Some("c003"), None, None, None)?, &call, SCOPE);
    let Err(SelectError::NotFound(why)) = got else {
        return Err(format!("expected NotFound, got {got:?}").into());
    };
    let a = why.find("0x0000A001").ok_or("A001 listed")?;
    let b = why.find("0x0000B002").ok_or("B002 listed")?;
    assert!(
        a < b,
        "the list is sorted, so the same store answers the same text: {why}"
    );
    Ok(())
}

#[test]
fn the_refusal_text_is_the_display_of_the_error() -> Result<(), TestError> {
    let call = call()?;
    let err = select(&parts(Some("c003"), None, None, None)?, &call, SCOPE)
        .err()
        .ok_or("a refusal")?;
    let SelectError::NotFound(why) = &err else {
        return Err(format!("expected NotFound, got {err:?}").into());
    };
    assert_eq!(&err.to_string(), why, "Display is the sentence");
    Ok(())
}
