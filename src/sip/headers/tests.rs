// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What a message's headers cost, and what they still say when the bytes do
//! not hold them in one piece.

use super::{Builder, Line, SipHeaders};
use crate::sip::SipMessage;
use crate::sip::parser::parse_sip_bytes;

/// The error a test returns.
type TestError = Box<dyn std::error::Error>;

/// The message `raw`, read as the capture path reads it.
fn read(raw: &bytes::Bytes) -> Result<SipMessage, TestError> {
    let lo = std::net::IpAddr::from([127, 0, 0, 1]);
    let udp = crate::net::TransportProto::Udp;
    Ok(parse_sip_bytes(
        raw,
        Default::default(),
        lo,
        lo,
        5060,
        5060,
        udp,
    )?)
}

/// An INVITE with `headers`, one per line.
fn invite(headers: &[&str]) -> bytes::Bytes {
    format!(
        "INVITE sip:b@example.com SIP/2.0\r\n{}\r\n\r\n",
        headers.join("\r\n")
    )
    .into()
}

/// The headers of an ordinary message take one allocation, whatever their
/// number and whatever their names.
#[test]
fn more_headers_take_no_more_allocations() -> Result<(), TestError> {
    let one = invite(&["Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK1"]);
    let many = invite(&[
        "Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK1",
        "from: <sip:a@example.com>;tag=1",
        "X-Account: 4711",
        "i: 1@example.com",
        "CSeq: 1 INVITE",
        "Contact: <sip:a@a.example.com>",
        "User-Agent: example",
    ]);
    let cost = |raw: &bytes::Bytes| {
        let (allocations, msg) = crate::test_alloc::allocations_during(|| read(raw));
        msg.map(|msg| (msg.headers.len(), allocations))
    };
    let (few, few_cost) = cost(&one)?;
    let (all, all_cost) = cost(&many)?;
    assert_eq!((few, all), (1, 7), "headers read");
    assert_eq!(all_cost, few_cost, "allocations for seven headers and one");
    Ok(())
}

/// A folded header keeps its joined text, and its neighbors keep theirs.
#[test]
fn a_folded_header_is_read_between_plain_ones() -> Result<(), TestError> {
    let raw = invite(&[
        "x-first: 1",
        "x-fold: a",
        "\t b",
        " c",
        "s: two",
        "  parts",
        "x-last: é",
    ]);
    let msg = read(&raw)?;
    let read: Vec<_> = msg.headers.iter().map(|h| (h.name, h.value)).collect();
    assert_eq!(
        read,
        [
            ("x-first", "1"),
            ("x-fold", "a b c"),
            ("Subject", "two parts"),
            ("x-last", "é"),
        ],
        "each header by its name and whole value"
    );
    assert_eq!(msg.header("X-FOLD"), Some("a b c"), "found in any case");
    Ok(())
}

/// A part of a value is read within that value only, and only as whole
/// characters.
#[test]
fn a_part_of_a_value_stays_inside_it() -> Result<(), TestError> {
    let headers = read(&invite(&["CSeq: 7 INVITE", "s: a", " é"]))?.headers;
    assert_eq!(headers.value_part(0, 2..8), Some("INVITE"), "the method");
    assert_eq!(headers.value_part(0, 8..8), Some(""), "nothing, at the end");
    assert_eq!(headers.value_part(0, 2..9), None, "past the value");
    assert_eq!(headers.value_part(1, 2..4), Some("é"), "of a folded header");
    assert_eq!(headers.value_part(1, 2..3), None, "half a character");
    assert_eq!(headers.value_part(2, 0..0), None, "no such header");
    Ok(())
}

/// Two messages with the same headers are equal wherever the text stands.
#[test]
fn equality_is_of_what_the_headers_say() -> Result<(), TestError> {
    let whole = read(&invite(&["Subject: a b"]))?.headers;
    let shorter = read(&invite(&["Subject: a"]))?.headers;
    assert_eq!(whole, whole.clone(), "a copy says the same");
    assert_ne!(whole, shorter, "another value");
    let built = SipHeaders::of(&[("Subject", "a b")]);
    assert_ne!(whole, built, "one came from bytes and names them");
    Ok(())
}

/// A stored message has a position for each header: the size is a decision.
#[test]
fn a_header_position_takes_twelve_bytes() {
    assert_eq!(std::mem::size_of::<Line>(), 12, "one header's position");
}

/// A line too long for a position keeps its own text, and one that just fits
/// does not: `--max-header-line` may allow either.
#[test]
fn a_header_of_any_length_is_read_whole() {
    for (len, has_own) in [(65_535, false), (65_536, true), (200_000, true)] {
        let value = "v".repeat(len - 3);
        let line = format!("X: {value}");
        let mut headers = Builder::default();
        let span = Some(0..len as u32);
        assert!(
            headers.push(&line, false, &line[..1], &line[3..], span.clone()),
            "{len} bytes are kept"
        );
        let headers = headers.finish(&bytes::Bytes::from(line.clone()));
        let header = headers.get(0).map(|h| (h.name, h.value, h.line_span));
        assert_eq!(
            header,
            Some(("Session-Expires", value.as_str(), span)),
            "{len} bytes"
        );
        assert_eq!(headers.own.is_some(), has_own, "own text at {len} bytes");
    }
}
