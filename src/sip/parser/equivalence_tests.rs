// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The header parser against the plain version it replaced.
//!
//! `parser.rs` checks UTF-8 once for all headers, files header names by length
//! and trims without decoding. The reference below does each of these the plain
//! way. The two must give the same headers, spans, body and error flag for any
//! input. Do not make the reference faster: being plain is its job.

use std::ops::Range;

use proptest::prelude::{Just, Strategy, any, prop};
use proptest::test_runner::TestCaseError;
use proptest::{prop_assert_eq, prop_oneof, proptest};

use super::{
    COMPACT_HEADERS, DEFAULT_MAX_HEADER_LINE_LEN, DEFAULT_MAX_HEADERS_PER_MESSAGE, UTF8_WINDOW,
    parse_headers_and_body, span_of,
};
/// A header's name, value and span, each its own copy.
type Header = (String, String, Option<Range<u32>>);

/// What [`parse_headers_and_body`] returns, copied out.
type Parsed = (Vec<Header>, Option<Range<usize>>, bool);

/// Every name in turn, whatever its length.
fn reference_canonical(name: &str) -> Option<&'static str> {
    Some(match name {
        "Via" => "Via",
        "From" => "From",
        "To" => "To",
        "Call-ID" => "Call-ID",
        "CSeq" => "CSeq",
        "Contact" => "Contact",
        "Max-Forwards" => "Max-Forwards",
        "Content-Length" => "Content-Length",
        "Content-Type" => "Content-Type",
        "User-Agent" => "User-Agent",
        "Allow" => "Allow",
        "Supported" => "Supported",
        "Require" => "Require",
        "Expires" => "Expires",
        "Route" => "Route",
        "Record-Route" => "Record-Route",
        "Authorization" => "Authorization",
        "WWW-Authenticate" => "WWW-Authenticate",
        "Proxy-Authorization" => "Proxy-Authorization",
        "Proxy-Authenticate" => "Proxy-Authenticate",
        "P-Asserted-Identity" => "P-Asserted-Identity",
        "Session-Expires" => "Session-Expires",
        "Min-SE" => "Min-SE",
        "Refer-To" => "Refer-To",
        "Referred-By" => "Referred-By",
        "Event" => "Event",
        "Subscription-State" => "Subscription-State",
        "Accept" => "Accept",
        "Accept-Contact" => "Accept-Contact",
        "Reject-Contact" => "Reject-Contact",
        "Request-Disposition" => "Request-Disposition",
        "Allow-Events" => "Allow-Events",
        "Server" => "Server",
        "Subject" => "Subject",
        "Date" => "Date",
        "Reason" => "Reason",
        "Warning" => "Warning",
        "Privacy" => "Privacy",
        "Diversion" => "Diversion",
        "Identity" => "Identity",
        "Timestamp" => "Timestamp",
        "Organization" => "Organization",
        "RSeq" => "RSeq",
        "RAck" => "RAck",
        _ => return None,
    })
}

/// One header, trimmed with `str::trim`.
fn reference_header(line: &str, line_span: Option<Range<u32>>) -> Option<Header> {
    let (name, value) = line.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let compact = COMPACT_HEADERS
        .iter()
        .find(|(c, _)| name.eq_ignore_ascii_case(&char::from(*c).to_string()))
        .map(|&(_, long)| long);
    let long = compact.or_else(|| reference_canonical(name));
    Some((
        long.unwrap_or(name).to_string(),
        value.trim().to_string(),
        line_span,
    ))
}

/// Every line checked for UTF-8 by itself and held as an owned string.
fn reference(data: &[u8], start: usize) -> Parsed {
    let mut lines: Vec<(String, Option<Range<u32>>)> = Vec::new();
    let (mut pos, mut error, mut body_at) = (start, false, None);
    while pos < data.len() {
        let crlf = data[pos..].windows(2).position(|w| w == b"\r\n");
        let end = crlf.map_or(data.len(), |i| pos + i);
        if end == pos {
            body_at = Some(pos + 2);
            break;
        }
        match std::str::from_utf8(&data[pos..end]) {
            Ok(text) if text.starts_with([' ', '\t']) => {
                if lines.is_empty() {
                    lines.push((String::new(), None));
                }
                if let Some((line, span)) = lines.last_mut() {
                    if line.len() + text.len() < DEFAULT_MAX_HEADER_LINE_LEN {
                        line.push(' ');
                        line.push_str(text.trim_start());
                        if let Some(span) = span {
                            span.end = u32::try_from(end).unwrap_or(span.end);
                        }
                    } else {
                        error = true;
                    }
                }
            }
            Ok(text) => lines.push((text.to_string(), span_of(pos, end))),
            Err(_) => error = true,
        }
        pos = if crlf.is_some() { end + 2 } else { data.len() };
    }
    let mut headers: Vec<Header> = lines
        .into_iter()
        .filter_map(|(line, span)| reference_header(&line, span))
        .collect();
    error |= headers.len() > DEFAULT_MAX_HEADERS_PER_MESSAGE;
    headers.truncate(DEFAULT_MAX_HEADERS_PER_MESSAGE);

    let Some(at) = body_at else {
        return (headers, None, true);
    };
    let there = data.len() - at;
    let declared = headers
        .iter()
        .find(|(name, ..)| name.eq_ignore_ascii_case("Content-Length"))
        .map(|(_, value, _)| value.trim().parse::<usize>());
    error |= match declared {
        Some(Ok(len)) => len > there,
        Some(Err(_)) => true,
        None => false,
    };
    let len = declared
        .and_then(Result::ok)
        .map_or(there, |l| l.min(there));
    (headers, (there > 0).then_some(at..at + len), error)
}

/// Every long name the parser may borrow, and its near misses in case.
const NAMES: &[&str] = &[
    "Via",
    "From",
    "To",
    "Call-ID",
    "CSeq",
    "Contact",
    "Max-Forwards",
    "Content-Length",
    "Content-Type",
    "User-Agent",
    "Allow",
    "Supported",
    "Require",
    "Expires",
    "Route",
    "Record-Route",
    "Authorization",
    "WWW-Authenticate",
    "Proxy-Authorization",
    "Proxy-Authenticate",
    "P-Asserted-Identity",
    "Session-Expires",
    "Min-SE",
    "Refer-To",
    "Referred-By",
    "Event",
    "Subscription-State",
    "Accept",
    "Accept-Contact",
    "Reject-Contact",
    "Request-Disposition",
    "Allow-Events",
    "Server",
    "Subject",
    "Date",
    "Reason",
    "Warning",
    "Privacy",
    "Diversion",
    "Identity",
    "Timestamp",
    "Organization",
    "RSeq",
    "RAck",
];

/// A header name: a known one in any case, a compact one, or anything.
fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => prop::sample::select(NAMES).prop_map(str::to_string),
        1 => prop::sample::select(NAMES).prop_map(str::to_ascii_lowercase),
        2 => "[a-zA-Z]",
        1 => "[!-9;-~]{0,20}",
        1 => any::<String>(),
    ]
}

/// White space, Unicode's included: `str::trim` removes all of it.
fn space() -> impl Strategy<Value = String> {
    "[ \t\u{b}\u{c}\u{85}\u{a0}\u{2003}\u{3000}]{0,3}"
}

/// One line with its end: mostly headers, some folds, breaks and stray bytes.
fn line() -> impl Strategy<Value = Vec<u8>> {
    let header = (name(), space(), space(), "[ -~é€]{0,60}", space())
        .prop_map(|(n, a, b, v, c)| format!("{n}{a}:{b}{v}{c}\r\n").into_bytes());
    prop_oneof![
        12 => header,
        2 => "[ \t]{1,3}[ -~é]{0,30}\r\n".prop_map(String::into_bytes),
        1 => "(Content-Length|l): ?[0-9x]{1,3}\r\n".prop_map(String::into_bytes),
        1 => Just(b"\r\n".to_vec()),
        1 => prop::sample::select(vec![&b"\r"[..], b"\n", b"\xff", b"\xc3", b"\xa9", b"\0", b":"])
            .prop_map(<[u8]>::to_vec),
    ]
}

/// The two parsers on `data`, or the difference.
fn same(data: &[u8], start: usize) -> Result<(), TestCaseError> {
    let (headers, body, error) =
        parse_headers_and_body(&bytes::Bytes::copy_from_slice(data), start);
    let headers = headers
        .iter()
        .map(|h| (h.name.to_string(), h.value.to_string(), h.line_span))
        .collect();
    prop_assert_eq!((headers, body, error), reference(data, start));
    Ok(())
}

/// Every name in the table is found.
#[test]
fn every_canonical_name_is_borrowed() {
    for name in NAMES {
        assert_eq!(reference_canonical(name), Some(*name), "{name}");
        assert_eq!(super::canonical_header_name(name), Some(*name), "{name}");
    }
}

proptest! {
    /// Header blocks as they come off a wire, whole and cut anywhere.
    #[test]
    fn header_blocks_read_as_before(
        lines in prop::collection::vec(line(), 0..30),
        cut in any::<prop::sample::Index>(),
        start in 0usize..3,
    ) {
        let data = [vec![b'x'; start], lines.concat()].concat();
        same(&data, start)?;
        same(&data[..start + cut.index(data.len() - start + 1)], start)?;
    }

    /// Lines, characters and bad bytes that straddle the end of the window
    /// checked at once.
    #[test]
    fn the_end_of_the_checked_window_changes_nothing(
        before in UTF8_WINDOW - 80..UTF8_WINDOW + 8,
        lines in prop::collection::vec(line(), 1..8),
    ) {
        let mut data = b"X: ".to_vec();
        data.resize(before, b'a');
        data.extend_from_slice(b"\r\n");
        data.extend(lines.concat());
        same(&data, 0)?;
    }

    /// More headers than a message may keep.
    #[test]
    fn the_header_cap_falls_on_the_same_header(count in 195usize..206) {
        let data = [b"Via: a\r\n".repeat(count), b"\r\n".to_vec()].concat();
        same(&data, 0)?;
    }

    /// Bytes with no shape at all.
    #[test]
    fn any_bytes_read_as_before(data in prop::collection::vec(any::<u8>(), 0..300)) {
        same(&data, 0)?;
    }
}
