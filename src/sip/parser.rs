// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Core SIP message parser.
//!
//! Parses raw byte slices into [`SipMessage`] structs. Handles request and
//! response first-lines, header folding (RFC 3261 SS7.3.1), compact header
//! form expansion, and body extraction with Content-Length validation.

use std::borrow::Cow;
use std::net::IpAddr;
use std::ops::Range;

use crate::error::ParseError;
use chrono::{DateTime, Utc};

use super::message::{SipHeader, SipMessage};
use super::method::SipMethod;
use crate::net::TransportProto;

/// Mapping from single-character compact header names to canonical long
/// forms. [RFC 3261 section 7.3.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.3) allows a compact form to substitute for the long
/// name at any time; the authoritative list is the IANA SIP Header Fields
/// registry (19 registered forms) — add new registrations here.
const COMPACT_HEADERS: &[(u8, &str)] = &[
    // RFC 3261 §20 core forms
    (b'i', "Call-ID"),
    (b'f', "From"),
    (b't', "To"),
    (b'v', "Via"),
    (b'm', "Contact"),
    (b'l', "Content-Length"),
    (b'c', "Content-Type"),
    (b'e', "Content-Encoding"),
    (b'k', "Supported"),
    (b's', "Subject"),
    // IANA-registered extension forms
    (b'a', "Accept-Contact"),      // RFC 3841
    (b'b', "Referred-By"),         // RFC 3892
    (b'd', "Request-Disposition"), // RFC 3841
    (b'j', "Reject-Contact"),      // RFC 3841
    (b'o', "Event"),               // RFC 6665
    (b'r', "Refer-To"),            // RFC 3515
    (b'u', "Allow-Events"),        // RFC 6665
    (b'x', "Session-Expires"),     // RFC 4028
    (b'y', "Identity"),            // RFC 8224
];

/// Longest request method this sniffer will consider.
///
/// [RFC 3261 section 7.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.1) puts no length bound on `extension-method = token`, but a
/// bound is what keeps [`starts_sip_message`] from scanning far into a binary
/// payload that happens to open with token-legal bytes. The longest method in
/// the IANA registry is `SUBSCRIBE` (9); real extensions are shorter still
/// (`KDMQ`, `SERVICE`, `QAUTH`). 32 leaves room for a vendor token nobody has
/// registered while keeping the worst-case scan to 32 bytes.
const MAX_METHOD_LEN: usize = 32;

/// Whether `b` may appear in an RFC 3261 `token`, and so in a method name.
///
/// `token = 1*(alphanum / "-" / "." / "!" / "%" / "*" / "_" / "+" / "`" / "'"
/// / "~")` (RFC 3261 §25.1). Nothing outside this set can begin a request
/// line, which is what makes the check a cheap first-byte reject for binary
/// payloads: an RTP packet starts `0x80`, and dies here.
///
/// Crate-visible because the filter DSL validates a `header.<name>` field
/// against the same production: one rule for what a header name may be, not a
/// second copy that drifts from the parser's.
pub(crate) const fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.' | b'!' | b'%' | b'*' | b'_' | b'+' | b'`' | b'\'' | b'~'
        )
}

/// Whether `data` begins a SIP message, accepting **any** RFC 3261 method.
///
/// The superset of [`super::is_sip_message`], which sniffs the first line
/// against a hard-coded list of the fourteen registered methods and so
/// discarded every request using an extension method — `extension-method =
/// token` is part of the `Method` production (RFC 3261 §7.1), not a deviation
/// from it. Kamailio's `KDMQ` alone is 11,623 messages of the validation
/// corpus (9% of one capture's SIP), and they were dropped before
/// [`parse_sip_bytes`] — which handles them correctly, keeping the token in
/// [`SipMethod::Custom`] — ever saw them.
///
/// Recognizing a method is not the discriminator here and never was; the
/// ` SIP/2.0` version token terminating the first line is. So this checks the
/// shape [RFC 3261 section 7.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.1) actually specifies, `Method SP Request-URI SP
/// SIP-Version`, and requires:
///
/// - a non-empty method of at most `MAX_METHOD_LEN` token bytes,
/// - a non-empty request-URI between the two spaces,
/// - a CRLF-terminated first line ending in ` SIP/2.0` (SP-anchored, so a
///   glued `...ASIP/2.0` is rejected).
///
/// Responses take the earlier `SIP/2.0 ` prefix branch unchanged.
///
/// The strictness matters: this runs on every packet the pipeline classifies,
/// including the out-of-`--portrange` ones it only counts, and there is no
/// parser behind that second decision to catch a false positive. Measured
/// against `tshark` over the corpus, widening the method set recovered 11,623
/// messages and those were exactly the 11,623 extension-method requests
/// `tshark` reports, file by file — nothing else moved. HTTP (`OPTIONS /
/// HTTP/1.1`), RTSP, and binary media are all rejected: the first two by the
/// version token, the third on its first byte.
///
/// # Arguments
///
/// * `data` — raw captured bytes (a UDP payload, or the head of a TCP stream).
///
/// # Returns
///
/// `true` when `data` opens a SIP request or response first line. Only the
/// first line is inspected; the message is not validated. Inputs shorter than
/// 8 bytes are always `false`.
///
/// # Examples
///
/// ```
/// use sipnab::sip::parser::starts_sip_message;
///
/// // An extension method the registry does not name is still SIP.
/// assert!(starts_sip_message(b"KDMQ sip:node@example.com SIP/2.0\r\n\r\n"));
/// assert!(starts_sip_message(b"SIP/2.0 200 OK\r\n\r\n"));
/// // HTTP borrows the OPTIONS token but not the version.
/// assert!(!starts_sip_message(b"OPTIONS / HTTP/1.1\r\n\r\n"));
/// ```
pub fn starts_sip_message(data: &[u8]) -> bool {
    // Shortest conceivable first line is longer than this; the check also
    // makes the slicing below total.
    if data.len() < 8 {
        return false;
    }

    // Response: "SIP/2.0 200 OK".
    if data.starts_with(b"SIP/2.0 ") {
        return true;
    }

    // Request: METHOD SP Request-URI SP "SIP/2.0". Walk the method token
    // first — a non-token byte ends the sniff immediately, which is how
    // binary media (RTP opens `0x80`) is rejected without scanning for CRLF.
    let scan_end = MAX_METHOD_LEN.min(data.len());
    let mut method_len = 0;
    while method_len < scan_end && is_token_byte(data[method_len]) {
        method_len += 1;
    }
    // An empty method, or a method that ran past the cap without reaching a
    // space, is not a request line.
    if method_len == 0 || data.get(method_len) != Some(&b' ') {
        return false;
    }

    let Some(line_end) = find_crlf(data) else {
        return false;
    };
    // Trailing SP or HTAB after the version is tolerated, as `parse_first_line`
    // tolerates it (RFC 4475 section 3.1.2.10); the linter reports it.
    let first_line = trim_request_line_end(&data[..line_end]);
    // SP-anchored so `sip:aSIP/2.0` (no space) does not satisfy it.
    if !first_line.ends_with(b" SIP/2.0") {
        return false;
    }
    // A request-URI has to sit between the method's space and the version's,
    // and be non-empty. Without this, `INFO SIP/2.0` — a first line that both
    // ends in the version token and starts with a method, but carries no URI —
    // reaches `parse_first_line`, which rejects it as `InvalidFirstLine` and
    // logs a "SIP parse error" for what was never a message. The subtraction
    // is also what keeps the slice below in bounds when the method's space and
    // the version's are the same byte.
    let uri_start = method_len + 1;
    let uri_end = first_line.len() - b" SIP/2.0".len();
    uri_start <= uri_end && !first_line[uri_start..uri_end].trim_ascii().is_empty()
}

/// Parse a raw byte slice into a [`SipMessage`].
///
/// The caller supplies network-layer metadata (addresses, ports, transport)
/// obtained from the capture engine. The parser extracts the SIP first-line,
/// all headers (with folding and compact-form expansion), and the body.
///
/// If parsing fails partway through, the returned message will have
/// `parse_error: true` with whatever fields could be extracted.
///
/// # Arguments
///
/// * `data` — raw message bytes; copied once into a fresh `bytes::Bytes`.
/// * `timestamp` — capture time recorded on the returned message.
/// * `src_addr` / `dst_addr` — source and destination IP addresses from
///   the network layer.
/// * `src_port` / `dst_port` — source and destination transport ports.
/// * `transport` — transport protocol the message arrived on.
///
/// # Returns
///
/// A fully populated `SipMessage` (possibly with `parse_error` set for
/// partial input).
///
/// # Errors
///
/// Returns `Err` only when the data is clearly not a SIP message (e.g.,
/// binary garbage, no valid first line). Partial SIP messages produce `Ok`
/// with `parse_error` set.
///
/// # Examples
///
/// ```
/// use sipnab::net::TransportProto;
/// use sipnab::sip::parser::parse_sip;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// let raw = b"INVITE sip:bob@example.com SIP/2.0\r\n\
///     Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
///     From: \"Alice\" <sip:alice@example.com>;tag=a1\r\n\
///     To: <sip:bob@example.com>\r\n\
///     Call-ID: demo@example.com\r\n\
///     CSeq: 1 INVITE\r\n\
///     Content-Length: 0\r\n\r\n";
/// let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
/// let msg = parse_sip(raw, chrono::Utc::now(), ip, ip, 5060, 5060, TransportProto::Udp)?;
/// assert!(msg.is_request);
/// assert_eq!(msg.call_id(), Some("demo@example.com"));
/// assert_eq!(msg.from_user().as_deref(), Some("alice"));
///
/// // Non-SIP input is a matchable ParseError, not message text:
/// use sipnab::ParseError;
/// let err = parse_sip(b"GET / HTTP/1.1\r\n\r\n", chrono::Utc::now(), ip, ip, 80, 80,
///     TransportProto::Tcp).unwrap_err();
/// assert!(matches!(err, ParseError::NotSip { .. }));
/// # Ok::<(), sipnab::ParseError>(())
/// ```
#[must_use = "parsing result must be handled"]
pub fn parse_sip(
    data: &[u8],
    timestamp: DateTime<Utc>,
    src_addr: IpAddr,
    dst_addr: IpAddr,
    src_port: u16,
    dst_port: u16,
    transport: TransportProto,
) -> Result<SipMessage, ParseError> {
    // Validate the first line on the borrowed slice before paying for the
    // copy. All hard-`Err` conditions (empty, missing CRLF, non-UTF-8 or
    // non-SIP first line) are decidable without owning the bytes, so garbage
    // and non-SIP inputs return their error with zero allocation; only inputs
    // that will actually yield a message reach `copy_from_slice`.
    precheck_first_line(data)?;
    parse_sip_bytes(
        &bytes::Bytes::copy_from_slice(data),
        timestamp,
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        transport,
    )
}

/// The longest SIP message the parser accepts, in bytes: the larger of the
/// largest UDP datagram (65,535) and the SIP/TCP reassembly ceiling
/// (`--max-tcp-buffer`, 64 KiB by default; D17). No input path delivers a
/// longer message intact, so one is refused as [`ParseError::TooLong`]
/// rather than parsed.
#[must_use]
pub fn max_message_len() -> usize {
    crate::capture::reassembly::max_tcp_buffer().max(usize::from(u16::MAX))
}

/// Refuse `data` longer than [`max_message_len`].
fn check_message_len(data: &[u8]) -> Result<(), ParseError> {
    let max = max_message_len();
    if data.len() > max {
        return Err(ParseError::TooLong {
            what: "SIP message",
            len: data.len(),
            max,
        });
    }
    Ok(())
}

/// Run the cheap, allocation-free first-line validation that gates whether a
/// buffer can become a [`SipMessage`]. Returns the same `Err` variants
/// `parse_sip_bytes` would, so pre-checking the borrowed slice is behaviorally
/// identical to letting `parse_sip_bytes` reject a copy.
fn precheck_first_line(data: &[u8]) -> Result<(), ParseError> {
    if data.is_empty() {
        return Err(ParseError::Empty {
            what: "SIP message",
        });
    }
    check_message_len(data)?;
    let first_crlf = find_crlf(data).ok_or(ParseError::MissingCrlf)?;
    let first_line = &data[..first_crlf];
    let first_line_str = std::str::from_utf8(first_line).map_err(|_| ParseError::InvalidUtf8 {
        what: "SIP first line",
    })?;
    parse_first_line(first_line_str)?;
    Ok(())
}

/// Like [`parse_sip`], but `raw` and `body` of the returned message are
/// zero-copy views of `data`'s buffer (refcount bumps, no allocation).
/// Use this on the capture hot path where the payload is already a
/// [`bytes::Bytes`]; `parse_sip` copies once and delegates here.
///
/// Arguments, return value, and error conditions are identical to
/// `parse_sip` except that `data` is a refcounted buffer rather than a
/// plain slice.
#[must_use = "parsing result must be handled"]
pub fn parse_sip_bytes(
    data: &bytes::Bytes,
    timestamp: DateTime<Utc>,
    src_addr: IpAddr,
    dst_addr: IpAddr,
    src_port: u16,
    dst_port: u16,
    transport: TransportProto,
) -> Result<SipMessage, ParseError> {
    if data.is_empty() {
        return Err(ParseError::Empty {
            what: "SIP message",
        });
    }
    check_message_len(data)?;

    // Find the end of the first line
    let first_crlf = find_crlf(data).ok_or(ParseError::MissingCrlf)?;
    let first_line = &data[..first_crlf];

    // Attempt to decode the first line as UTF-8 for parsing
    let first_line_str = std::str::from_utf8(first_line).map_err(|_| ParseError::InvalidUtf8 {
        what: "SIP first line",
    })?;

    // Determine request vs response
    let first = parse_first_line(first_line_str)?;

    // Parse headers and body
    let header_start = first_crlf + 2; // skip past \r\n
    let (headers, body_range, parse_error) = parse_headers_and_body(data, header_start);

    Ok(SipMessage {
        frame: None,
        // Same reason as `frame`: the parser sees bytes and addressing, never
        // an IP header. The capture pipeline stamps both where it holds the
        // `ParsedPacket` and the message together.
        dscp: None,
        // And the third of the same kind: which capture source delivered these
        // bytes is a property of the packet, and the parser is handed no
        // packet. Left absent rather than defaulted to `Wire`, because "seen
        // on a wire" is a claim a parser has no grounds to make.
        input_origin: None,
        raw: data.clone(),
        is_request: first.is_request,
        method: first.method,
        status_code: first.status_code,
        reason: first.reason,
        request_uri: first.request_uri,
        headers,
        body: body_range.map(|r| data.slice(r)).unwrap_or_default(),
        parse_error,
        timestamp,
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        transport,
        is_retransmission: false,
        also_seen_by: 0,
        cache: Default::default(),
    })
}

/// Parsed components of a SIP first line.
struct FirstLine {
    /// `true` for a request-line, `false` for a status-line.
    is_request: bool,
    /// Request method. `None` for responses.
    method: Option<SipMethod>,
    /// Response status code. `None` for requests.
    status_code: Option<u16>,
    /// Response reason phrase. `None` for requests.
    reason: Option<String>,
    /// Request-URI. `None` for responses.
    request_uri: Option<String>,
}

/// `line` without the SP and HTAB that end it.
///
/// [RFC 3261 section 7.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.1) ends a Request-Line at `SIP-Version CRLF`. RFC 4475
/// section 3.1.2.10 (`trws`) sends `SIP/2.0` followed by two SP and says a
/// liberal element may ignore them. Treating them as part of the version made
/// the line "not SIP" and the message vanished, while extra SP between the
/// elements (section 3.1.2.9) was already tolerated. The linter reports both
/// (`SIP-3261-7.1-REQUEST-LINE-SPACING`).
fn trim_request_line_end(line: &[u8]) -> &[u8] {
    let end = line
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(0, |i| i + 1);
    &line[..end]
}

/// The request-line `line` up to and including its ` SIP/2.0` version, with
/// any trailing SP or HTAB removed, or `None` when it does not end in that
/// version. One rule for [`starts_sip_message`] and [`parse_first_line`].
fn request_line_body(line: &str) -> Option<&str> {
    // The trimmed bytes are ASCII, so the shortened length is a char boundary.
    let body = &line[..trim_request_line_end(line.as_bytes()).len()];
    body.ends_with(" SIP/2.0").then_some(body)
}

/// Parse the SIP first line (request-line or status-line).
///
/// # Arguments
///
/// * `line` — the first line of the message, already decoded as UTF-8 and
///   without its trailing CRLF.
///
/// # Returns
///
/// A `FirstLine` with either the response fields (`status_code`, `reason`)
/// or the request fields (`method`, `request_uri`) populated.
///
/// # Errors
///
/// `ParseError::InvalidFirstLine` when a status-line lacks a space after the
/// code or a request-line lacks the expected spaces,
/// `ParseError::InvalidStatusCode` when the status code is not a `u16`, and
/// `ParseError::NotSip` when the line is neither form.
fn parse_first_line(line: &str) -> Result<FirstLine, ParseError> {
    // Trailing whitespace is significant on a status-line and must not be
    // trimmed away before the reason phrase is located: RFC 3261 §25.1 gives
    // `Reason-Phrase = *(...)`, which permits ZERO characters, so
    // `SIP/2.0 100 ` — with the required SP and nothing after it — is a
    // well-formed response. RFC 4475 §3.1.1.13 states it outright: "This
    // well-formed response contains no reason phrase. A parser must accept
    // this message." Trimming first destroyed that SP, `find(' ')` then failed,
    // and the whole response was dropped with only a debug-level line to say
    // so. Leading whitespace is still removed, and the rest of the function
    // keeps its deliberate tolerance for sloppy spacing.
    let line = line.trim_start();
    let line = line.strip_suffix(['\r', '\n']).unwrap_or(line);

    if let Some(after_version) = line.strip_prefix("SIP/2.0 ") {
        // Response: "SIP/2.0 200 OK", or "SIP/2.0 100 " with an empty phrase.
        let space_pos = after_version.find(' ').unwrap_or(after_version.len());
        let code_str = &after_version[..space_pos];
        let code: u16 = code_str
            .parse()
            .map_err(|_| ParseError::InvalidStatusCode {
                code: code_str.to_string(),
            })?;
        let reason = after_version
            .get(space_pos + 1..)
            .unwrap_or("")
            .trim()
            .to_string();

        Ok(FirstLine {
            is_request: false,
            method: None,
            status_code: Some(code),
            reason: Some(reason),
            request_uri: None,
        })
    } else if let Some(line) = request_line_body(line) {
        // Request: "INVITE sip:bob@example.com SIP/2.0". The version token is
        // anchored to a leading SP so a glued `...ASIP/2.0` is not accepted.
        let first_space = line.find(' ').ok_or_else(|| ParseError::InvalidFirstLine {
            line: line.to_string(),
            reason: "no space in request line",
        })?;
        let method_str = &line[..first_space];

        let rest = &line[first_space + 1..];
        let last_space = rest
            .rfind(' ')
            .ok_or_else(|| ParseError::InvalidFirstLine {
                line: line.to_string(),
                reason: "no space before SIP version",
            })?;
        // RFC 3261 request-line grammar is single-SP-delimited, but tolerate
        // sloppy multi-SP input (e.g. "INVITE  sip:x SIP/2.0") by trimming the
        // extracted URI rather than rejecting the message.
        let uri = rest[..last_space].trim().to_string();

        Ok(FirstLine {
            is_request: true,
            method: Some(SipMethod::parse(method_str)),
            status_code: None,
            reason: None,
            request_uri: Some(uri),
        })
    } else {
        Err(ParseError::NotSip {
            line: line.to_string(),
        })
    }
}

/// Default maximum bytes in a single unfolded header line (D17 defense-in-depth).
pub const DEFAULT_MAX_HEADER_LINE_LEN: usize = 8 * 1024;

/// Default maximum number of headers per SIP message (D17 defense-in-depth).
pub const DEFAULT_MAX_HEADERS_PER_MESSAGE: usize = 200;

/// Runtime-configurable cap on the byte length of a single unfolded header
/// line (set once at startup from config; defaults to
/// `DEFAULT_MAX_HEADER_LINE_LEN`).
static MAX_HEADER_LINE_LEN: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_MAX_HEADER_LINE_LEN);
/// Runtime-configurable cap on the number of headers retained per message
/// (set once at startup from config; defaults to
/// `DEFAULT_MAX_HEADERS_PER_MESSAGE`).
static MAX_HEADERS_PER_MESSAGE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_MAX_HEADERS_PER_MESSAGE);

/// Header lines this process discarded for exceeding the length cap.
///
/// VAL13. A header at or past [`DEFAULT_MAX_HEADER_LINE_LEN`] is dropped -- the
/// cap exists so one malformed multi-megabyte line cannot be unfolded into
/// memory -- and the drop was invisible past the message: `parse_error` says
/// SOMETHING about this message was wrong, which is also what a bad
/// `Content-Length` sets, so a consumer could not tell "a header was withheld"
/// from any other parse complaint. The container then reported "No omissions
/// recorded" over a capture that had silently lost data, which is the one thing
/// a completeness field must never do.
///
/// Counted rather than collected: keeping the discarded lines would reintroduce
/// the unbounded memory the cap exists to prevent. A count is what the reader
/// needs to know their view is partial.
static OVERSIZE_HEADERS_DROPPED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Record that one header line was dropped for exceeding the length cap.
pub fn note_oversize_header_dropped() {
    crate::capture::tally(&OVERSIZE_HEADERS_DROPPED, 1);
}

/// How many header lines this process has dropped for exceeding the cap.
#[must_use]
pub fn oversize_headers_dropped() -> u64 {
    OVERSIZE_HEADERS_DROPPED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Reset the tally. Test-only: the counter is process-global.
pub fn reset_oversize_headers_dropped() {
    OVERSIZE_HEADERS_DROPPED.store(0, std::sync::atomic::Ordering::Relaxed);
}

/// Set parser limits from configuration. Call once at startup.
///
/// # Arguments
///
/// * `max_header_line` — maximum bytes allowed in one unfolded header line.
/// * `max_headers` — maximum number of headers retained per message.
///
/// # Side effects
///
/// Stores both values into the process-global `MAX_HEADER_LINE_LEN` and
/// `MAX_HEADERS_PER_MESSAGE` atomics (relaxed ordering), affecting every
/// subsequent parse on any thread.
pub fn set_parser_limits(max_header_line: usize, max_headers: usize) {
    MAX_HEADER_LINE_LEN.store(max_header_line, std::sync::atomic::Ordering::Relaxed);
    MAX_HEADERS_PER_MESSAGE.store(max_headers, std::sync::atomic::Ordering::Relaxed);
}

/// The header lines read so far, and the one still pending: a header line
/// is not complete until the next line shows it is not folded.
///
/// The per-message caps are read once, when the accumulator is made.
struct HeaderLines<'a> {
    /// Headers stored so far, at most `max_headers`.
    headers: Vec<SipHeader>,
    /// The pending logical header line. Folding is rare in real traffic, so
    /// the common case stays a borrow of the message; only a continuation
    /// line promotes it to an owned unfold buffer (`to_mut`).
    pending: Cow<'a, str>,
    /// The bytes `pending` was read from, extended over every continuation
    /// line folded into it, so a header can name its own bytes without the
    /// grammar being walked a second time.
    pending_span: Option<Range<u32>>,
    /// Set for a dropped header, an over-long line, or a line that is not
    /// UTF-8; the caller adds the conditions it sees itself.
    parse_error: bool,
    /// The per-message header cap.
    max_headers: usize,
    /// The cap on one logical (unfolded) header line, in bytes.
    max_line: usize,
}

impl<'a> HeaderLines<'a> {
    /// No headers yet, nothing pending, and the caps as configured now.
    fn new() -> Self {
        HeaderLines {
            // A typical SIP message carries ~10-15 headers; skip the growth reallocs.
            headers: Vec::with_capacity(16),
            pending: Cow::Borrowed(""),
            pending_span: None,
            parse_error: false,
            max_headers: MAX_HEADERS_PER_MESSAGE.load(std::sync::atomic::Ordering::Relaxed),
            max_line: MAX_HEADER_LINE_LEN.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Store the pending header, if there is one, and clear it. A header
    /// dropped because the per-message cap was reached sets `parse_error`,
    /// so the truncation is visible rather than a silent loss.
    fn flush(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        let span = self.pending_span.take();
        if let Some(hdr) = parse_header_line(&pending, span) {
            if self.headers.len() < self.max_headers {
                self.headers.push(hdr);
            } else {
                self.parse_error = true;
            }
        }
    }

    /// One line of header text, read from bytes `start..end` of the message.
    fn line(&mut self, text: &'a str, start: usize, end: usize) {
        // RFC 3261 section 7.3.1: continuation lines start with SP or HTAB.
        if text.starts_with(' ') || text.starts_with('\t') {
            // Append to the pending line with a single space, within the cap.
            if self.pending.len() + text.len() < self.max_line {
                let buf = self.pending.to_mut();
                buf.push(' ');
                buf.push_str(text.trim_start());
                if let Some(span) = self.pending_span.as_mut() {
                    span.end = u32::try_from(end).unwrap_or(span.end);
                }
            } else {
                self.parse_error = true;
                note_oversize_header_dropped();
            }
            return;
        }
        // A new header: the pending one is complete.
        self.flush();
        // Bound the unfolded line too: without this a single multi-MB header
        // (no continuations) sails past the cap that only guarded folded
        // growth.
        if text.len() >= self.max_line {
            self.parse_error = true;
            note_oversize_header_dropped();
        } else {
            self.pending = Cow::Borrowed(text);
            self.pending_span = span_of(start, end);
        }
    }
}

/// Parse SIP headers (with folding and compact form expansion) and extract body.
///
/// # Arguments
///
/// * `data` — the full raw message bytes.
/// * `start` — byte offset of the first header line (just past the
///   first-line CRLF).
///
/// # Returns
///
/// Returns `(headers, body byte-range within `data`, parse_error)`. The
/// header list is capped at the configured per-message maximum; the body
/// range is `None` when no blank-line separator was found, and is truncated
/// to the declared `Content-Length` when one is present. `parse_error` is
/// `true` for non-UTF-8 header lines, over-long folded lines, a missing
/// body separator, or a body shorter than the declared `Content-Length`.
fn parse_headers_and_body(
    data: &[u8],
    start: usize,
) -> (Vec<SipHeader>, Option<std::ops::Range<usize>>, bool) {
    let mut lines = HeaderLines::new();
    let checked = utf8_prefix(data.get(start..).unwrap_or(&[]));
    let mut pos = start;
    let mut found_body_separator = false;

    while pos < data.len() {
        let Some(crlf_offset) = find_crlf(&data[pos..]) else {
            // No more CRLFs: the remainder is a partial header, and the
            // message is incomplete.
            if let Ok(remainder) = std::str::from_utf8(&data[pos..]) {
                lines.line(remainder, pos, data.len());
            }
            lines.parse_error = true;
            break;
        };
        let line_start = pos;
        let line_end = pos + crlf_offset;
        pos = line_end + 2; // advance past \r\n

        // Empty line = end of headers
        if line_end == line_start {
            found_body_separator = true;
            break;
        }
        // A line outside the checked prefix is checked by itself; one that is
        // not UTF-8 is skipped and flagged.
        let text = checked
            .get(line_start - start..line_end - start)
            .or_else(|| std::str::from_utf8(&data[line_start..line_end]).ok());
        match text {
            Some(text) => lines.line(text, line_start, line_end),
            None => lines.parse_error = true,
        }
    }
    lines.flush();
    let HeaderLines {
        headers,
        mut parse_error,
        ..
    } = lines;

    // No \r\n\r\n found means the message is incomplete
    if !found_body_separator {
        parse_error = true;
    }

    // Extract body
    let body = if found_body_separator {
        // Body bytes after the separator, possibly empty. A separator with no
        // body still has a Content-Length to honor: a message truncated right
        // at the separator promises a body it does not carry, and the old
        // `pos < data.len()` guard skipped that case, leaving parse_error unset.
        let body_bytes = data.get(pos..).unwrap_or(&[]);

        // Validate against Content-Length if present. A header that is present
        // but non-numeric must not be silently treated as absent: flag it via
        // parse_error so a garbage length carries a signal.
        let content_length = match headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("Content-Length"))
        {
            Some(h) => match h.value.trim().parse::<usize>() {
                Ok(len) => Some(len),
                Err(_) => {
                    parse_error = true;
                    None
                }
            },
            None => None,
        };

        if let Some(expected_len) = content_length {
            if body_bytes.len() < expected_len {
                parse_error = true;
            }
            if body_bytes.is_empty() {
                None
            } else {
                // Take at most expected_len bytes
                Some(pos..pos + body_bytes.len().min(expected_len))
            }
        } else if body_bytes.is_empty() {
            None
        } else {
            Some(pos..data.len())
        }
    } else {
        None
    };

    (headers, body, parse_error)
}

/// How much of a message [`utf8_prefix`] checks at once: more than the headers
/// of an ordinary message take, and a bound on the work spent on a long body.
const UTF8_WINDOW: usize = 4096;

/// The UTF-8 text `data` begins with, up to [`UTF8_WINDOW`] bytes.
///
/// One check over all the headers costs less than one check per line.
fn utf8_prefix(data: &[u8]) -> &str {
    let window = &data[..data.len().min(UTF8_WINDOW)];
    std::str::from_utf8(window)
        .unwrap_or_else(|e| std::str::from_utf8(&window[..e.valid_up_to()]).unwrap_or_default())
}

/// The byte range `start..end`, or `None` when it does not fit a `u32`.
///
/// A message that large cannot be addressed by a 32-bit range, and an offset
/// that silently wrapped would point somewhere real — which is worse than
/// pointing nowhere.
fn span_of(start: usize, end: usize) -> Option<Range<u32>> {
    let start = u32::try_from(start).ok()?;
    let end = u32::try_from(end).ok()?;
    (end > start).then_some(start..end)
}

/// Parse a single unfolded header line into a [`SipHeader`].
///
/// Handles `Name: Value` and compact single-character forms. Returns `None`
/// when the line has no colon or an empty header name.
///
/// `line_span` is the range the caller read `line` from, carried through
/// rather than recomputed: the unfolded text no longer knows where it came
/// from, and a second walk to find out is the drift this exists to remove.
fn parse_header_line(line: &str, line_span: Option<Range<u32>>) -> Option<SipHeader> {
    // A name is a few bytes long, so a plain loop finds the colon sooner than
    // a search built for long text.
    let colon_pos = line.bytes().position(|b| b == b':')?;
    let raw_name = trim(&line[..colon_pos]);
    let value = trim(&line[colon_pos + 1..]).to_string();

    if raw_name.is_empty() {
        return None;
    }

    let name = expand_compact_header(raw_name);

    Some(SipHeader {
        name,
        value,
        line_span,
    })
}

/// `str::trim`, with a shortcut for the usual header: at most one leading
/// space, then visible ASCII at both ends. Anything else, Unicode whitespace
/// included, takes the full path, so the result is always that of `str::trim`.
fn trim(s: &str) -> &str {
    let rest = s.strip_prefix(' ').unwrap_or(s);
    match rest.as_bytes() {
        [first, .., last] if first.is_ascii_graphic() && last.is_ascii_graphic() => rest,
        _ => rest.trim(),
    }
}

/// Expand a compact header name to its canonical long form.
///
/// Single-character names are looked up in the compact header mapping table.
/// Multi-character names in exact canonical casing borrow a static string
/// (real traffic overwhelmingly uses canonical case — this removes one heap
/// allocation per header on the hot path); any other casing is returned
/// as-is, preserving the original (see
/// `non_canonical_case_header_name_is_preserved`).
///
/// Crate-visible so the filter DSL's `header.<name>` expands a compact name
/// through the SAME table that shaped every stored [`SipHeader::name`]: the
/// two sides then compare long form to long form, and a letter this table does
/// not know stays itself on both.
pub(crate) fn expand_compact_header(name: &str) -> Cow<'static, str> {
    if name.len() == 1 {
        let ch = name.as_bytes()[0].to_ascii_lowercase();
        for &(compact, long) in COMPACT_HEADERS {
            if ch == compact {
                return Cow::Borrowed(long);
            }
        }
    }
    match canonical_header_name(name) {
        Some(canonical) => Cow::Borrowed(canonical),
        None => Cow::Owned(name.to_string()),
    }
}

/// Exact-match (case-sensitive) table of common long-form header names,
/// returning the `'static` canonical string so [`SipHeader::name`] can
/// borrow instead of allocating. Deliberately NOT case-insensitive: a
/// non-canonical casing must round-trip unchanged.
///
/// The length is looked at first, so a name is compared with the few names as
/// long as it is, not with all of them. A name filed under the wrong length is
/// never found; `equivalence_tests` checks every entry.
fn canonical_header_name(name: &str) -> Option<&'static str> {
    /// The one of these names that `name` is.
    macro_rules! known {
        ($($known:literal),+) => {
            match name {
                $($known => Some($known),)+
                _ => None,
            }
        };
    }
    match name.len() {
        2 => known!("To"),
        3 => known!("Via"),
        4 => known!("From", "CSeq", "Date", "RSeq", "RAck"),
        5 => known!("Allow", "Route", "Event"),
        6 => known!("Min-SE", "Accept", "Server", "Reason"),
        7 => known!(
            "Call-ID", "Contact", "Require", "Expires", "Subject", "Warning", "Privacy"
        ),
        8 => known!("Refer-To", "Identity"),
        9 => known!("Supported", "Diversion", "Timestamp"),
        10 => known!("User-Agent"),
        11 => known!("Referred-By"),
        12 => known!(
            "Max-Forwards",
            "Content-Type",
            "Record-Route",
            "Allow-Events",
            "Organization"
        ),
        13 => known!("Authorization"),
        14 => known!("Content-Length", "Accept-Contact", "Reject-Contact"),
        15 => known!("Session-Expires"),
        16 => known!("WWW-Authenticate"),
        18 => known!("Proxy-Authenticate", "Subscription-State"),
        19 => known!(
            "Proxy-Authorization",
            "P-Asserted-Identity",
            "Request-Disposition"
        ),
        _ => None,
    }
}

/// Find the position of the first `\r\n` in `data`, or `None` if absent.
///
/// Canonical CRLF scanner for the `sip` module; also used by the first-line
/// sniffer in [`super::is_sip_message`].
pub(super) fn find_crlf(data: &[u8]) -> Option<usize> {
    // SIMD \r search, then verify the following \n — byte-identical to the old
    // windows(2) scan (bare \r is skipped; a trailing \r returns None).
    let mut start = 0;
    while let Some(i) = memchr::memchr(b'\r', &data[start..]) {
        let abs = start + i;
        if data.get(abs + 1) == Some(&b'\n') {
            return Some(abs);
        }
        start = abs + 1;
    }
    None
}

#[cfg(test)]
mod equivalence_tests;

/// Parity tests pinning the memchr-based `find_crlf` to a scalar reference.
#[cfg(test)]
mod find_crlf_tests {
    use super::find_crlf;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;
    // The memchr-based find_crlf must be byte-identical to a scalar windows(2)
    // scan across the adversarial boundary cases.
    /// Reference implementation: naive `windows(2)` scan for `\r\n` in `data`.
    fn scalar(data: &[u8]) -> Option<usize> {
        data.windows(2).position(|w| w == b"\r\n")
    }
    /// `find_crlf` matches the scalar reference on adversarial boundary cases.
    #[test]
    fn parity_with_scalar() -> Result<(), TestError> {
        let cases: &[&[u8]] = &[
            b"",
            b"\r",
            b"\n",
            b"\r\n",
            b"abc\r\n",
            b"a\rb\r\nc",  // bare \r before the real \r\n
            b"line\r",     // trailing \r, no \n
            b"x\r\ny\r\n", // first match only
            b"\x00\r\n",   // embedded NUL
            b"no crlf here",
            b"a\n\rb\r\n", // \n\r (not \r\n) then \r\n
        ];
        for c in cases {
            assert_eq!(find_crlf(c), scalar(c), "mismatch on {c:?}");
        }
        Ok(())
    }
}

// ── Tests ────────────────────────────────────────────────────────────

/// Tests covering first-line parsing, header handling (folding, compact
/// forms, duplicates, casing), body extraction, malformed input, and the
/// security caps on header size/count.
#[cfg(test)]
mod tests {

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;
    /// A response with an empty Reason-Phrase parses.
    ///
    /// [RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1): `Status-Line = SIP-Version SP Status-Code SP
    /// Reason-Phrase CRLF` and `Reason-Phrase = *(reserved / unreserved /
    /// escaped / UTF8-NONASCII / UTF8-CONT / SP / HTAB)` — the `*` permits
    /// zero characters. [RFC 4475 section 3.1.1.13](https://www.rfc-editor.org/rfc/rfc4475.html#section-3.1.1.13) leaves nothing to interpretation:
    /// "This well-formed response contains no reason phrase. A parser must
    /// accept this message. The space character after the reason code is
    /// required."
    ///
    /// The defect: `parse_first_line` opened with `line.trim()`, which removed
    /// that required trailing SP; `find(' ')` then failed and the entire
    /// response was discarded. At the default log level nothing was printed, so
    /// a capture simply lost every such response.
    #[test]
    fn a_response_with_an_empty_reason_phrase_is_accepted() -> Result<(), TestError> {
        let parsed = parse_first_line("SIP/2.0 100 ")
            .map_err(|e| format!("RFC 4475 3.1.1.13 must parse: {e:?}"))?;
        assert!(!parsed.is_request);
        assert_eq!(parsed.status_code, Some(100));
        assert_eq!(
            parsed.reason.as_deref(),
            Some(""),
            "an empty phrase, not a missing one"
        );
        Ok(())
    }

    /// A status-line with no SP after the code at all still parses.
    ///
    /// Stricter reading: `SIP/2.0 100` omits the SP the RFC requires, so it is
    /// malformed. sipnab is a passive analyzer and its documented posture is to
    /// report what was on the wire rather than to refuse it — the same
    /// tolerance `parse_first_line` already applies to multiple spaces in a
    /// request-line. Pinned so the choice is deliberate rather than accidental.
    #[test]
    fn a_status_line_missing_the_required_space_is_still_read() -> Result<(), TestError> {
        let parsed = parse_first_line("SIP/2.0 486").map_err(|e| format!("tolerated: {e:?}"))?;
        assert_eq!(parsed.status_code, Some(486));
        assert_eq!(parsed.reason.as_deref(), Some(""));
        Ok(())
    }

    /// An ordinary response is unchanged.
    ///
    /// The regression guard: every capture is mostly these, and the fix
    /// touched the line that parses all of them.
    #[test]
    fn an_ordinary_reason_phrase_still_parses() -> Result<(), TestError> {
        let parsed =
            parse_first_line("SIP/2.0 486 Busy Here").map_err(|e| format!("parses: {e:?}"))?;
        assert_eq!(parsed.status_code, Some(486));
        assert_eq!(parsed.reason.as_deref(), Some("Busy Here"));
        Ok(())
    }

    /// A UTF-8 reason phrase survives, empty-phrase handling notwithstanding.
    ///
    /// [RFC 4475 section 3.1.1.12](https://www.rfc-editor.org/rfc/rfc4475.html#section-3.1.1.12) (`unreason`) carries a Cyrillic phrase, and
    /// `Reason-Phrase` admits `UTF8-NONASCII`. Slicing by byte index near a
    /// multi-byte character is exactly where a fix like this goes wrong.
    #[test]
    fn a_utf8_reason_phrase_survives() -> Result<(), TestError> {
        let parsed =
            parse_first_line("SIP/2.0 200 Всё хорошо").map_err(|e| format!("parses: {e:?}"))?;
        assert_eq!(parsed.reason.as_deref(), Some("Всё хорошо"));
        Ok(())
    }

    /// `COMPACT_HEADERS` matches the IANA registry exactly.
    ///
    /// Nineteen header fields have a registered single-letter alias, and
    /// [RFC 3261 section 7.3.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.3) makes the two forms exactly equivalent. So the
    /// parser reads both, and a check finds a header whichever form the sender
    /// used. `docs/design/compact-headers-spec.md` lists the forms and the
    /// parts of the program that read them.
    ///
    /// The table is hand-maintained with RFC numbers in trailing comments, and
    /// nothing tied it to the registry. It happens to be right; this keeps it
    /// right. The expected set is the `compact` column of
    /// <https://www.iana.org/assignments/sip-parameters/sip-parameters-2.csv>,
    /// mirrored in `docs/sip-header-fields.md`.
    #[test]
    fn compact_headers_match_the_iana_registry() -> Result<(), TestError> {
        const REGISTRY: [(u8, &str); 19] = [
            (b'a', "Accept-Contact"),
            (b'b', "Referred-By"),
            (b'c', "Content-Type"),
            (b'd', "Request-Disposition"),
            (b'e', "Content-Encoding"),
            (b'f', "From"),
            (b'i', "Call-ID"),
            (b'j', "Reject-Contact"),
            (b'k', "Supported"),
            (b'l', "Content-Length"),
            (b'm', "Contact"),
            (b'o', "Event"),
            (b'r', "Refer-To"),
            (b's', "Subject"),
            (b't', "To"),
            (b'u', "Allow-Events"),
            (b'v', "Via"),
            (b'x', "Session-Expires"),
            (b'y', "Identity"),
        ];
        let mut ours: Vec<(u8, &str)> = COMPACT_HEADERS.to_vec();
        let mut want: Vec<(u8, &str)> = REGISTRY.to_vec();
        ours.sort_unstable();
        want.sort_unstable();
        assert_eq!(
            ours,
            want,
            "COMPACT_HEADERS disagrees with the IANA registry. Missing: {:?}; \
             not registered: {:?}",
            want.iter()
                .filter(|e| !ours.contains(e))
                .collect::<Vec<_>>(),
            ours.iter()
                .filter(|e| !want.contains(e))
                .collect::<Vec<_>>(),
        );

        // And every one of them actually expands through the parser, which is
        // the property the table exists for — a correct table wired to nothing
        // would pass the comparison above.
        for (c, long) in REGISTRY {
            assert_eq!(
                expand_compact_header(&(c as char).to_string()),
                long,
                "compact `{}` does not expand to {long}",
                c as char
            );
        }
        Ok(())
    }

    use super::*;
    use std::net::Ipv4Addr;

    /// Fixed 127.0.0.1 address used for all test messages.
    fn localhost_v4() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// Fixed capture timestamp (2024-06-15 12:00:00 UTC) used in tests.
    fn ts() -> DateTime<Utc> {
        chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_718_452_800) // 2024-06-15T12:00:00Z
    }

    use crate::test_utils::build_sip_message as build_sip;

    /// A full RFC 3261 example INVITE parses with all fields extracted.
    #[test]
    fn parse_invite_request() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@biloxi.example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP pc33.atlanta.example.com;branch=z9hG4bK776asdhds",
                "Max-Forwards: 70",
                "To: Bob <sip:bob@biloxi.example.com>",
                "From: Alice <sip:alice@atlanta.example.com>;tag=1928301774",
                "Call-ID: a84b4c76e66710@pc33.atlanta.example.com",
                "CSeq: 314159 INVITE",
                "Contact: <sip:alice@pc33.atlanta.example.com>",
                "Content-Type: application/sdp",
                "Content-Length: 4",
            ],
            b"test",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse INVITE: {e:?}"))?;

        assert!(sip.is_request);
        assert_eq!(sip.method, Some(SipMethod::Invite));
        assert_eq!(
            sip.request_uri.as_deref(),
            Some("sip:bob@biloxi.example.com")
        );
        assert!(sip.status_code.is_none());
        assert!(sip.reason.is_none());
        assert_eq!(
            sip.call_id(),
            Some("a84b4c76e66710@pc33.atlanta.example.com")
        );
        assert_eq!(
            sip.from_header(),
            Some("Alice <sip:alice@atlanta.example.com>;tag=1928301774")
        );
        assert_eq!(sip.to_header(), Some("Bob <sip:bob@biloxi.example.com>"));
        assert_eq!(sip.contact(), Some("<sip:alice@pc33.atlanta.example.com>"));
        assert_eq!(sip.content_type(), Some("application/sdp"));
        assert_eq!(sip.body[..], b"test"[..]);
        assert!(!sip.parse_error);
        Ok(())
    }

    /// A 200 OK status-line parses with code/reason and no request fields.
    #[test]
    fn parse_200_ok_response() -> Result<(), TestError> {
        let msg = build_sip(
            "SIP/2.0 200 OK",
            &[
                "Via: SIP/2.0/UDP pc33.atlanta.example.com;branch=z9hG4bK776asdhds",
                "To: Bob <sip:bob@biloxi.example.com>;tag=a6c85cf",
                "From: Alice <sip:alice@atlanta.example.com>;tag=1928301774",
                "Call-ID: a84b4c76e66710@pc33.atlanta.example.com",
                "CSeq: 314159 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse 200 OK: {e:?}"))?;

        assert!(!sip.is_request);
        assert_eq!(sip.status_code, Some(200));
        assert_eq!(sip.reason.as_deref(), Some("OK"));
        assert!(sip.method.is_none());
        assert!(sip.request_uri.is_none());
        assert!(!sip.parse_error);
        Ok(())
    }

    /// Core RFC 3261 compact forms (v/f/t/i/m/l) expand to long names.
    #[test]
    fn compact_headers() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "v: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK123",
                "f: Alice <sip:alice@example.com>;tag=abc",
                "t: Bob <sip:bob@example.com>",
                "i: call-id-12345@example.com",
                "m: <sip:alice@10.0.0.1>",
                "l: 0",
            ],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse compact headers: {e:?}"))?;

        assert_eq!(sip.call_id(), Some("call-id-12345@example.com"));
        assert_eq!(
            sip.from_header(),
            Some("Alice <sip:alice@example.com>;tag=abc")
        );
        assert_eq!(sip.to_header(), Some("Bob <sip:bob@example.com>"));
        assert_eq!(sip.contact(), Some("<sip:alice@10.0.0.1>"));

        // Verify internal name expansion
        assert!(sip.headers.iter().any(|h| h.name == "Call-ID"));
        assert!(sip.headers.iter().any(|h| h.name == "Via"));
        assert!(sip.headers.iter().any(|h| h.name == "From"));
        assert!(sip.headers.iter().any(|h| h.name == "To"));
        assert!(sip.headers.iter().any(|h| h.name == "Contact"));
        assert!(sip.headers.iter().any(|h| h.name == "Content-Length"));
        Ok(())
    }

    /// All nine IANA extension compact forms expand, case-insensitively.
    #[test]
    fn extension_compact_headers_expand() -> Result<(), TestError> {
        // All nine IANA-registered extension compact forms (beyond the RFC
        // 3261 core ten), in mixed case to pin case-insensitive matching:
        // a=Accept-Contact, b=Referred-By, d=Request-Disposition,
        // j=Reject-Contact, o=Event, r=Refer-To, u=Allow-Events,
        // x=Session-Expires, y=Identity.
        let msg = build_sip(
            "REFER sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK1",
                "From: <sip:alice@example.com>;tag=a",
                "To: <sip:bob@example.com>",
                "Call-ID: compact-ext@test",
                "CSeq: 1 REFER",
                "a: *;require",
                "B: <sip:referrer@example.com>",
                "d: no-fork",
                "j: *;class=\"business\"",
                "o: dialog",
                "R: <sip:target@example.com>",
                "u: dialog, message-summary",
                "X: 1800;refresher=uac",
                "y: dummy.jwt.value",
                "Content-Length: 0",
            ],
            b"",
        );
        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        for name in [
            "Accept-Contact",
            "Referred-By",
            "Request-Disposition",
            "Reject-Contact",
            "Event",
            "Refer-To",
            "Allow-Events",
            "Session-Expires",
            "Identity",
        ] {
            assert!(
                sip.headers.iter().any(|h| h.name == name),
                "compact form for `{name}` not expanded"
            );
        }
        // No single-letter names may remain.
        assert!(
            !sip.headers.iter().any(|h| h.name.len() == 1),
            "unexpanded single-letter header remains"
        );
        assert_eq!(sip.header("Refer-To"), Some("<sip:target@example.com>"));
        Ok(())
    }

    /// Single-letter headers with no registered compact form pass through.
    #[test]
    fn unknown_single_letter_headers_keep_their_name() -> Result<(), TestError> {
        // Letters with no registered compact form must pass through as-is.
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "Call-ID: unknown-compact@test",
                "z: mystery",
                "q: 0.7",
                "Content-Length: 0",
            ],
            b"",
        );
        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert!(sip.headers.iter().any(|h| h.name == "z"));
        assert!(sip.headers.iter().any(|h| h.name == "q"));
        Ok(())
    }

    /// Mixed long-form and compact duplicates both survive under one name.
    #[test]
    fn mixed_long_and_compact_duplicates_are_both_kept() -> Result<(), TestError> {
        // RFC 3261 §7.3.3: forms may be mixed freely in one message; both
        // instances of a repeated header must survive under the long name.
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP proxy1.example.com;branch=z9hG4bK1",
                "v: SIP/2.0/UDP proxy2.example.com;branch=z9hG4bK2",
                "Call-ID: mixed-forms@test",
                "Content-Length: 0",
            ],
            b"",
        );
        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        let vias: Vec<_> = sip.headers.iter().filter(|h| h.name == "Via").collect();
        assert_eq!(vias.len(), 2, "both Via instances must be kept");
        assert!(vias[0].value.contains("proxy1"));
        assert!(vias[1].value.contains("proxy2"));
        Ok(())
    }

    /// Non-canonical header-name casing (e.g. "VIA") is preserved verbatim.
    #[test]
    fn non_canonical_case_header_name_is_preserved() -> Result<(), TestError> {
        // Pins WS4.1's canonical-name table to exact-match only: "VIA" must
        // survive as "VIA" (lookups are case-insensitive anyway), never get
        // rewritten to "Via".
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "VIA: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK123",
                "CALL-id: weird-case@example.com",
                "Content-Length: 0",
            ],
            b"",
        );
        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert!(sip.headers.iter().any(|h| h.name == "VIA"));
        assert!(!sip.headers.iter().any(|h| h.name == "Via"));
        assert!(sip.headers.iter().any(|h| h.name == "CALL-id"));
        // Case-insensitive lookup still resolves it.
        assert_eq!(sip.call_id(), Some("weird-case@example.com"));
        Ok(())
    }

    /// An orphan continuation line before any header is dropped.
    #[test]
    fn leading_continuation_line_produces_no_header() -> Result<(), TestError> {
        // A continuation (SP-prefixed) line with no header before it must be
        // dropped, not parsed into a bogus header.
        let msg = b"INVITE sip:bob@example.com SIP/2.0\r\n \
orphan-continuation\r\n\
Call-ID: orphan-fold@example.com\r\n\
Content-Length: 0\r\n\
\r\n";
        let sip = parse_sip(
            msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert_eq!(sip.call_id(), Some("orphan-fold@example.com"));
        assert!(
            !sip.headers
                .iter()
                .any(|h| h.value.contains("orphan-continuation"))
        );
        Ok(())
    }

    /// A truncated trailing continuation still folds, with parse_error set.
    #[test]
    fn trailing_continuation_without_crlf_still_folds() -> Result<(), TestError> {
        // Message truncated mid-fold: the SP-prefixed remainder (no trailing
        // CRLF) must still fold into the pending header, with parse_error set.
        let msg = b"INVITE sip:bob@example.com SIP/2.0\r\n\
Call-ID: trunc-fold@example.com\r\n\
Subject: first-part\r\n continued-tail";
        let sip = parse_sip(
            msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert!(sip.parse_error, "truncated message must set parse_error");
        let subject = sip
            .headers
            .iter()
            .find(|h| h.name == "Subject")
            .ok_or("subject parsed")?;
        assert_eq!(subject.value, "first-part continued-tail");
        Ok(())
    }

    /// Every test that can move the process-global oversize counter is
    /// serialized on one key.
    ///
    /// `oversize_headers_dropped` is a process statistic, which is right for
    /// the product and hostile to a test asserting an exact count: the reset
    /// and the read are two operations, and any test parsing an over-cap
    /// header in parallel lands between them. On 2026-09-10 one did, and
    /// `an_oversize_header_is_counted_and_an_ordinary_one_is_not` read 45
    /// where it had just reset to 0.
    ///
    /// Serializing only the test that reads the counter would not be enough —
    /// the races come from the tests that WRITE it. So the rule is derived
    /// from the source: a test that names the counter or builds a header over
    /// the cap must carry the key. Integration tests cannot race with these,
    /// running in their own process.
    #[test]
    fn every_test_that_moves_the_oversize_counter_is_serialized() -> Result<(), TestError> {
        let src = include_str!("parser.rs");
        // Split on the attribute so each chunk is one test function, and the
        // key (when present) sits at its head.
        // Each marker is counted separately, and each must match something.
        // A single total cannot tell "one matcher died" from "all three are
        // alive": blinding the first one left the other two matching three
        // tests, and a `>= 3` check stayed green over a gate that had lost a
        // third of its reach.
        const MARKERS: [&str; 3] = [
            "oversize_headers_dropped",
            "DEFAULT_MAX_HEADER_LINE_LEN + ",
            "MAX_HEADER_LINE_LEN (8KB) cap",
        ];
        let mut unserialized = Vec::new();
        let mut hits = [0usize; MARKERS.len()];
        for chunk in src.split("    #[test]\n") {
            let body = chunk.split("\n    /// ").next().unwrap_or(chunk);
            let mut moves_it = false;
            for (i, marker) in MARKERS.iter().enumerate() {
                if body.contains(marker) {
                    moves_it = true;
                    hits[i] += 1;
                }
            }
            if !moves_it {
                continue;
            }
            // This gate names every marker in its own body, so it matches all
            // of them while moving nothing. Skipped by name rather than by a
            // cleverer scan: the alternative is a matcher that could stop
            // seeing a real test.
            if body.contains("fn every_test_that_moves_the_oversize_counter_is_serialized(") {
                for h in &mut hits {
                    *h = h.saturating_sub(1);
                }
                continue;
            }
            if !body.starts_with("    #[serial_test::serial(oversize_headers)]") {
                let name = body
                    .lines()
                    .find(|l| l.trim_start().starts_with("fn "))
                    .unwrap_or("<unnamed>")
                    .trim();
                unserialized.push(name.to_string());
            }
        }
        for (i, marker) in MARKERS.iter().enumerate() {
            assert!(
                hits[i] > 0,
                "the marker {marker:?} matches no test in this file, so that \
                 third of the scan is switched off and nothing would say so"
            );
        }
        assert!(
            unserialized.is_empty(),
            "these tests move the process-global oversize counter without the \
             serial key, so they can land between another test's reset and its \
             read: {unserialized:?}"
        );
        Ok(())
    }

    /// A single *unfolded* header line longer than `MAX_HEADER_LINE_LEN` is
    /// rejected (parse_error set, header dropped), not accepted whole — the
    /// cap must bound unfolded lines, not only folded continuations.
    #[test]
    #[serial_test::serial(oversize_headers)]
    fn oversized_unfolded_header_line_rejected() -> Result<(), TestError> {
        let big_value = "A".repeat(DEFAULT_MAX_HEADER_LINE_LEN + 100);
        let raw = format!("Subject: {big_value}\r\nCall-ID: ok@example.com\r\n\r\n");
        let (headers, _body, parse_error) = parse_headers_and_body(raw.as_bytes(), 0);
        assert!(
            parse_error,
            "oversized unfolded header must set parse_error"
        );
        assert!(
            !headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("Subject")),
            "oversized unfolded header must not be stored"
        );
        // A normal header after the rejected one still parses.
        assert!(
            headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("Call-ID")),
            "a following normal header must still parse"
        );
        Ok(())
    }

    /// An over-long last line with no CRLF after it is dropped, and the
    /// header before it is stored once. The unterminated path flushed the
    /// previous header but kept it as the pending line, so the end-of-input
    /// flush stored it a second time.
    #[test]
    #[serial_test::serial(oversize_headers)]
    fn an_oversize_unterminated_last_line_does_not_repeat_the_header_before_it()
    -> Result<(), TestError> {
        let big_value = "A".repeat(DEFAULT_MAX_HEADER_LINE_LEN + 100);
        let raw = format!("Call-ID: ok@example.com\r\nSubject: {big_value}");
        let (headers, _body, parse_error) = parse_headers_and_body(raw.as_bytes(), 0);
        assert!(parse_error, "a message with no blank line is incomplete");
        let call_ids = headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("Call-ID"))
            .count();
        assert_eq!(call_ids, 1, "the header before the dropped line repeated");
        assert!(
            !headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("Subject")),
            "the over-long line must be dropped"
        );
        Ok(())
    }

    /// A SP-folded Via header ([RFC 3261 section 7.3.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.1)) is unfolded into one value.
    #[test]
    fn header_folding() -> Result<(), TestError> {
        // RFC 3261 SS7.3.1: continuation line starts with SP
        let msg = b"INVITE sip:bob@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP first.example.com\r\n \
;branch=z9hG4bKnashds\r\n\
Call-ID: folding-test@example.com\r\n\
Content-Length: 0\r\n\
\r\n";

        let sip = parse_sip(
            msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse folded headers: {e:?}"))?;

        let via = sip.via_headers();
        assert_eq!(via.len(), 1);
        assert!(
            via[0].contains("first.example.com") && via[0].contains(";branch=z9hG4bKnashds"),
            "Folded Via should be unfolded: got '{}'",
            via[0]
        );
        Ok(())
    }

    /// Three Via headers are all kept, in message order.
    #[test]
    fn multiple_via_headers() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP proxy2.example.com;branch=z9hG4bK222",
                "Via: SIP/2.0/UDP proxy1.example.com;branch=z9hG4bK111",
                "Via: SIP/2.0/UDP client.example.com;branch=z9hG4bK000",
                "Call-ID: multi-via@example.com",
                "Content-Length: 0",
            ],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse multiple Via: {e:?}"))?;

        let vias = sip.via_headers();
        assert_eq!(vias.len(), 3);
        assert!(vias[0].contains("proxy2"));
        assert!(vias[1].contains("proxy1"));
        assert!(vias[2].contains("client"));
        Ok(())
    }

    /// `CSeq: 1 INVITE` splits into sequence number and method.
    #[test]
    fn cseq_parsing() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &["CSeq: 1 INVITE", "Content-Length: 0"],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse CSeq: {e:?}"))?;

        let (num, method) = sip.cseq().ok_or("CSeq should be present")?;
        assert_eq!(num, 1);
        assert_eq!(method, "INVITE");
        Ok(())
    }

    /// A body exactly matching Content-Length parses cleanly.
    #[test]
    fn body_matches_content_length() -> Result<(), TestError> {
        let body = b"v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\n";
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[&format!("Content-Length: {}", body.len())],
            body,
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse body: {e:?}"))?;

        assert_eq!(sip.body[..], body[..]);
        assert!(!sip.parse_error);
        Ok(())
    }

    /// The user part is extracted from the From URI.
    #[test]
    fn from_user_extraction() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:1002@example.com SIP/2.0",
            &["From: <sip:1001@example.com>;tag=abc", "Content-Length: 0"],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert_eq!(sip.from_user(), Some("1001".to_string()));
        Ok(())
    }

    /// The user part is extracted from the To URI.
    #[test]
    fn to_user_extraction() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:1002@example.com SIP/2.0",
            &["To: <sip:1002@example.com>", "Content-Length: 0"],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert_eq!(sip.to_user(), Some("1002".to_string()));
        Ok(())
    }

    /// A message with no blank-line separator still yields a partial parse
    /// with parse_error set.
    #[test]
    fn malformed_truncated_message() -> Result<(), TestError> {
        // Has a first line and one header but no \r\n\r\n separator
        let msg = b"INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP x\r\n";

        let sip = parse_sip(
            msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("partial parse should succeed: {e:?}"))?;

        assert!(sip.is_request);
        assert_eq!(sip.method, Some(SipMethod::Invite));
        assert!(sip.parse_error);
        assert!(sip.body.is_empty());
        Ok(())
    }

    /// Binary garbage with no SIP first line returns an error.
    #[test]
    fn malformed_binary_garbage() -> Result<(), TestError> {
        let garbage: Vec<u8> = vec![0xFF, 0xFE, 0x00, 0x01, 0x80, 0x90, 0xA0, 0xB0];
        let result = parse_sip(
            &garbage,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        );
        assert!(result.is_err(), "Binary garbage should return an error");
        Ok(())
    }

    /// Headers ending without a blank line parse with an empty body and
    /// parse_error set.
    #[test]
    fn malformed_missing_body_separator() -> Result<(), TestError> {
        // Headers end with \r\n but no blank line separator
        let msg = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP host\r\nContent-Length: 0\r\n";

        let sip = parse_sip(
            msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse with empty body: {e:?}"))?;

        assert!(!sip.is_request);
        assert_eq!(sip.status_code, Some(200));
        assert!(sip.body.is_empty());
        assert!(sip.parse_error);
        Ok(())
    }

    /// An HTTP request is rejected as not SIP.
    #[test]
    fn non_sip_data() -> Result<(), TestError> {
        let msg = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let result = parse_sip(
            msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            80,
            80,
            TransportProto::Tcp,
        );
        assert!(result.is_err());
        Ok(())
    }

    /// `header()` lookups match regardless of the queried name's casing.
    #[test]
    fn case_insensitive_header_lookup() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &["Call-ID: test-case@example.com", "Content-Length: 0"],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        assert_eq!(sip.header("call-id"), Some("test-case@example.com"));
        assert_eq!(sip.header("CALL-ID"), Some("test-case@example.com"));
        assert_eq!(sip.header("Call-Id"), Some("test-case@example.com"));
        Ok(())
    }

    /// Empty input returns an error rather than a message.
    #[test]
    fn empty_data_returns_error() -> Result<(), TestError> {
        let result = parse_sip(
            b"",
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        );
        assert!(result.is_err());
        Ok(())
    }

    /// From and To `tag` parameters are extracted.
    #[test]
    fn from_tag_extraction() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: Alice <sip:alice@example.com>;tag=from-tag-123",
                "To: Bob <sip:bob@example.com>;tag=to-tag-456",
                "Content-Length: 0",
            ],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        assert_eq!(sip.from_tag(), Some("from-tag-123"));
        assert_eq!(sip.to_tag(), Some("to-tag-456"));
        Ok(())
    }

    /// `user_agent()` falls back to the Server header on responses.
    #[test]
    fn user_agent_fallback_to_server() -> Result<(), TestError> {
        let msg = build_sip(
            "SIP/2.0 200 OK",
            &["Server: sipnab/0.1", "Content-Length: 0"],
            b"",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        assert_eq!(sip.user_agent(), Some("sipnab/0.1"));
        Ok(())
    }

    /// An HTAB-folded header ([RFC 3261 section 7.3.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.1)) is unfolded like SP.
    #[test]
    fn header_folding_with_tab() -> Result<(), TestError> {
        // RFC 3261 SS7.3.1: continuation line starts with HTAB
        let msg = b"INVITE sip:bob@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP host.example.com\r\n\
\t;branch=z9hG4bKtab\r\n\
Content-Length: 0\r\n\
\r\n";

        let sip = parse_sip(
            msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse tab-folded header: {e:?}"))?;

        let via = sip.via_headers();
        assert_eq!(via.len(), 1);
        assert!(via[0].contains(";branch=z9hG4bKtab"));
        Ok(())
    }

    /// A body shorter than the declared Content-Length sets parse_error but
    /// keeps the bytes that are present.
    #[test]
    fn body_shorter_than_content_length_sets_parse_error() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &["Content-Length: 100"],
            b"short",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse with error flag: {e:?}"))?;

        assert!(sip.parse_error);
        assert_eq!(sip.body[..], b"short"[..]);
        Ok(())
    }

    /// A body separator with ZERO body bytes but a non-zero Content-Length is
    /// truncated and must set parse_error. The short-body check skipped the
    /// case where there were no body bytes at all (`pos == data.len()`).
    #[test]
    fn empty_body_shorter_than_content_length_sets_parse_error() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &["Content-Length: 100"],
            b"",
        );
        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse with error flag: {e:?}"))?;
        assert!(
            sip.parse_error,
            "a separator with zero body but Content-Length: 100 is truncated"
        );
        Ok(())
    }

    // ── Oversized and odd headers ────────────────────────────────────

    /// ~50KB of folded continuation lines is capped at the 8KB line limit
    /// with parse_error set (no unbounded allocation).
    #[test]
    #[serial_test::serial(oversize_headers)]
    fn header_folding_capped_at_8kb() -> Result<(), TestError> {
        // Construct a Via header followed by 500 continuation lines of ~100
        // bytes each, totaling ~50KB of folded content. The parser must not
        // allocate an unbounded string — the MAX_HEADER_LINE_LEN (8KB) cap
        // should kick in and set parse_error.
        let padding: String = "x".repeat(97); // 97 chars + " " prefix + CRLF overhead ≈ 100 bytes
        let mut raw = Vec::new();
        raw.extend_from_slice(b"INVITE sip:bob@example.com SIP/2.0\r\n");
        raw.extend_from_slice(b"Via: SIP/2.0/UDP host.example.com\r\n");
        for _ in 0..500 {
            raw.extend_from_slice(b" ");
            raw.extend_from_slice(padding.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"Content-Length: 0\r\n");
        raw.extend_from_slice(b"\r\n");

        let sip = parse_sip(
            &raw,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse without panic: {e:?}"))?;

        assert!(
            sip.parse_error,
            "parse_error should be set when folding exceeds 8KB"
        );

        // The Via value must be truncated, not the full ~50KB
        let via = sip.via_headers();
        if !via.is_empty() {
            assert!(
                via[0].len() < DEFAULT_MAX_HEADER_LINE_LEN,
                "Via value should be truncated below {DEFAULT_MAX_HEADER_LINE_LEN} bytes, got {}",
                via[0].len()
            );
        }
        Ok(())
    }

    /// 300 headers are truncated to the 200-per-message cap.
    #[test]
    fn header_count_capped_at_200() -> Result<(), TestError> {
        // Send 300 headers; the parser must stop at MAX_HEADERS_PER_MESSAGE (200).
        let mut headers: Vec<String> = (1..=300)
            .map(|i| format!("X-Junk-{i:03}: value-{i}"))
            .collect();
        headers.push("Content-Length: 0".to_string());

        let header_refs: Vec<&str> = headers.iter().map(|s| s.as_str()).collect();
        let msg = build_sip("INVITE sip:bob@example.com SIP/2.0", &header_refs, b"");

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse with capped headers: {e:?}"))?;

        assert!(
            sip.headers.len() <= DEFAULT_MAX_HEADERS_PER_MESSAGE,
            "headers should be capped at {DEFAULT_MAX_HEADERS_PER_MESSAGE}, got {}",
            sip.headers.len()
        );
        Ok(())
    }

    /// CRLF embedded in a header value splits into a separate header instead
    /// of surviving inside the value (log-injection defense).
    #[test]
    fn crlf_injection_in_header_value_no_log_injection() -> Result<(), TestError> {
        // A malicious User-Agent embeds \r\n to try to inject a fake header.
        // The parser should treat the CRLF as a header boundary, so the
        // User-Agent value must NOT contain a newline.
        let raw = b"INVITE sip:bob@example.com SIP/2.0\r\n\
User-Agent: evil\r\n\
fake-header: injected\r\n\
Content-Length: 0\r\n\
\r\n";

        let sip = parse_sip(
            raw,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let ua = sip
            .header("User-Agent")
            .ok_or("User-Agent header should exist")?;

        assert!(
            !ua.contains('\n') && !ua.contains('\r'),
            "User-Agent value must not contain newlines, got: {ua:?}"
        );
        assert_eq!(ua, "evil", "User-Agent should be just 'evil'");

        // The CRLF should have been treated as a header boundary, creating
        // "fake-header" as a separate header.
        assert_eq!(
            sip.header("fake-header"),
            Some("injected"),
            "CRLF should split into a separate header, not embed in UA value"
        );
        Ok(())
    }

    /// Headers dropped past `MAX_HEADERS_PER_MESSAGE` must set parse_error so
    /// the silent truncation is visible, not swallowed.
    #[test]
    fn header_count_overflow_sets_parse_error() -> Result<(), TestError> {
        let mut headers: Vec<String> = (1..=300)
            .map(|i| format!("X-Junk-{i:03}: value-{i}"))
            .collect();
        headers.push("Content-Length: 0".to_string());
        let header_refs: Vec<&str> = headers.iter().map(|s| s.as_str()).collect();
        let msg = build_sip("INVITE sip:bob@example.com SIP/2.0", &header_refs, b"");

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        assert!(sip.headers.len() <= DEFAULT_MAX_HEADERS_PER_MESSAGE);
        assert!(
            sip.parse_error,
            "dropping headers past the cap must set parse_error"
        );
        Ok(())
    }

    /// A present-but-non-numeric Content-Length must set parse_error rather
    /// than being silently ignored (treated as absent), so a garbage length
    /// carries a signal. The body bytes present are still retained.
    #[test]
    fn non_numeric_content_length_sets_parse_error() -> Result<(), TestError> {
        let msg = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &["Content-Length: abc"],
            b"hello",
        );

        let sip = parse_sip(
            &msg,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        assert!(
            sip.parse_error,
            "non-numeric Content-Length must set parse_error"
        );
        assert_eq!(
            sip.body[..],
            b"hello"[..],
            "present body bytes must be retained, not dropped"
        );
        Ok(())
    }

    /// A request line with a double space after the method (RFC 3261 grammar
    /// is single-SP, but sloppy input is tolerated) must yield a trimmed
    /// Request-URI, not one with a leading space.
    #[test]
    fn request_uri_with_double_space_is_trimmed() -> Result<(), TestError> {
        let raw = b"INVITE  sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n";
        let sip = parse_sip(
            raw,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        assert!(sip.is_request);
        assert_eq!(sip.request_uri.as_deref(), Some("sip:x"));
        Ok(())
    }

    /// The version token must be SP-anchored: `ASIP/2.0` glued onto the URI is
    /// not a valid `SIP/2.0` version and the line must be rejected as NotSip,
    /// not accepted as a request via an unanchored `ends_with`.
    #[test]
    fn request_line_requires_space_before_version() -> Result<(), TestError> {
        let raw = b"INVITE sip:alice ASIP/2.0\r\nContent-Length: 0\r\n\r\n";
        let err = parse_sip(
            raw,
            ts(),
            localhost_v4(),
            localhost_v4(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .err()
        .ok_or("ASIP/2.0 must not parse as a SIP request")?;
        assert!(
            matches!(err, ParseError::NotSip { .. }),
            "expected NotSip, got {err:?}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod oversize_header_tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A header past the cap is dropped and COUNTED; an ordinary one is not.
    ///
    /// VAL13. The bytes cannot be kept -- the cap exists so one runaway line
    /// cannot be unfolded into memory -- so the count is the only way a reader
    /// learns their view of this message is partial. Before this, the drop
    /// reached the outside world as `parse_error`, which a bad `Content-Length`
    /// sets too, so nothing downstream could tell a withheld header from any
    /// other complaint.
    ///
    /// Both directions live in ONE test on purpose. The tally is
    /// process-global, so a separate negative control racing this one would
    /// reset the counter between this test's parse and its assertion --
    /// producing a failure that says nothing about the parser. Sequenced here,
    /// the control still does its job: a counter that incremented on every
    /// message would make every capture look lossy, which is this same defect
    /// pointed the other way.
    #[test]
    #[serial_test::serial(oversize_headers)]
    fn an_oversize_header_is_counted_and_an_ordinary_one_is_not() -> Result<(), TestError> {
        let ordinary = "INVITE sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1\r\n\
                        Call-ID: c1@192.0.2.1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";

        reset_oversize_headers_dropped();
        let _ = parse_headers_and_body(ordinary.as_bytes(), 0);
        assert_eq!(
            oversize_headers_dropped(),
            0,
            "nothing was over the cap, so nothing may be reported as dropped"
        );

        let huge = "X".repeat(DEFAULT_MAX_HEADER_LINE_LEN + 8);
        let msg = format!(
            "INVITE sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1\r\n\
             Call-ID: c1@192.0.2.1\r\nCSeq: 1 INVITE\r\nX-Huge: {huge}\r\n\
             Content-Length: 0\r\n\r\n"
        );
        reset_oversize_headers_dropped();
        let (headers, _, parse_error) = parse_headers_and_body(msg.as_bytes(), 0);

        assert!(
            !headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("X-Huge")),
            "the fixture is only meaningful while the header is actually dropped"
        );
        assert!(parse_error, "the drop still sets parse_error");
        assert_eq!(
            oversize_headers_dropped(),
            1,
            "the drop must be counted; parse_error alone cannot tell a withheld \
             header from a bad Content-Length"
        );
        Ok(())
    }
}

/// The parser refuses a message longer than any input path may deliver
/// (backlog IMPORT-V6 D17: "the parser has no cap").
#[cfg(test)]
mod message_cap_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    type TestError = Box<dyn std::error::Error>;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    /// A MESSAGE request of exactly `len` bytes (body padded).
    fn message_of(len: usize) -> Vec<u8> {
        let head_for = |body: usize| {
            format!(
                "MESSAGE sip:b@example.com SIP/2.0\r\nCall-ID: cap@example.com\r\nContent-Length: {body}\r\n\r\n"
            )
        };
        let mut body = len.saturating_sub(head_for(0).len());
        while head_for(body).len() + body > len {
            body -= 1;
        }
        let mut m = head_for(body).into_bytes();
        m.resize(len, b'z');
        m
    }

    fn parse(data: &[u8]) -> Result<SipMessage, ParseError> {
        parse_sip(
            data,
            chrono::DateTime::UNIX_EPOCH,
            IP,
            IP,
            5060,
            5060,
            TransportProto::Tcp,
        )
    }

    fn parse_bytes(data: &[u8]) -> Result<SipMessage, ParseError> {
        parse_sip_bytes(
            &bytes::Bytes::copy_from_slice(data),
            chrono::DateTime::UNIX_EPOCH,
            IP,
            IP,
            5060,
            5060,
            TransportProto::Tcp,
        )
    }

    fn too_long(r: Result<SipMessage, ParseError>) -> Option<(usize, usize)> {
        match r {
            Err(ParseError::TooLong { len, max, .. }) => Some((len, max)),
            _ => None,
        }
    }

    #[test]
    fn the_cap_is_at_least_a_udp_datagram() -> Result<(), TestError> {
        assert!(max_message_len() >= 65_535, "cap {}", max_message_len());
        Ok(())
    }

    #[test]
    fn the_cap_follows_the_reassembly_ceiling() -> Result<(), TestError> {
        assert!(
            max_message_len() >= crate::capture::reassembly::max_tcp_buffer(),
            "a message the reassembler keeps must parse"
        );
        Ok(())
    }

    #[test]
    fn the_fixture_is_exact() -> Result<(), TestError> {
        for len in [200, 65_535, 70_000] {
            assert_eq!(message_of(len).len(), len, "fixture of {len}");
        }
        Ok(())
    }

    #[test]
    fn a_small_message_parses() -> Result<(), TestError> {
        assert!(parse(&message_of(500)).is_ok(), "500 bytes");
        Ok(())
    }

    #[test]
    fn a_message_of_exactly_the_cap_parses() -> Result<(), TestError> {
        let m = message_of(max_message_len());
        assert!(parse(&m).is_ok(), "{} bytes", m.len());
        assert!(parse_bytes(&m).is_ok(), "{} bytes, zero-copy", m.len());
        Ok(())
    }

    #[test]
    fn one_byte_past_the_cap_is_refused() -> Result<(), TestError> {
        let cap = max_message_len();
        let m = message_of(cap + 1);
        assert_eq!(too_long(parse(&m)), Some((cap + 1, cap)), "parse_sip");
        Ok(())
    }

    #[test]
    fn one_byte_past_the_cap_is_refused_zero_copy() -> Result<(), TestError> {
        let cap = max_message_len();
        let m = message_of(cap + 1);
        assert_eq!(
            too_long(parse_bytes(&m)),
            Some((cap + 1, cap)),
            "parse_sip_bytes"
        );
        Ok(())
    }

    #[test]
    fn a_mebibyte_is_refused() -> Result<(), TestError> {
        let m = message_of(1 << 20);
        assert_eq!(
            too_long(parse(&m)),
            Some((1 << 20, max_message_len())),
            "1 MiB"
        );
        Ok(())
    }

    #[test]
    fn the_refusal_names_both_sizes() -> Result<(), TestError> {
        let cap = max_message_len();
        let err = parse(&message_of(cap + 10)).err().ok_or("refused")?;
        let text = err.to_string();
        assert!(text.contains(&(cap + 10).to_string()), "{text}");
        assert!(text.contains(&cap.to_string()), "{text}");
        assert!(text.contains("SIP message"), "{text}");
        Ok(())
    }

    #[test]
    fn empty_input_is_still_empty() -> Result<(), TestError> {
        assert!(matches!(parse(b""), Err(ParseError::Empty { .. })), "empty");
        Ok(())
    }

    #[test]
    fn oversized_garbage_is_refused_for_its_size() -> Result<(), TestError> {
        let junk = vec![b'z'; max_message_len() + 1];
        assert!(too_long(parse(&junk)).is_some(), "size first");
        Ok(())
    }
}
