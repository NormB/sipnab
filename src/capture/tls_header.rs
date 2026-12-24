// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The TLS record header, for the runs that hold no key as well as those that
//! do.
//!
//! Apart from [`super::tls`], which needs the `tls` feature, because the count
//! of records nobody read belongs to every build: one without decryption reads
//! none of them, and must be able to say so.

/// Longest record sipnab takes for one: 2^14 bytes of plaintext and the 2,048
/// bytes TLS 1.2 lets a cipher add
/// ([RFC 5246 section 6.2.3](https://www.rfc-editor.org/rfc/rfc5246.html#section-6.2.3)).
pub(super) const MAX_TLS_RECORD_LENGTH: u16 = 18432;

/// TLS record header size: content_type(1) + version(2) + length(2) = 5 bytes.
pub(super) const TLS_RECORD_HEADER_LEN: usize = 5;

/// The ApplicationData content type
/// ([RFC 8446 section 5.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1)).
const APPLICATION_DATA: u8 = 23;

/// Whether `b` is a recognized TLS content type.
pub(super) fn is_record_type(b: u8) -> bool {
    matches!(b, 20..=23)
}

/// Whether `v` looks like a version the record layer carries.
pub(super) fn is_plausible_version(v: u16) -> bool {
    matches!(v, 0x0300..=0x0304)
}

/// The record header at `offset` in `data`: content type byte, version and
/// declared length; `None` when the bytes there are not a record header.
///
/// The one rule for where a record begins, read by
/// `tls::parse_tls_records_with_consumed` and [`application_data_headers`].
pub(super) fn record_header_at(data: &[u8], offset: usize) -> Option<(u8, u16, u16)> {
    let header = data.get(offset..offset.checked_add(TLS_RECORD_HEADER_LEN)?)?;
    let content_type_byte = header[0];
    if !is_record_type(content_type_byte) {
        return None;
    }

    let version = u16::from_be_bytes([header[1], header[2]]);
    if !is_plausible_version(version) {
        return None;
    }

    let length = u16::from_be_bytes([header[3], header[4]]);
    if length > MAX_TLS_RECORD_LENGTH {
        return None;
    }
    // RFC 5246 §6.2.1: "Implementations MUST NOT send zero-length
    // fragments of Handshake, Alert, or ChangeCipherSpec content types."
    // RFC 8446 §5.1 repeats it for Handshake and says an Alert record
    // "MUST contain exactly one message".
    //
    // Three types, not four, and the omission is the RFC's: "Zero-length
    // fragments of Application data MAY be sent as they are potentially
    // useful as a traffic analysis countermeasure." Applying the rule to
    // all four would discard a countermeasure the specification invites.
    //
    // Worth refusing rather than merely recording, because this walk has
    // to decide where one record ends and the next begins from the header
    // alone. A shape no conformant peer emits is the only evidence
    // available at that offset.
    if length == 0 && matches!(content_type_byte, 20..=22) {
        return None;
    }
    Some((content_type_byte, version, length))
}

/// Count the ApplicationData record headers in one TCP segment.
///
/// For a run with no TLS key, which installs no decryptor and holds no
/// stream state: it lets the run say that the capture holds TLS records it
/// did not read. The walk starts at the first byte of the segment and follows
/// the declared lengths, so the count is a lower bound: a record that begins
/// in the middle of a segment, after the tail of a record from an earlier
/// segment, is not seen. A record whose header is in the segment and whose
/// body runs past its end is counted, because the header is the evidence.
///
/// # Returns
///
/// The number of ApplicationData headers found; 0 for a segment that does
/// not begin with a TLS record header.
#[must_use]
pub fn application_data_headers(segment: &[u8]) -> u64 {
    let mut count = 0;
    let mut offset = 0usize;
    while let Some((content_type_byte, _, length)) = record_header_at(segment, offset) {
        if content_type_byte == APPLICATION_DATA {
            count += 1;
        }
        offset += TLS_RECORD_HEADER_LEN + usize::from(length);
    }
    count
}

/// The registered name of a cipher suite sipnab does not decrypt, or `None`
/// for a code point not listed here.
///
/// Only for the line that says why a capture stayed unread, so it lists the
/// suites a SIP endpoint can negotiate and sipnab refuses: ChaCha20-Poly1305,
/// AES-CCM and the CBC suites, by their
/// [IANA names](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4).
#[must_use]
pub fn undecryptable_suite_name(code: u16) -> Option<&'static str> {
    Some(match code {
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0x1304 => "TLS_AES_128_CCM_SHA256",
        0x1305 => "TLS_AES_128_CCM_8_SHA256",
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCAA => "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0x000A => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0033 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x0039 => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        0x003C => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003D => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x0067 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        0x006B => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        0xC009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xC00A => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        0xC024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xC027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xC028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        _ => return None,
    })
}
