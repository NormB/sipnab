// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! TLS record layer parser and SSLKEYLOGFILE support.
//!
//! Provides parsing of TLS records from TCP payloads, heuristic TLS detection,
//! and NSS-format SSLKEYLOGFILE parsing for TLS session key extraction. The
//! actual decryption operations require a [`CryptoBackend`](crate::crypto::CryptoBackend)
//! implementation, which is stubbed in this phase.

use std::path::Path;

use anyhow::{Context, Result};

/// Maximum TLS record payload length (16384 + 2048 for expansion).
const MAX_TLS_RECORD_LENGTH: u16 = 18432;

/// Minimum TLS record header size: 1 (type) + 2 (version) + 2 (length).
const TLS_RECORD_HEADER_LEN: usize = 5;

/// A parsed TLS record from the record layer.
#[derive(Debug, Clone)]
pub struct TlsRecord {
    /// The content type of this record.
    pub content_type: TlsContentType,
    /// The protocol version declared in the record header.
    pub version: TlsVersion,
    /// The payload length in bytes.
    pub length: u16,
    /// The raw record payload (may be encrypted).
    pub payload: Vec<u8>,
}

/// TLS record content types (RFC 8446 Section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsContentType {
    /// Change Cipher Spec (20).
    ChangeCipherSpec,
    /// Alert (21).
    Alert,
    /// Handshake (22).
    Handshake,
    /// Application Data (23).
    ApplicationData,
    /// Unrecognized content type.
    Unknown(u8),
}

impl TlsContentType {
    /// Parse a content type byte into the enum variant.
    fn from_byte(b: u8) -> Self {
        match b {
            20 => Self::ChangeCipherSpec,
            21 => Self::Alert,
            22 => Self::Handshake,
            23 => Self::ApplicationData,
            _ => Self::Unknown(b),
        }
    }

    /// Returns `true` if this is a recognized TLS content type.
    fn is_valid(b: u8) -> bool {
        matches!(b, 20..=23)
    }
}

/// TLS protocol versions as declared in the record layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsVersion {
    /// TLS 1.0 (0x0301).
    Tls10,
    /// TLS 1.1 (0x0302).
    Tls11,
    /// TLS 1.2 (0x0303). Note: TLS 1.3 records also use 0x0303 in the record layer.
    Tls12,
    /// TLS 1.3 (0x0304). Only appears in the ClientHello supported_versions extension.
    Tls13,
    /// Unrecognized version.
    Unknown(u16),
}

impl TlsVersion {
    /// Parse a two-byte big-endian version into the enum variant.
    fn from_u16(v: u16) -> Self {
        match v {
            0x0301 => Self::Tls10,
            0x0302 => Self::Tls11,
            0x0303 => Self::Tls12,
            0x0304 => Self::Tls13,
            _ => Self::Unknown(v),
        }
    }

    /// Returns `true` if this looks like a plausible TLS version for the record layer.
    fn is_plausible(v: u16) -> bool {
        matches!(v, 0x0300..=0x0304)
    }
}

/// Parse TLS records from a TCP payload.
///
/// Returns a vec because one TCP segment may contain multiple TLS records
/// (record layer pipelining). Parsing stops when the remaining data is too
/// short for a record header or the declared length exceeds available data.
///
/// This parser is lenient: it stops on malformed data rather than returning
/// errors, because partial TLS data is common in packet captures. Discards
/// any trailing incomplete record — callers that need to hold those bytes
/// for a later call (e.g. across TCP segments) should use
/// [`parse_tls_records_with_consumed`] instead.
pub fn parse_tls_records(data: &[u8]) -> Vec<TlsRecord> {
    parse_tls_records_with_consumed(data).0
}

/// The record header at `offset` in `data`: content type byte, version and
/// declared length; `None` when the bytes there are not a record header.
///
/// The one rule for where a record begins, read by
/// [`parse_tls_records_with_consumed`] and [`application_data_headers`].
fn record_header_at(data: &[u8], offset: usize) -> Option<(u8, u16, u16)> {
    let header = data.get(offset..offset.checked_add(TLS_RECORD_HEADER_LEN)?)?;
    let content_type_byte = header[0];
    if !TlsContentType::is_valid(content_type_byte) {
        return None;
    }

    let version = u16::from_be_bytes([header[1], header[2]]);
    if !TlsVersion::is_plausible(version) {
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

/// Same as [`parse_tls_records`], but also returns how many leading bytes of
/// `data` were consumed by the complete records returned. `data[consumed..]`
/// is either empty or the start of a record that hasn't fully arrived yet
/// (or unparseable garbage) and should be held and prepended to the next
/// call on the same stream — see [`TlsRecordReassembler`].
pub fn parse_tls_records_with_consumed(data: &[u8]) -> (Vec<TlsRecord>, usize) {
    let mut records = Vec::new();
    let mut offset = 0;

    while let Some((content_type_byte, version, length)) = record_header_at(data, offset) {
        let payload_start = offset + TLS_RECORD_HEADER_LEN;
        let payload_end = payload_start + length as usize;

        if payload_end > data.len() {
            // Truncated record — the segment doesn't contain the full payload.
            break;
        }

        records.push(TlsRecord {
            content_type: TlsContentType::from_byte(content_type_byte),
            version: TlsVersion::from_u16(version),
            length,
            payload: data[payload_start..payload_end].to_vec(),
        });

        offset = payload_end;
    }

    (records, offset)
}

/// Reassembles TLS records that arrive split across TCP segments before
/// [`parse_tls_records`] sees them.
///
/// Upstream of this (`PacketProcessor::process_tcp`'s "pass through whole"
/// branch for non-SIP TCP payloads), a TLS stream is TCP-reassembled but NOT
/// TLS-record-framed: each captured packet's share of the byte stream is
/// handed onward as its own chunk. A TLS record (up to ~18KB) routinely
/// spans more than one such chunk — most visibly, a SIP INVITE's SDP body
/// landing in a separate record/chunk from the headers. Fed one chunk at a
/// time, `parse_tls_records` stops cleanly at the truncated record and
/// returns nothing usable for either chunk on its own, so the message was
/// silently dropped rather than partially decoded. This holds the undecoded
/// tail per stream direction and prepends it to the next chunk, mirroring
/// `tcp_sip_leftover`'s SIP-level framing in `capture::mod`.
pub struct TlsRecordReassembler {
    /// The undecoded tail of the last chunk, per `(src, dst)` direction.
    ///
    /// Insertion-ordered so eviction can drop the least-recently-updated
    /// direction rather than an arbitrary one.
    /// Decrypted bytes not yet forming a whole SIP message, per direction.
    ///
    /// TLS delivers a BYTE STREAM, not messages. A sender is free to write one
    /// SIP message as several records, and a real trunk does: the INVITE
    /// headers in one record and the SDP body in the next. Testing each
    /// decrypted record for "does this look like SIP" therefore keeps the
    /// headers and DISCARDS the body -- the INVITE survives with no offer at
    /// all, so the first SDP stored is whatever the next hop rewrote, and the
    /// run reports a media/NAT mismatch that is not in the capture. Framing
    /// has to happen after decryption, on the stream, exactly as it already
    /// does for cleartext SIP over TCP.
    plaintext: indexmap::IndexMap<
        (std::net::SocketAddr, std::net::SocketAddr),
        Vec<u8>,
        ahash::RandomState,
    >,
    /// The undecoded tail of the last chunk, per `(src, dst)` direction.
    ///
    /// Insertion-ordered so eviction can drop the least-recently-updated
    /// direction rather than an arbitrary one.
    leftover: indexmap::IndexMap<
        (std::net::SocketAddr, std::net::SocketAddr),
        Vec<u8>,
        ahash::RandomState,
    >,
    /// How many directions may hold a partial record at once, beyond which
    /// the least-recently-updated is evicted to bound memory.
    max_sessions: usize,
    /// Connections whose decrypted bytes are a WebSocket session, keyed by
    /// the address pair in either order. Same cap and eviction as above.
    websocket_connections:
        indexmap::IndexSet<(std::net::SocketAddr, std::net::SocketAddr), ahash::RandomState>,
    /// Per direction of those connections, the frames not complete yet.
    websocket: indexmap::IndexMap<
        (std::net::SocketAddr, std::net::SocketAddr),
        crate::capture::websocket::WsStream,
        ahash::RandomState,
    >,
}

/// What decrypted bytes on a WebSocket connection yielded.
#[derive(Debug, Default)]
pub struct WsYield {
    /// Each complete WebSocket message, unmasked, in stream order.
    pub messages: Vec<Vec<u8>>,
    /// What could not be decoded, to be counted NOT DECODED.
    pub undecodable: Vec<crate::error::CaptureError>,
}

/// The same connection whichever direction names it.
fn connection(
    a: std::net::SocketAddr,
    b: std::net::SocketAddr,
) -> (std::net::SocketAddr, std::net::SocketAddr) {
    if a <= b { (a, b) } else { (b, a) }
}

/// A frame or message a stream still held when it was given up.
fn abandoned(need: usize, got: usize) -> crate::error::CaptureError {
    crate::error::CaptureError::TooShort {
        what: "WebSocket frame",
        need,
        got,
    }
}

impl TlsRecordReassembler {
    /// `max_sessions` bounds how many distinct (src, dst) directions can
    /// have a held partial at once; beyond that, the least-recently-updated
    /// one is evicted to keep memory bounded on a host with many streams.
    pub fn new(max_sessions: usize) -> Self {
        Self {
            plaintext: indexmap::IndexMap::default(),
            leftover: indexmap::IndexMap::default(),
            max_sessions,
            websocket_connections: indexmap::IndexSet::default(),
            websocket: indexmap::IndexMap::default(),
        }
    }

    /// Read decrypted bytes as WebSocket when their connection is a WebSocket
    /// session: SIP over WSS ([RFC 7118](https://www.rfc-editor.org/rfc/rfc7118.html)).
    ///
    /// A connection becomes one when its decrypted bytes start the HTTP
    /// upgrade, its `101` answer, or a data frame
    /// ([`crate::capture::websocket::starts_websocket`]). From then on every
    /// decrypted chunk in either direction goes through that direction's
    /// [`crate::capture::websocket::WsStream`], which joins frames across TLS
    /// records.
    ///
    /// # Returns
    ///
    /// `None` when the connection is not a WebSocket session, so the caller
    /// reads the bytes as SIP over TLS.
    pub fn websocket_plaintext(
        &mut self,
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        plaintext: &[u8],
    ) -> Option<WsYield> {
        let conn = connection(src, dst);
        let mut out = WsYield::default();
        if !self.websocket_connections.contains(&conn) {
            if !crate::capture::websocket::starts_websocket(plaintext) {
                return None;
            }
            if self.websocket_connections.len() >= self.max_sessions {
                self.websocket_connections.shift_remove_index(0);
            }
            self.websocket_connections.insert(conn);
        }
        // The handshake is read by the stream too: it spans TLS records the
        // way frames do, and frames start after its blank line.
        let key = (src, dst);
        if !self.websocket.contains_key(&key)
            && self.websocket.len() >= self.max_sessions
            && let Some((_, evicted)) = self.websocket.shift_remove_index(0)
            && let Some((need, got)) = evicted.held()
        {
            out.undecodable.push(abandoned(need, got));
        }
        let pushed = self.websocket.entry(key).or_default().push(plaintext);
        out.messages = pushed.messages;
        out.undecodable
            .extend(pushed.refused.into_iter().map(|why| {
                crate::error::CaptureError::PacketDecode {
                    what: "WebSocket frame",
                    source: why.into(),
                }
            }));
        Some(out)
    }

    /// Give up every WebSocket stream at the end of the input, returning one
    /// error per stream that still held part of a frame or message, so it is
    /// counted NOT DECODED rather than lost in silence.
    pub fn finish_websocket(&mut self) -> Vec<crate::error::CaptureError> {
        self.websocket
            .drain(..)
            .filter_map(|(_, stream)| stream.held())
            .map(|(need, got)| abandoned(need, got))
            .collect()
    }

    /// Feed one more chunk of ciphertext for the `(src, dst)` direction,
    /// returning every complete TLS record now assembled (zero or more).
    /// Any trailing incomplete bytes are held for the next call on the same
    /// stream rather than discarded.
    /// Feed decrypted bytes for one direction and return the COMPLETE SIP
    /// messages they now form.
    ///
    /// The counterpart of [`Self::insert`], one layer up: `insert` turns TCP
    /// segments into TLS records, this turns the decrypted records back into
    /// SIP messages. Both are needed because neither boundary is the other --
    /// a record is not a message, and testing each record for "is this SIP"
    /// keeps an INVITE's headers and throws its SDP body away.
    ///
    /// Bounded by the same session cap and byte ceiling as `insert`: a peer
    /// that sends an unterminated message must not pin memory.
    pub fn frame_plaintext(
        &mut self,
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        plaintext: &[u8],
    ) -> Vec<Vec<u8>> {
        let key = (src, dst);
        if !self.plaintext.contains_key(&key) && self.plaintext.len() >= self.max_sessions {
            self.plaintext.shift_remove_index(0);
        }
        let buf = self.plaintext.entry(key).or_default();
        buf.extend_from_slice(plaintext);

        let (ranges, consumed) = crate::capture::frame_tcp_sip(buf);
        let mut out: Vec<Vec<u8>> = ranges
            .iter()
            .filter(|r| crate::capture::keep_framed(r.len(), src, dst))
            .map(|r| buf[r.clone()].to_vec())
            .collect();
        buf.drain(..consumed);

        // A held remainder that can never complete is dropped rather than
        // grown: without this a single unterminated message pins a buffer per
        // direction for the life of the run. Counted and said with the other
        // SIP messages dropped at a ceiling; it was dropped in silence.
        if buf.len() > usize::from(MAX_TLS_RECORD_LENGTH) * 4 {
            buf.clear();
            crate::capture::note_sip_oversize(src, dst);
        }
        if buf.is_empty() {
            self.plaintext.shift_remove(&key);
        }
        // Nothing framed and nothing held means the bytes were not SIP at all;
        // hand them back so a caller that knows better can still look.
        if out.is_empty() && consumed == 0 && self.plaintext.get(&key).is_none() {
            out.push(plaintext.to_vec());
        }
        out
    }

    /// Feed one more chunk of ciphertext for the `(src, dst)` direction,
    /// returning every complete TLS record now assembled (zero or more).
    /// Any trailing incomplete bytes are held for the next call on the same
    /// stream rather than discarded.
    pub fn insert(
        &mut self,
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        chunk: &[u8],
    ) -> Vec<TlsRecord> {
        let key = (src, dst);
        let mut buf = self.leftover.shift_remove(&key).unwrap_or_default();
        buf.extend_from_slice(chunk);

        let (records, consumed) = parse_tls_records_with_consumed(&buf);

        if consumed < buf.len() {
            buf.drain(..consumed);
            if !self.leftover.contains_key(&key) && self.leftover.len() >= self.max_sessions {
                // Index 0 is the least-recently-updated held partial (map
                // order is update recency), same eviction rule as
                // `tcp_sip_leftover`.
                self.leftover.shift_remove_index(0);
            }
            self.leftover.insert(key, buf);
        }

        records
    }

    /// Whether `(src, dst)` currently has an incomplete tail held from a
    /// previous call.
    ///
    /// The caller uses this to admit a chunk into [`Self::insert`] even when
    /// the chunk alone doesn't look like the start of a TLS record — the
    /// tail half of a record split across a TCP segment boundary is exactly
    /// that: ciphertext bytes with no record header of its own, which is why
    /// it needed reassembling in the first place.
    pub fn has_held(&self, src: std::net::SocketAddr, dst: std::net::SocketAddr) -> bool {
        self.leftover.contains_key(&(src, dst))
    }

    /// Drop what is held for the `(src, dst)` direction: the tail of an
    /// incomplete record, the decrypted bytes of an incomplete SIP message
    /// and, for a WebSocket session, the frame not complete yet.
    ///
    /// For a direction whose TCP stream resumed behind a hole the capture
    /// never held (see `TcpReassembler::with_resync`). The bytes that would
    /// have completed each of the three were in the hole, so none can
    /// complete, and gluing the record the stream resumed at onto a held
    /// tail would misread that record as the body of the lost one.
    ///
    /// # Returns
    ///
    /// The error for a WebSocket frame that had begun and can never finish,
    /// for the caller to count, as [`Self::finish_websocket`] reports one at
    /// the end of the input; `None` when no such frame was held.
    #[must_use]
    pub fn forget(
        &mut self,
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
    ) -> Option<crate::error::CaptureError> {
        let key = (src, dst);
        self.leftover.shift_remove(&key);
        self.plaintext.shift_remove(&key);
        self.websocket
            .shift_remove(&key)
            .and_then(|stream| stream.held())
            .map(|(need, got)| abandoned(need, got))
    }
}

/// Check if data looks like a TLS record.
///
/// Validates that the first bytes contain a valid content type and a plausible
/// TLS version. This is a fast heuristic, not a full parse.
pub fn is_tls(data: &[u8]) -> bool {
    if data.len() < TLS_RECORD_HEADER_LEN {
        return false;
    }

    let content_type = data[0];
    if !TlsContentType::is_valid(content_type) {
        return false;
    }

    let version = u16::from_be_bytes([data[1], data[2]]);
    if !TlsVersion::is_plausible(version) {
        return false;
    }

    let length = u16::from_be_bytes([data[3], data[4]]);
    length <= MAX_TLS_RECORD_LENGTH
}

/// Whether a TCP segment opens a TLS record: where a stream blocked by a hole
/// the capture never held may resume (see `TcpReassembler::with_resync`).
///
/// Stricter than [`is_tls`], because resuming at the wrong byte misreads
/// everything after it. The segment must begin with a record header
/// (`record_header_at`), and when the record that header declares ends
/// inside the segment, the bytes after it must be a record header too. A
/// record whose body runs past the end of the segment is accepted on its
/// header alone.
#[must_use]
pub fn opens_record(segment: &[u8]) -> bool {
    let Some((_, _, length)) = record_header_at(segment, 0) else {
        return false;
    };
    let next = TLS_RECORD_HEADER_LEN + usize::from(length);
    if segment.len() >= next + TLS_RECORD_HEADER_LEN {
        return record_header_at(segment, next).is_some();
    }
    true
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
        if TlsContentType::from_byte(content_type_byte) == TlsContentType::ApplicationData {
            count += 1;
        }
        offset += TLS_RECORD_HEADER_LEN + usize::from(length);
    }
    count
}

// ---------------------------------------------------------------------------
// SSLKEYLOGFILE support
// ---------------------------------------------------------------------------

/// A parsed entry from an NSS SSLKEYLOGFILE.
///
/// The file format is documented at:
/// <https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/Key_Log_Format>
#[derive(Debug, Clone)]
pub struct KeyLogEntry {
    /// The key label (e.g., `CLIENT_RANDOM`, `CLIENT_HANDSHAKE_TRAFFIC_SECRET`).
    pub label: String,
    /// The client random value (32 bytes for TLS 1.2, variable for 1.3 labels).
    pub client_random: Vec<u8>,
    /// The secret value (master secret for TLS 1.2, traffic secret for TLS 1.3).
    pub secret: Vec<u8>,
}

impl KeyLogEntry {
    /// Overwrite all key material with zeros using the `zeroize` crate, whose
    /// writes the compiler cannot elide.
    ///
    /// Clears the `secret`, the `client_random`, and the `label` — the label
    /// echoes the key type (e.g. `CLIENT_TRAFFIC_SECRET_0`) and is worth
    /// wiping alongside the bytes. The old implementation was a plain byte
    /// loop (elidable) that also skipped the label.
    fn zeroize_material(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
        self.client_random.zeroize();
        self.label.zeroize();
    }
}

/// Zeroize key material on drop to prevent secrets lingering in freed heap.
impl Drop for KeyLogEntry {
    /// Wipe the secret, client random, and label before the allocation is
    /// freed, via the private `zeroize_material` helper.
    fn drop(&mut self) {
        self.zeroize_material();
    }
}

/// Parse an SSLKEYLOGFILE into key log entries.
///
/// Reads the file at `path`, skipping comment lines (starting with `#`) and
/// blank lines. Returns an error if the file cannot be read.
///
/// # Errors
///
/// Returns an error if the file cannot be opened or if individual lines
/// contain invalid hex values.
pub fn parse_keylog_file(path: &Path) -> Result<Vec<KeyLogEntry>> {
    // `--dtls-keylog` is read before the privilege drop when this run drops;
    // see `crate::secret_files`. A path that was not read then is read here.
    let contents = crate::secret_files::read_private_to_string(path)
        .with_context(|| format!("Failed to read keylog file: {}", path.display()))?;

    let mut entries = Vec::new();
    for (line_num, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // The place, never the line: it holds the secret (CAP-1). The error
        // below this one names the field that failed.
        let entry = parse_keylog_line(line).with_context(|| {
            format!(
                "Invalid keylog entry at {}:{}",
                path.display(),
                line_num + 1
            )
        })?;
        entries.push(entry);
    }

    Ok(entries)
}

/// Parse a single SSLKEYLOGFILE line.
///
/// Format: `LABEL <hex_client_random> <hex_secret>`
///
/// Returns `Ok(entry)` on success or an error if the line format is invalid
/// or contains non-hex characters.
pub fn parse_keylog_line(line: &str) -> Result<KeyLogEntry> {
    let line = line.trim();

    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    // No error here repeats a field: the secret is key material, and a line
    // that is not three fields may hold it anywhere (CAP-1).
    if parts.len() != 3 {
        anyhow::bail!(
            "Expected three fields, LABEL client_random secret, got {}",
            parts.len()
        );
    }

    let label = parts[0].to_string();
    let client_random = decode_hex(parts[1])
        .with_context(|| format!("Invalid client_random hex ({} chars)", parts[1].len()))?;
    let secret = decode_hex(parts[2])
        .with_context(|| format!("Invalid secret hex ({} chars)", parts[2].len()))?;

    Ok(KeyLogEntry {
        label,
        client_random,
        secret,
    })
}

/// Decode a hex string into bytes.
///
/// Operates on raw bytes, not str slices: the input is attacker-derived
/// (a keylog line), so a multi-byte UTF-8 char split by a 2-character
/// window must NOT panic on a non-char-boundary str slice. Any non-ASCII
/// or non-hex byte is a clean parse error.
fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        anyhow::bail!("an odd number of hex digits");
    }

    /// Convert one hex ASCII digit `b` to its 0..=15 value, or error naming its
    /// byte offset `pos` if `b` is not `[0-9a-fA-F]`.
    fn nibble(b: u8, pos: usize) -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => anyhow::bail!("a character that is not hex at position {pos}"),
        }
    }

    // `as_chunks::<2>()` rather than `chunks_exact(2)`: clippy's
    // `chunks_exact_to_as_chunks`, new in Rust 1.98, and the array form is
    // what lets `nibble` index a `[u8; 2]` without a bounds check. Both drop a
    // trailing odd byte, so an odd-length hex string decodes exactly as
    // before.
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
        .map(|(idx, pair)| {
            let hi = nibble(pair[0], idx * 2)?;
            let lo = nibble(pair[1], idx * 2 + 1)?;
            Ok((hi << 4) | lo)
        })
        .collect()
}

/// Unit tests for TLS record parsing, TLS detection, and SSLKEYLOGFILE parsing,
/// including the multibyte-UTF-8 hex-decode DoS regression and key-material
/// zeroization on drop.
#[cfg(test)]
mod tests {

    type TestError = Box<dyn std::error::Error>;

    /// One record header with the given type and declared length, plus a
    /// payload of exactly that length.
    fn record(content_type: u8, len: u16) -> Vec<u8> {
        let mut r = vec![content_type, 0x03, 0x03];
        r.extend_from_slice(&len.to_be_bytes());
        r.extend(std::iter::repeat_n(0x41u8, len as usize));
        r
    }

    /// [RFC 5246 section 6.2.1](https://www.rfc-editor.org/rfc/rfc5246.html#section-6.2.1): *"Implementations MUST NOT send zero-length fragments
    /// of Handshake, Alert, or ChangeCipherSpec content types."* [RFC 8446 section 5.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1)
    /// repeats it for Handshake and says an Alert record *"MUST contain exactly
    /// one message"*.
    ///
    /// A record layer walking a TCP stream has to decide where one record ends
    /// and the next begins, and a zero-length fragment of these three types is
    /// a shape no conformant peer emits. Accepting it spends the only evidence
    /// available at that offset.
    #[test]
    fn a_zero_length_fragment_of_the_three_forbidden_types_is_not_a_record() -> Result<(), TestError>
    {
        for (name, ct) in [
            ("change_cipher_spec", 20u8),
            ("alert", 21),
            ("handshake", 22),
        ] {
            let (records, consumed) = parse_tls_records_with_consumed(&record(ct, 0));
            assert!(
                records.is_empty(),
                "a zero-length {name} fragment is forbidden by both RFCs and \
                 must not read as a record"
            );
            assert_eq!(consumed, 0, "nothing was consumed from {name}");
        }
        Ok(())
    }

    /// And a zero-length Application Data record IS one.
    ///
    /// The positive control, and the reason the rule names three types rather
    /// than applying to all four. Both RFCs allow this explicitly: *"Zero-length
    /// fragments of Application data MAY be sent as they are potentially useful
    /// as a traffic analysis countermeasure."* A rule written for every type
    /// would discard a legitimate countermeasure while every assertion above
    /// still passed.
    #[test]
    fn a_zero_length_application_data_record_is_still_a_record() -> Result<(), TestError> {
        let (records, consumed) = parse_tls_records_with_consumed(&record(23, 0));
        assert_eq!(records.len(), 1, "the RFC permits this one");
        assert_eq!(records[0].length, 0);
        assert_eq!(consumed, TLS_RECORD_HEADER_LEN);
        Ok(())
    }

    /// A non-empty record of every type still parses.
    ///
    /// The regression control. A rule reaching past zero — refusing a short
    /// record rather than an empty one — would drop the ChangeCipherSpec
    /// record, whose payload is exactly one byte, and with it every session
    /// key change.
    #[test]
    fn a_non_empty_record_of_every_type_still_parses() -> Result<(), TestError> {
        for (ct, len) in [(20u8, 1u16), (21, 2), (22, 4), (23, 16)] {
            let (records, _) = parse_tls_records_with_consumed(&record(ct, len));
            assert_eq!(records.len(), 1, "type {ct} with {len} byte(s) must parse");
            assert_eq!(records[0].length, len);
        }
        Ok(())
    }

    /// The walk stops at a forbidden record and keeps what came before it.
    ///
    /// The stop is what makes this a discriminator rather than a filter: a
    /// parser that skipped the bad record and carried on would resynchronize
    /// on bytes it has no reason to trust, which is how a record layer walks
    /// off into a payload.
    #[test]
    fn the_walk_stops_at_a_forbidden_record_and_keeps_the_valid_prefix() -> Result<(), TestError> {
        let mut data = record(22, 4);
        let prefix_len = data.len();
        data.extend_from_slice(&record(22, 0));
        data.extend_from_slice(&record(23, 8));

        let (records, consumed) = parse_tls_records_with_consumed(&data);
        assert_eq!(records.len(), 1, "only the record before the bad one");
        assert_eq!(records[0].length, 4);
        assert_eq!(
            consumed, prefix_len,
            "the caller must be told the walk stopped at the bad record"
        );
        Ok(())
    }
    use super::*;

    /// A SIP message split across two TLS records must arrive whole.
    ///
    /// TLS delivers a byte stream, and a real trunk writes an INVITE as two
    /// records: the headers, then the SDP body. Judging each decrypted record
    /// on "does this look like SIP" keeps the headers and throws the body
    /// away, so the INVITE survives with NO offer -- and the first SDP the
    /// run then stores is whatever the next hop rewrote, which is reported as
    /// a media/NAT mismatch that is not in the capture. Reproduced on a real
    /// loopback TLS 1.3 call before this framing existed.
    #[test]
    fn an_invite_split_across_two_records_is_reassembled_with_its_body() -> Result<(), TestError> {
        let mut r = TlsRecordReassembler::new(64);
        let a: std::net::SocketAddr = "10.0.0.1:5061".parse()?;
        let b: std::net::SocketAddr = "10.0.0.2:5061".parse()?;

        let sdp = "v=0\r\no=x 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\n\
                   t=0 0\r\nm=audio 40000 RTP/AVP 8\r\n";
        let head = format!(
            "INVITE sip:x@example.net SIP/2.0\r\nCSeq: 1 INVITE\r\n\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
            sdp.len()
        );

        // Record one: headers only. Nothing is complete yet.
        assert!(
            r.frame_plaintext(a, b, head.as_bytes()).is_empty(),
            "headers alone are not a whole message and must be HELD, not emitted \
             (emitting here is what drops the body)"
        );

        // Record two: the body completes it.
        let out = r.frame_plaintext(a, b, sdp.as_bytes());
        assert_eq!(
            out.len(),
            1,
            "the two records must form exactly one message"
        );
        let msg = String::from_utf8(out[0].clone()).map_err(|e| format!("utf8: {e:?}"))?;
        assert!(msg.starts_with("INVITE "), "the message must be the INVITE");
        assert!(
            msg.contains("m=audio 40000"),
            "and it must carry the SDP OFFER -- losing this is what makes sipnab \
             report a NAT mismatch that is not in the capture: {msg}"
        );
        Ok(())
    }

    /// Two whole messages in one record both come out.
    ///
    /// The other half of stream framing: a sender may coalesce. Emitting only
    /// the first would lose the second as surely as splitting loses a body.
    #[test]
    fn two_messages_in_one_record_are_both_emitted() -> Result<(), TestError> {
        let mut r = TlsRecordReassembler::new(64);
        let a: std::net::SocketAddr = "10.0.0.1:5061".parse()?;
        let b: std::net::SocketAddr = "10.0.0.2:5061".parse()?;

        let both = "SIP/2.0 100 Trying\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n\
                    SIP/2.0 180 Ringing\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        let out = r.frame_plaintext(a, b, both.as_bytes());
        assert_eq!(
            out.len(),
            2,
            "both messages must be emitted, not just the first"
        );
        assert!(String::from_utf8_lossy(&out[0]).contains("100 Trying"));
        assert!(String::from_utf8_lossy(&out[1]).contains("180 Ringing"));
        Ok(())
    }

    /// A held remainder that can never complete is dropped, not grown.
    ///
    /// Without this a peer that opens a message and never finishes it pins a
    /// buffer per direction for the life of the run.
    #[test]
    fn an_unterminated_message_does_not_pin_memory_forever() -> Result<(), TestError> {
        let mut r = TlsRecordReassembler::new(64);
        let a: std::net::SocketAddr = "10.0.0.1:5061".parse()?;
        let b: std::net::SocketAddr = "10.0.0.2:5061".parse()?;

        let head = "INVITE sip:x SIP/2.0\r\nContent-Length: 999999\r\n\r\n";
        r.frame_plaintext(a, b, head.as_bytes());
        for _ in 0..8 {
            r.frame_plaintext(a, b, &vec![b'A'; usize::from(MAX_TLS_RECORD_LENGTH)]);
        }
        let held = r.plaintext.get(&(a, b)).map_or(0, Vec::len);
        assert!(
            held <= usize::from(MAX_TLS_RECORD_LENGTH) * 4,
            "an unterminated message must not grow without bound: held {held} bytes"
        );
        Ok(())
    }

    use std::io::Write;

    // -----------------------------------------------------------------------
    // TLS record parsing
    // -----------------------------------------------------------------------

    /// Build a minimal TLS record byte sequence.
    fn make_tls_record(content_type: u8, version: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(content_type);
        buf.extend_from_slice(&version.to_be_bytes());
        buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    /// A well-formed TLS 1.2 Handshake record parses into one record with the
    /// expected content type, version, length, and payload.
    #[test]
    fn parse_valid_handshake_record() -> Result<(), TestError> {
        let payload = vec![0x01, 0x00, 0x00, 0x05, 0x03, 0x03, 0x00, 0x00, 0x00];
        let data = make_tls_record(22, 0x0303, &payload);

        let records = parse_tls_records(&data);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].content_type, TlsContentType::Handshake);
        assert_eq!(records[0].version, TlsVersion::Tls12);
        assert_eq!(records[0].length, payload.len() as u16);
        assert_eq!(records[0].payload, payload);
        Ok(())
    }

    /// An ApplicationData record (type 23) parses with the correct content type.
    #[test]
    fn parse_application_data_record() -> Result<(), TestError> {
        let payload = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let data = make_tls_record(23, 0x0303, &payload);

        let records = parse_tls_records(&data);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].content_type, TlsContentType::ApplicationData);
        Ok(())
    }

    /// Two concatenated records in one segment both parse, in order.
    #[test]
    fn parse_multiple_records_in_segment() -> Result<(), TestError> {
        let handshake_payload = vec![0x01, 0x00];
        let appdata_payload = vec![0xCA, 0xFE];

        let mut data = make_tls_record(22, 0x0303, &handshake_payload);
        data.extend_from_slice(&make_tls_record(23, 0x0303, &appdata_payload));

        let records = parse_tls_records(&data);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].content_type, TlsContentType::Handshake);
        assert_eq!(records[1].content_type, TlsContentType::ApplicationData);
        Ok(())
    }

    /// `is_tls` returns true for a genuine TLS record.
    #[test]
    fn is_tls_on_tls_data() -> Result<(), TestError> {
        let data = make_tls_record(22, 0x0303, &[0x01, 0x00]);
        assert!(is_tls(&data));
        Ok(())
    }

    /// `is_tls` returns false for SIP text, too-short input, bad content type,
    /// and an implausible version.
    #[test]
    fn is_tls_on_non_tls_data() -> Result<(), TestError> {
        // SIP message start
        assert!(!is_tls(b"SIP/2.0 200 OK\r\n"));
        // Too short
        assert!(!is_tls(&[0x16, 0x03]));
        // Invalid content type
        assert!(!is_tls(&[0xFF, 0x03, 0x03, 0x00, 0x05]));
        // Implausible version
        assert!(!is_tls(&[0x16, 0x05, 0x00, 0x00, 0x05]));
        Ok(())
    }

    /// SUCCESS: one ApplicationData record in a segment counts as one.
    #[test]
    fn one_application_data_record_counts_as_one() {
        assert_eq!(
            application_data_headers(&record(23, 40)),
            1,
            "a segment that is one ApplicationData record"
        );
    }

    /// SUCCESS: records that follow each other in one segment are each
    /// counted; the walk follows the declared lengths.
    #[test]
    fn records_that_share_a_segment_are_each_counted() {
        let mut segment = record(23, 40);
        segment.extend(record(23, 7));
        segment.extend(record(23, 1));
        assert_eq!(
            application_data_headers(&segment),
            3,
            "three ApplicationData records in one segment"
        );
    }

    /// SUCCESS: the walk passes over the other content types and counts only
    /// ApplicationData.
    #[test]
    fn other_content_types_are_passed_over_and_not_counted() {
        let mut segment = record(22, 12);
        segment.extend(record(20, 1));
        segment.extend(record(23, 30));
        segment.extend(record(21, 2));
        segment.extend(record(23, 5));
        assert_eq!(
            application_data_headers(&segment),
            2,
            "handshake, change-cipher-spec and alert records are not application data"
        );
    }

    /// SUCCESS: every record-layer version sipnab accepts is counted.
    #[test]
    fn each_plausible_record_version_is_counted() {
        for version in [0x0300u16, 0x0301, 0x0302, 0x0303, 0x0304] {
            assert_eq!(
                application_data_headers(&make_tls_record(23, version, &[0u8; 9])),
                1,
                "record-layer version {version:#06x}"
            );
        }
    }

    /// FAILURE: a segment that holds only handshake records has no
    /// ApplicationData header.
    #[test]
    fn a_handshake_only_segment_counts_as_zero() {
        assert_eq!(
            application_data_headers(&record(22, 90)),
            0,
            "a ClientHello segment holds no application data"
        );
    }

    /// FAILURE: SIP text, an empty segment and a segment shorter than a
    /// record header are not TLS.
    #[test]
    fn segments_that_are_not_tls_count_as_zero() {
        let cases: [(&str, &[u8]); 4] = [
            ("SIP text", b"INVITE sip:bob@example.com SIP/2.0\r\n"),
            ("empty", b""),
            ("four bytes", &[23, 0x03, 0x03, 0x00]),
            ("unknown content type", &[24, 0x03, 0x03, 0x00, 0x01, 0x00]),
        ];
        for (name, segment) in cases {
            assert_eq!(application_data_headers(segment), 0, "{name}");
        }
    }

    /// FAILURE: a header with a version no record layer uses, or a length
    /// above the record limit, is not a record header.
    #[test]
    fn an_implausible_version_or_length_counts_as_zero() {
        assert_eq!(
            application_data_headers(&make_tls_record(23, 0x0500, &[0u8; 4])),
            0,
            "version 0x0500"
        );
        let mut oversized = vec![23, 0x03, 0x03];
        oversized.extend_from_slice(&(MAX_TLS_RECORD_LENGTH + 1).to_be_bytes());
        assert_eq!(
            application_data_headers(&oversized),
            0,
            "a declared length above the record limit"
        );
    }

    /// EDGE: a record whose body runs past the end of the segment is counted
    /// by its header, and the walk ends there.
    #[test]
    fn a_record_cut_off_by_the_segment_end_is_counted_by_its_header() {
        let mut segment = record(23, 20);
        segment.extend(record(23, 300));
        segment.truncate(segment.len() - 250);
        assert_eq!(
            application_data_headers(&segment),
            2,
            "one whole record and one header with part of its body"
        );
    }

    /// EDGE: the walk stops at the first bytes that are not a record header;
    /// what was counted before them stands.
    #[test]
    fn the_walk_stops_at_bytes_that_are_not_a_record_header() {
        let mut segment = record(23, 8);
        segment.extend_from_slice(b"garbage that is not a record");
        segment.extend(record(23, 8));
        assert_eq!(
            application_data_headers(&segment),
            1,
            "the record after the garbage is not reached"
        );
    }

    /// EDGE: a trailing piece shorter than a header is not counted.
    #[test]
    fn a_trailing_partial_header_is_not_counted() {
        let mut segment = record(23, 8);
        segment.extend_from_slice(&[23, 0x03, 0x03]);
        assert_eq!(
            application_data_headers(&segment),
            1,
            "three bytes are not a record header"
        );
    }

    /// EDGE: a zero-length ApplicationData record is a record (RFC 8446
    /// section 5.1 allows it); a zero-length handshake record ends the walk,
    /// as it does in `parse_tls_records`.
    #[test]
    fn zero_length_records_follow_the_rule_of_the_parser() {
        let mut segment = record(23, 0);
        segment.extend(record(23, 4));
        assert_eq!(
            application_data_headers(&segment),
            2,
            "a zero-length ApplicationData record, then another"
        );
        let mut refused = record(22, 0);
        refused.extend(record(23, 4));
        assert_eq!(
            application_data_headers(&refused),
            0,
            "a zero-length handshake record is not a record header"
        );
    }

    /// EDGE: a record of exactly the largest length the parser accepts is
    /// counted.
    #[test]
    fn a_record_of_the_largest_accepted_length_is_counted() {
        assert_eq!(
            application_data_headers(&record(23, MAX_TLS_RECORD_LENGTH)),
            1,
            "the largest record the parser accepts"
        );
    }

    /// The header walk of the counter and the parser are one rule: for a
    /// segment of whole records the counter equals the ApplicationData
    /// records the parser returns.
    #[test]
    fn the_counter_agrees_with_the_parser_on_whole_records() {
        let mut segment = record(22, 33);
        segment.extend(record(23, 100));
        segment.extend(record(23, 0));
        segment.extend(record(21, 2));
        segment.extend(record(23, 61));
        let parsed = parse_tls_records(&segment)
            .iter()
            .filter(|r| r.content_type == TlsContentType::ApplicationData)
            .count() as u64;
        assert_eq!(parsed, 3, "the parser finds three ApplicationData records");
        assert_eq!(
            application_data_headers(&segment),
            parsed,
            "the counter and the parser read the same headers"
        );
    }

    /// A record whose declared length exceeds available data is dropped, not
    /// emitted partially.
    #[test]
    fn truncated_record_stops_cleanly() -> Result<(), TestError> {
        // Valid header but payload is cut short
        let mut data = vec![22, 0x03, 0x03, 0x00, 0x10]; // claims 16 bytes
        data.extend_from_slice(&[0u8; 8]); // only 8 bytes of payload

        let records = parse_tls_records(&data);
        assert!(records.is_empty(), "Truncated record should not be emitted");
        Ok(())
    }

    // -----------------------------------------------------------------------
    // TLS record reassembly across TCP segments
    // -----------------------------------------------------------------------

    fn addrs() -> Result<(std::net::SocketAddr, std::net::SocketAddr), TestError> {
        Ok(("10.0.0.1:5061".parse()?, "10.0.0.2:54321".parse()?))
    }

    /// A segment that begins with one whole record opens a record, for each
    /// content type a stream can resume at.
    #[test]
    fn a_segment_that_is_one_whole_record_opens_a_record() {
        for content_type in [20u8, 21, 22, 23] {
            let record = make_tls_record(content_type, 0x0303, &[0xAA; 12]);
            assert!(
                opens_record(&record),
                "content type {content_type} at the first byte is a record start"
            );
        }
    }

    /// A header whose body runs past the end of the segment is accepted: a
    /// record routinely spans segments.
    #[test]
    fn a_record_that_runs_past_the_segment_opens_a_record() {
        let record = make_tls_record(23, 0x0303, &[0xAA; 300]);
        assert!(
            opens_record(&record[..40]),
            "the header is in the segment and the body continues in the next"
        );
        assert!(
            opens_record(&record[..TLS_RECORD_HEADER_LEN]),
            "a header alone is a record start"
        );
    }

    /// Two records in one segment: the second header confirms the first.
    #[test]
    fn two_records_in_one_segment_open_a_record() {
        let mut data = make_tls_record(22, 0x0303, &[1, 0]);
        data.extend_from_slice(&make_tls_record(23, 0x0303, &[0xCA, 0xFE]));
        assert!(opens_record(&data), "a record followed by a record");
    }

    /// A record followed by fewer bytes than a header cannot be refuted, so
    /// it is accepted: the next header may continue in the next segment.
    #[test]
    fn a_record_followed_by_part_of_a_header_opens_a_record() {
        let mut data = make_tls_record(23, 0x0303, &[0xCA, 0xFE]);
        data.extend_from_slice(&[23, 3, 3]);
        assert!(opens_record(&data), "three bytes of the next header");
    }

    /// Bytes that look like a header and are followed, where the declared
    /// record ends, by something that is no header are the middle of a
    /// record, not the start of one.
    #[test]
    fn a_header_followed_by_bytes_that_are_no_header_does_not_open_a_record() {
        let mut data = make_tls_record(23, 0x0303, &[0xCA, 0xFE]);
        data.extend_from_slice(b"garbage that is not a record header");
        assert!(
            !opens_record(&data),
            "the bytes after the declared record are not a header"
        );
    }

    /// SIP text, an empty segment, a segment shorter than a header, an
    /// unknown content type and an implausible version are not record starts.
    #[test]
    fn what_is_not_a_record_header_does_not_open_a_record() {
        let cases: [(&str, &[u8]); 6] = [
            ("SIP text", b"INVITE sip:a@example.com SIP/2.0\r\n"),
            ("an empty segment", b""),
            ("four bytes", &[23, 3, 3, 0]),
            ("content type 24", &[24, 3, 3, 0, 2, 1, 2]),
            ("version 0x0400", &[23, 4, 0, 0, 2, 1, 2]),
            ("a zero-length handshake record", &[22, 3, 3, 0, 0]),
        ];
        for (name, bytes) in cases {
            assert!(!opens_record(bytes), "{name} is not a record start");
        }
    }

    /// `forget` drops the held tail, so the record a stream resumed at is
    /// read from its own first byte.
    #[test]
    fn forget_drops_the_held_tail_of_a_direction() -> Result<(), TestError> {
        let lost = make_tls_record(23, 0x0303, &[0xAB; 300]);
        let kept = make_tls_record(23, 0x0303, &[0xCD; 20]);
        let (src, dst) = addrs()?;
        let mut r = TlsRecordReassembler::new(10);
        assert!(
            r.insert(src, dst, &lost[..100]).is_empty(),
            "the head of the lost record is held"
        );
        assert!(r.has_held(src, dst), "a tail is held before forget");
        assert!(
            r.forget(src, dst).is_none(),
            "a held record tail is no WebSocket frame"
        );
        assert!(!r.has_held(src, dst), "nothing is held after forget");
        let records = r.insert(src, dst, &kept);
        assert_eq!(records.len(), 1, "the record after the hole comes out");
        assert_eq!(
            records[0].payload,
            vec![0xCD; 20],
            "and it is that record, not bytes of the lost one"
        );
        Ok(())
    }

    /// Without `forget`, the record after a hole is consumed as the body of
    /// the lost record: the case `forget` exists for.
    #[test]
    fn without_forget_the_next_record_is_read_as_the_body_of_the_lost_one() -> Result<(), TestError>
    {
        let lost = make_tls_record(23, 0x0303, &[0xAB; 300]);
        let kept = make_tls_record(23, 0x0303, &[0xCD; 20]);
        let (src, dst) = addrs()?;
        let mut r = TlsRecordReassembler::new(10);
        assert!(
            r.insert(src, dst, &lost[..100]).is_empty(),
            "the head of the lost record is held"
        );
        assert!(
            r.insert(src, dst, &kept).is_empty(),
            "the kept record only extends the held tail"
        );
        Ok(())
    }

    /// `forget` drops the decrypted head of a message whose rest was in the
    /// hole: the next whole message comes out alone, not glued onto it.
    #[test]
    fn forget_drops_the_decrypted_head_of_a_message() -> Result<(), TestError> {
        let (src, dst) = addrs()?;
        let mut r = TlsRecordReassembler::new(10);
        let head =
            b"INVITE sip:x@example.net SIP/2.0\r\nCall-ID: lost\r\nContent-Length: 50\r\n\r\n";
        assert!(
            r.frame_plaintext(src, dst, head).is_empty(),
            "a message without its body is held"
        );
        assert!(
            r.forget(src, dst).is_none(),
            "a held SIP head is no WebSocket frame, so nothing is reported"
        );
        let whole = b"BYE sip:x@example.net SIP/2.0\r\nCall-ID: kept\r\nContent-Length: 0\r\n\r\n";
        let out = r.frame_plaintext(src, dst, whole);
        assert_eq!(out.len(), 1, "the message after the hole comes out");
        assert_eq!(
            out[0],
            whole.to_vec(),
            "and it is that message alone, with nothing of the lost one before it"
        );
        Ok(())
    }

    /// `forget` reports a WebSocket frame that began before the hole and can
    /// never finish, and the end of the run does not report it again.
    #[test]
    fn forget_reports_a_websocket_frame_cut_by_the_hole() -> Result<(), TestError> {
        let (src, dst) = addrs()?;
        let mut r = TlsRecordReassembler::new(10);
        assert!(
            r.websocket_plaintext(src, dst, b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                .is_some(),
            "the upgrade answer marks the connection as WebSocket"
        );
        // A text frame that declares 256 bytes and holds two of them.
        let partial = [0x81u8, 0x7e, 0x01, 0x00, b'I', b'N'];
        assert!(
            r.websocket_plaintext(src, dst, &partial).is_some(),
            "the connection is a WebSocket session"
        );
        assert!(
            r.forget(src, dst).is_some(),
            "the frame that cannot finish is reported, not dropped in silence"
        );
        assert!(
            r.finish_websocket().is_empty(),
            "and the end of the run does not report it a second time"
        );
        assert!(
            r.forget(src, dst).is_none(),
            "a direction that holds nothing reports nothing"
        );
        Ok(())
    }

    /// `forget` leaves the opposite direction alone, and forgetting a
    /// direction that holds nothing changes nothing.
    #[test]
    fn forget_touches_one_direction_only() -> Result<(), TestError> {
        let record = make_tls_record(23, 0x0303, &[0xAB; 300]);
        let (src, dst) = addrs()?;
        let mut r = TlsRecordReassembler::new(10);
        assert!(
            r.insert(dst, src, &record[..100]).is_empty(),
            "the reverse direction holds a tail"
        );
        assert!(
            r.forget(src, dst).is_none(),
            "the direction holds nothing to report"
        );
        assert!(r.has_held(dst, src), "the reverse direction keeps its tail");
        let rest = r.insert(dst, src, &record[100..]);
        assert_eq!(rest.len(), 1, "and its record completes");
        assert!(
            r.forget(src, dst).is_none(),
            "forgetting nothing reports nothing"
        );
        assert!(!r.has_held(src, dst), "forgetting nothing holds nothing");
        Ok(())
    }

    /// A record split across two chunks (e.g. a large INVITE's SDP body
    /// landing in a separate TCP segment from its headers) is held, then
    /// completed and returned whole once the rest arrives — the bug this
    /// reassembler exists to fix.
    #[test]
    fn reassembler_completes_a_record_split_across_two_chunks() -> Result<(), TestError> {
        let payload = vec![0xAB; 300];
        let record = make_tls_record(23, 0x0303, &payload);
        let (src, dst) = addrs()?;
        let mut r = TlsRecordReassembler::new(10);

        let (head, tail) = record.split_at(record.len() - 50);

        let first = r.insert(src, dst, head);
        assert!(
            first.is_empty(),
            "an incomplete record must not be returned yet"
        );

        let second = r.insert(src, dst, tail);
        assert_eq!(second.len(), 1, "the completed record must be returned");
        assert_eq!(second[0].payload, payload);
        Ok(())
    }

    /// `has_held` reports a held partial while one is outstanding, and
    /// clears once the record it belongs to completes.
    ///
    /// This is the exact signal `try_tls_decrypt` (app/batch.rs) needs to
    /// admit a continuation chunk that fails `is_tls` on its own — the tail
    /// half of a split record is bare ciphertext with no record header, so
    /// it fails that heuristic every time. Before that caller consulted
    /// `has_held`, it gated every chunk on `is_tls` unconditionally and
    /// dropped exactly this case, silently, one layer below the bug this
    /// reassembler was built to fix.
    #[test]
    fn has_held_tracks_an_incomplete_records_lifetime() -> Result<(), TestError> {
        let payload = vec![0xAB; 300];
        let record = make_tls_record(23, 0x0303, &payload);
        let (src, dst) = addrs()?;
        let mut r = TlsRecordReassembler::new(10);

        assert!(
            !r.has_held(src, dst),
            "nothing held before any bytes arrive"
        );

        let (head, tail) = record.split_at(record.len() - 50);
        r.insert(src, dst, head);
        assert!(
            r.has_held(src, dst),
            "an incomplete record must be held after the first chunk"
        );

        r.insert(src, dst, tail);
        assert!(
            !r.has_held(src, dst),
            "nothing should be held once the record completes"
        );
        Ok(())
    }

    /// A held partial for one stream direction is independent of another —
    /// interleaved traffic on two directions doesn't corrupt either.
    #[test]
    fn reassembler_keeps_directions_independent() -> Result<(), TestError> {
        let payload_a = vec![0x11; 200];
        let payload_b = vec![0x22; 40];
        let record_a = make_tls_record(23, 0x0303, &payload_a);
        let record_b = make_tls_record(23, 0x0303, &payload_b);
        let (a_src, a_dst) = addrs()?;
        let (b_src, b_dst) = ("10.0.0.3:5061".parse()?, a_dst);
        let mut r = TlsRecordReassembler::new(10);

        let (a_head, a_tail) = record_a.split_at(record_a.len() - 30);
        assert!(r.insert(a_src, a_dst, a_head).is_empty());

        // Stream B completes in one shot while A is still held incomplete.
        let b_done = r.insert(b_src, b_dst, &record_b);
        assert_eq!(b_done.len(), 1);
        assert_eq!(b_done[0].payload, payload_b);

        let a_done = r.insert(a_src, a_dst, a_tail);
        assert_eq!(a_done.len(), 1);
        assert_eq!(a_done[0].payload, payload_a);
        Ok(())
    }

    /// A chunk containing several complete records at once (record-layer
    /// pipelining) returns all of them, not just the first.
    #[test]
    fn reassembler_returns_multiple_complete_records_in_one_chunk() -> Result<(), TestError> {
        let mut data = make_tls_record(22, 0x0303, &[0x01, 0x00]);
        data.extend_from_slice(&make_tls_record(23, 0x0303, &[0xCA, 0xFE]));
        let (src, dst) = addrs()?;
        let mut r = TlsRecordReassembler::new(10);

        let records = r.insert(src, dst, &data);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].content_type, TlsContentType::Handshake);
        assert_eq!(records[1].content_type, TlsContentType::ApplicationData);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // SSLKEYLOGFILE parsing
    // -----------------------------------------------------------------------

    /// A `CLIENT_RANDOM` line parses into a 32-byte random and 48-byte secret.
    #[test]
    fn parse_keylog_client_random_entry() -> Result<(), TestError> {
        let line = "CLIENT_RANDOM \
            aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd \
            00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

        let entry = parse_keylog_line(line)
            .map_err(|e| format!("should parse CLIENT_RANDOM line: {e:?}"))?;
        assert_eq!(entry.label, "CLIENT_RANDOM");
        assert_eq!(entry.client_random.len(), 32);
        assert_eq!(entry.client_random[0], 0xaa);
        assert_eq!(entry.secret.len(), 48);
        assert_eq!(entry.secret[0], 0x00);
        Ok(())
    }

    /// A TLS 1.3 traffic-secret label parses with a 32-byte secret.
    #[test]
    fn parse_keylog_tls13_labels() -> Result<(), TestError> {
        let line = "CLIENT_HANDSHAKE_TRAFFIC_SECRET \
            aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd \
            ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

        let entry =
            parse_keylog_line(line).map_err(|e| format!("should parse TLS 1.3 label: {e:?}"))?;
        assert_eq!(entry.label, "CLIENT_HANDSHAKE_TRAFFIC_SECRET");
        assert_eq!(entry.client_random.len(), 32);
        assert_eq!(entry.secret.len(), 32);
        Ok(())
    }

    /// Parsing a keylog file skips comment and blank lines and returns only the
    /// two real entries.
    #[test]
    fn parse_keylog_file_with_comments_and_blanks() -> Result<(), TestError> {
        let mut tmp =
            tempfile::NamedTempFile::new().map_err(|e| format!("create tempfile: {e:?}"))?;
        writeln!(tmp, "# TLS 1.2 key log").map_err(|e| format!("write: {e:?}"))?;
        writeln!(tmp).map_err(|e| format!("write: {e:?}"))?;
        writeln!(
            tmp,
            "CLIENT_RANDOM \
            aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd \
            00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        )
        .map_err(|e| format!("write: {e:?}"))?;
        writeln!(tmp, "# another comment").map_err(|e| format!("write: {e:?}"))?;
        writeln!(
            tmp,
            "SERVER_HANDSHAKE_TRAFFIC_SECRET \
            11223344556677881122334455667788112233445566778811223344556677aa \
            ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
        )
        .map_err(|e| format!("write: {e:?}"))?;
        tmp.flush().map_err(|e| format!("flush: {e:?}"))?;

        let entries = parse_keylog_file(tmp.path())
            .map_err(|e| format!("should parse keylog file: {e:?}"))?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].label, "CLIENT_RANDOM");
        assert_eq!(entries[1].label, "SERVER_HANDSHAKE_TRAFFIC_SECRET");
        Ok(())
    }

    /// A line with non-hex characters in a field fails to parse.
    #[test]
    fn parse_keylog_invalid_hex() -> Result<(), TestError> {
        let line = "CLIENT_RANDOM ZZZZ 0011";
        assert!(parse_keylog_line(line).is_err());
        Ok(())
    }

    /// Regression: hex decoding of multibyte-UTF-8 input returns an error
    /// instead of panicking on a non-char-boundary slice (a remote DoS).
    #[test]
    fn decode_hex_multibyte_utf8_does_not_panic() -> Result<(), TestError> {
        // Regression: decode_hex checked BYTE-length parity then sliced
        // `&hex[i..i+2]` as a str. A multi-byte UTF-8 char (here '€',
        // 3 bytes) split by the 2-byte window panicked with "byte index
        // is not a char boundary" — a remote DoS via a crafted keylog
        // line. Must return Err, never panic. (Found by the smoke-fuzz
        // harness; the keylog_line fuzz target never ran here.)
        assert!(decode_hex("€a").is_err());
        assert!(decode_hex("a€").is_err());
        assert!(parse_keylog_line("CLIENT_RANDOM €€€€€€ 0011").is_err());
        // A pile of assorted multibyte chars must all fail cleanly.
        for s in ["ü", "ünf", "🔑🔑", "a🔑", "\u{80}\u{80}"] {
            let _ = decode_hex(s); // must not panic
        }
        Ok(())
    }

    // ── Security regression tests ────────────────────────────────────

    /// Constructing and dropping a `KeyLogEntry` with known secret bytes runs
    /// the zeroizing `Drop` impl without panicking.
    #[test]
    fn keylog_entry_zeroizes_on_drop() -> Result<(), TestError> {
        // Verify the Drop impl for KeyLogEntry executes without panic.
        // In safe Rust we cannot inspect freed heap memory, but we can
        // confirm the zeroization code path runs and that creating +
        // dropping entries with known secret bytes is sound.
        {
            let entry = KeyLogEntry {
                label: "CLIENT_RANDOM".to_string(),
                client_random: vec![0xAA; 32],
                secret: crate::test_material::bytes_for(
                    "tls-keylog-entry-zeroizes-on-drop-secret",
                    48,
                ),
            };
            // Sanity: values are set before drop
            assert_eq!(entry.secret.len(), 48);
            assert_eq!(entry.client_random.len(), 32);
            // entry is dropped here
        }
        // If we got here, the Drop impl ran without panic
        Ok(())
    }

    /// `zeroize_material` clears the secret, the client random, AND the label
    /// via the `zeroize` crate. The crate's `Zeroize` empties the buffers
    /// (len 0), unlike the old elidable plain loop that left them full of
    /// zeroed-but-present bytes and never touched the label.
    #[test]
    fn keylog_entry_zeroize_material_clears_all_fields() -> Result<(), TestError> {
        let mut entry = KeyLogEntry {
            label: "CLIENT_RANDOM".to_string(),
            client_random: vec![0xAA; 32],
            secret: crate::test_material::bytes_for(
                "tls-keylog-entry-zeroize-material-clears-all-fields-secret",
                48,
            ),
        };
        entry.zeroize_material();
        assert!(entry.secret.is_empty(), "secret not zeroized/cleared");
        assert!(
            entry.client_random.is_empty(),
            "client_random not zeroized/cleared"
        );
        assert!(entry.label.is_empty(), "label not zeroized/cleared");
        Ok(())
    }

    /// A keylog line that does not parse is reported by file, line number and
    /// the field that failed, and the error never carries the secret or the
    /// client random it held (CAP-1).
    #[test]
    fn a_bad_keylog_line_names_its_place_and_field_but_not_its_values() -> Result<(), TestError> {
        let parent = tempfile::tempdir()?;
        bad_keylog_lines_name_their_place_not_their_values(parent.path())
    }

    /// The same checks under a directory whose name holds `0x`, which a
    /// random temporary name sometimes does (`/tmp/.tmpPl0xeP` on CI run
    /// 42286262528's shard 1). The error names the file, so a check for a
    /// value's absence that read the path failed on the name, not on the
    /// error.
    #[test]
    fn a_bad_keylog_line_is_judged_without_its_file_name() -> Result<(), TestError> {
        let parent = tempfile::Builder::new().prefix("keylog-0x").tempdir()?;
        bad_keylog_lines_name_their_place_not_their_values(parent.path())
    }

    fn bad_keylog_lines_name_their_place_not_their_values(
        parent: &std::path::Path,
    ) -> Result<(), TestError> {
        let random = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let cases = [
            // Not hex: the secret.
            (
                format!("CLIENT_RANDOM {random} 5ECRE7notHEXzz"),
                "5ECRE7notHEXzz",
                "secret",
            ),
            // Odd length: the secret.
            (
                format!("CLIENT_RANDOM {random} abcdef12345"),
                "abcdef12345",
                "secret",
            ),
            // Not hex: the client random.
            (
                "CLIENT_RANDOM R4ND0Mnothex 0011".to_string(),
                "R4ND0Mnothex",
                "client_random",
            ),
            // Two fields where three belong.
            (format!("CLIENT_RANDOM {random}"), random, "fields"),
        ];
        for (line, value, field) in cases {
            let dir = tempfile::tempdir_in(parent)?;
            let path = dir.path().join("keys.log");
            crate::test_utils::write_private(&path, format!("# SSL key log\n{line}\n"))?;
            let err = parse_keylog_file(&path)
                .err()
                .ok_or("a malformed line must be refused")?;
            let text = format!("{err:#}");
            assert!(
                text.contains(&format!("{}:2", path.display())),
                "the error names the file and line 2: {text}"
            );
            // What the error says beyond the place: the checks for a value's
            // absence read this, because the file's name is the caller's,
            // and a random temporary name can hold `0x` or hex digits.
            let said = text.replace(&path.display().to_string(), "<file>");
            assert!(
                !said.contains(value),
                "the error repeats a key log value: {text}"
            );
            assert!(
                !said.contains(random),
                "the error repeats the line's client random: {text}"
            );
            assert!(said.contains(field), "the error names `{field}`: {text}");
            assert!(
                !said.contains("0x"),
                "the error names a byte of the line: {text}"
            );
        }
        Ok(())
    }
}
