// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Provenance tools: taking a frame pointer down to the field it names.
//!
//! [`show_evidence`](crate::mcp::server::SipnabMcp::show_evidence) answers one
//! half of #128 — *are these the bytes the claim was made against* — and hands
//! back a hexdump. That leaves the reader holding 414 bytes of Ethernet, IP,
//! UDP and SIP when what provoked the finding was one header line.
//!
//! `decode_evidence` answers the other half. It follows the same pointer
//! through the same resolver, then says what the frame CONTAINS and where each
//! SIP header sits inside it. That is the byte-range granularity #128 lists as
//! still open, delivered at the resolver rather than inside
//! [`FrameOrigin`](crate::capture::packet::FrameOrigin).
//!
//! # Why the range lives here and not in the pointer
//!
//! Widening `FrameOrigin` to `{ ordinal, digest, byte_range }` would stamp a
//! span on every packet the capture path touches, and the digest already
//! measured what that costs: hashing every frame as the reader read it spent
//! ~93% of the work on pointers nobody keeps, at 29% of two-core throughput. A
//! span has the same shape. The overwhelming majority of frames are never
//! cited, and a frame that IS cited can be read again — so the pointer stays
//! `<source>#<ordinal>@<digest>`, one text form with one parser, and the field
//! granularity comes from re-reading the frame at the moment somebody asks.
//!
//! # Why a range can be missing
//!
//! The SIP parser keeps no span per header: [`SipHeader`](crate::sip::SipHeader)
//! is `{ name, value }`. So this module walks the raw message a second time to
//! find where each logical header line sits, and a second walk of one grammar
//! can disagree with the first. Nothing here assumes it does not. Every located
//! range must reproduce the value the parser already produced; on any
//! disagreement the whole set drops and `ranges_unavailable` says which check
//! failed. Citing a neighboring header would be worse than citing none, because
//! it resolves.

use crate::mcp::errors::{self, Reason};
use crate::mcp::schema::schema_for_input;
use crate::mcp::server::SipnabMcp;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars::JsonSchema;
use rmcp::{tool, tool_router};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Parameters for `decode_evidence`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct DecodeEvidenceParams {
    /// One frame pointer, in the `<source>#<ordinal>@<digest>` form the query
    /// tools emit — as `frame` on a dialog, message or stream, and as
    /// `frame_ref` on a `lint_dialog` or `validate_message` finding. Both names
    /// carry the same text.
    ///
    /// One pointer rather than a batch: a decode is a whole packet's structure,
    /// and a batch of them fills a context window with frames nobody asked to
    /// read. `show_evidence` batches because a status line per pointer is small.
    pub frame_ref: String,
    /// Keep only the headers with this name, matched case-insensitively against
    /// the canonical long form (`Contact`, not `m`). Omit it for every header.
    ///
    /// This is the compact form of the answer, and it is the one an agent
    /// chasing a specific finding wants: a REGISTER carries a dozen headers and
    /// the malformed one is a single line.
    #[serde(default)]
    pub field: Option<String>,
}

#[tool_router(router = provenance_router, vis = "pub(crate)")]
impl SipnabMcp {
    /// Follow one frame pointer and decode the frame it names.
    ///
    /// # What comes back
    ///
    /// `status` uses the same three words as `show_evidence`, and they are
    /// deliberately not collapsible: `verified` (the frame is there and its
    /// bytes hash to what the pointer recorded), `unverified` (the frame is
    /// there, the pointer carried no digest, and nothing checked the bytes),
    /// `unresolvable` (no bytes, and `reason` says why).
    ///
    /// On a resolved frame the response adds the link type read from the
    /// capture, the innermost addressing, and — when the payload parses as SIP
    /// — the start line and one row per header. Each row carries
    /// `message_byte_start`/`message_byte_end` relative to the SIP message and
    /// `frame_byte_start`/`frame_byte_end` relative to the whole frame, so a
    /// reader can quote the offending bytes out of `show_evidence`'s hexdump or
    /// out of the capture itself.
    ///
    /// Keys stay absent rather than empty wherever the answer is unknown, which
    /// is the rule `findings_with_refs` already follows: `0` and `""` both read
    /// as real values. The frame-relative pair drops when the payload does not
    /// sit at exactly one place in the frame, and both pairs drop together when
    /// the header walk disagrees with the parse.
    ///
    /// # What it deliberately does not say
    ///
    /// No timestamp. The resolver returns the frame's bytes, not the capture
    /// record that framed them, so a time here would be manufactured — and a
    /// manufactured capture time on an evidence surface is exactly the failure
    /// this mechanism exists to prevent. `get_message` carries the message's
    /// time alongside the same pointer.
    ///
    /// A frame carrying two pipelined SIP messages over one TCP segment decodes
    /// as the first one. The pointer is frame-granular, so it cannot name the
    /// second, and reporting one message's headers under a pointer that also
    /// covers another is the honest limit of what the pointer says.
    ///
    /// # Confinement
    ///
    /// A pointer's `source` is whatever the producing run read, often an
    /// absolute path outside this server's reach. This tool never opens that
    /// path: it takes the final component and resolves it through
    /// `resolve_in_root`, the same guard the file tools use. Without it, a tool
    /// that takes a caller-supplied path and returns the decoded contents of
    /// the file there is an arbitrary-file-read primitive wearing a
    /// `readOnlyHint`.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `frame_ref` is blank. A pointer that
    /// cannot be followed is a result with `status: "unresolvable"`, never a
    /// call failure — the reason is the answer.
    #[tool(
        name = "decode_evidence",
        description = "Follows one frame pointer (the `frame` field on a \
                       dialog, message or stream, or the `frame_ref` field on \
                       a lint_dialog or validate_message finding) back to the \
                       captured frame and decodes it: link type, addressing, \
                       and — when the payload is SIP — the start line plus one \
                       row per header with that header's byte range inside \
                       both the message and the frame. Where show_evidence \
                       returns the bytes, this returns their structure, so a \
                       finding about one malformed header names the bytes of \
                       that header rather than of the whole packet. Byte \
                       ranges are omitted, with a reason, when the header walk \
                       and the parser disagree. Status is `verified`, \
                       `unverified` or `unresolvable`, as in show_evidence. \
                       Sources are confined to --mcp-file-root.",
        input_schema = schema_for_input::<DecodeEvidenceParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn decode_evidence(
        &self,
        Parameters(params): Parameters<DecodeEvidenceParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let pointer = params.frame_ref.trim();
        if pointer.is_empty() {
            return Err(errors::refuse_param(
                Reason::InvalidValue,
                "frame_ref",
                "frame_ref must name one frame pointer, in the \
                 <source>#<ordinal>@<digest> form the query tools emit. A blank \
                 string names no frame, and an empty decode would read as 'this \
                 frame holds nothing'"
                    .to_string(),
            ));
        }
        let body = decode_one(self, pointer, params.field.as_deref());
        Ok(CallToolResult::success(vec![
            ContentBlock::json(body)?,
            ContentBlock::text(crate::mcp::shape::untrusted_note()),
        ]))
    }
}

/// The answer for a pointer that leads to no bytes anyone should read.
///
/// A separate shape from the resolved one on purpose: an `unresolvable` entry
/// carries no `frame_bytes`, no addressing and no headers, so a caller cannot
/// read a partially-filled decode as a thin one.
fn unresolvable(pointer: &str, reason: String) -> Value {
    json!({
        "schema_version": 1,
        "pointer": pointer,
        "status": "unresolvable",
        "reason": reason,
    })
}

/// Answer a live-source pointer from the evidence ring, when there is one.
///
/// Returns `None` only when no ring is configured — the caller then gives the
/// standing refusal, which is the honest answer for a run that kept nothing.
///
/// With a ring, every outcome is an ANSWER, including the misses. A frame that
/// was real and has been evicted, an ordinal the ring has not reached, and a
/// source nothing is kept for are three different facts that prompt three
/// different actions, and only one of them is "use a bigger ring". Collapsing
/// them into a single "cannot be followed" is the shape of check this file
/// exists to argue against.
fn live_frame(server: &SipnabMcp, parsed: &crate::capture::packet::FrameRef) -> Option<Value> {
    use crate::capture::evidence_ring::Lookup;

    let ring = server.evidence_ring.as_ref()?;
    let source = parsed.source.as_ref();
    let ordinal = parsed.origin.ordinal;
    let lookup = ring.read().lookup(source, ordinal);
    Some(match lookup {
        Lookup::Retained(bytes) => {
            let mut view = Map::new();
            view.insert("pointer".to_string(), json!(parsed.to_string()));
            view.insert("source".to_string(), json!(source));
            view.insert("frame".to_string(), json!(ordinal));
            view.insert("frame_bytes".to_string(), json!(bytes.len()));
            // A live frame is gone the instant it was read, so nothing can be
            // re-read to check it. The pointer resolved out of a buffer this
            // process kept, which is a weaker claim than a file seek and is
            // labeled as one rather than left to be assumed.
            view.insert("resolvable".to_string(), json!("retained"));
            view.insert(
                "note".to_string(),
                json!(
                    "Answered from the evidence ring, not from a re-read. The \
                     source cannot be read again, so these bytes are what this \
                     process retained rather than something a second reader \
                     could confirm."
                ),
            );
            let shown = &bytes[..bytes.len().min(MAX_DUMPED_BYTES)];
            view.insert(
                "hexdump".to_string(),
                json!(crate::mcp::shape::fence(&crate::output::hexdump(shown))),
            );
            view.insert(
                "hexdump_truncated".to_string(),
                json!(shown.len() < bytes.len()),
            );
            Value::Object(view)
        }
        Lookup::Evicted { oldest } => unresolvable(
            &parsed.to_string(),
            format!(
                "frame {ordinal} was retained and the ring has moved past it; \
                 the oldest frame still held for '{source}' is {oldest}. The \
                 pointer is good -- the window is too small, or the question \
                 came too late."
            ),
        ),
        Lookup::NotSeen { newest } => unresolvable(
            &parsed.to_string(),
            format!(
                "the ring has not reached frame {ordinal} on '{source}'; the \
                 newest it has seen is {newest}. Nothing was lost: either this \
                 pointer is from another run, or that frame has not arrived."
            ),
        ),
        // The ring has never seen this source, so it has nothing to say about
        // it -- and the name may well be a capture file, which the caller can
        // still resolve properly. Answering here would turn "I hold nothing
        // for this" into "this cannot be followed", which is a claim the ring
        // is not entitled to make.
        Lookup::NotRetained => return None,
    })
}

/// The most bytes of a retained frame a hexdump shows: an Ethernet frame of
/// the usual size whole, and the first part of a reassembled one.
const MAX_DUMPED_BYTES: usize = 2048;

/// Follow one pointer, confine it, resolve it and decode what comes back.
///
/// The order of the refusals below matches `show_evidence`, and the ordering is
/// load-bearing rather than stylistic: a uprobe pointer has to be refused
/// BEFORE the path logic, because `Path::file_name()` on `uprobe:opensips/1234`
/// returns `"1234"` and would send it down the file-root check to answer with a
/// missing file — a wrong answer about evidence rather than an honest refusal.
fn decode_one(server: &SipnabMcp, pointer: &str, field: Option<&str>) -> Value {
    let parsed = match crate::capture::resolve::parse_pointer(pointer) {
        Ok(p) => p,
        Err(e) => return unresolvable(pointer, e.to_string()),
    };

    if matches!(
        parsed.kind,
        crate::capture::packet::FrameSource::Uprobe { .. }
    ) {
        let reason = crate::capture::resolve::resolve(&parsed).err().map_or_else(
            || "pointer names a uprobe read".to_string(),
            |e| e.to_string(),
        );
        return unresolvable(pointer, reason);
    }

    // The ring answers for sources it has SEEN, before any file logic runs. A
    // live source name has a `file_name()` like any other string -- `eth0`
    // parses as a relative path -- so keying this on the path shape sent every
    // live pointer down the file-root check to be refused for the wrong
    // reason. A source the ring has never seen falls through, because it may
    // well be a capture file.
    if let Some(value) = live_frame(server, &parsed) {
        return value;
    }

    let leaf = std::path::Path::new(parsed.source.as_ref())
        .file_name()
        .map(|s| s.to_string_lossy().into_owned());
    let Some(_) = leaf else {
        return unresolvable(
            pointer,
            format!(
                "'{}' does not name a capture file. A pointer from live capture \
                 or from a HEP listener cannot be followed: sipnab holds parsed \
                 messages, not frames, so there is nothing to seek to. \
                 `--mcp-evidence-ring <MIB>` retains recent frames so pointers \
                 inside that window can be.",
                parsed.source
            ),
        );
    };

    let crate::mcp::server::ConfinedSource {
        source: confined_source,
        name: leaf,
        opened,
    } = match server.confine_pointer_source(&parsed.source) {
        Ok(found) => found,
        Err(e) => {
            return unresolvable(
                pointer,
                format!(
                    "source '{}' is not reachable from the configured file \
                     root: {}",
                    parsed.source, e.message
                ),
            );
        }
    };

    // Resolve against the CONFINED path, never the one the pointer carried.
    // Confining rewrites the path and nothing else: the kind of thing the
    // pointer named still decides how it may be followed.
    let confined = crate::capture::packet::FrameRef {
        source: confined_source.into(),
        origin: parsed.origin,
        kind: parsed.kind.clone(),
        // The range the caller asked for is carried through confinement
        // untouched. Confining rewrites WHERE to look, never WHAT was asked
        // for, and silently widening a citation to the whole frame here would
        // answer a different question than the one the pointer posed.
        bytes: parsed.bytes.clone(),
    };
    // The link type comes back from the same open that found the frame. It
    // decides how many bytes precede the IP header, and a pointer into an
    // archive member has no file of its own to reopen for it.
    let (resolution, link_type) =
        match crate::capture::resolve::resolve_opened_with_link_type(&confined, opened) {
            Ok(r) => r,
            Err(e) => return unresolvable(pointer, e.to_string()),
        };

    let frame = resolution.bytes();
    let mut out = Map::new();
    out.insert("schema_version".to_string(), json!(1));
    out.insert("pointer".to_string(), json!(pointer));
    out.insert(
        "status".to_string(),
        json!(if resolution.is_verified() {
            "verified"
        } else {
            "unverified"
        }),
    );
    out.insert("source".to_string(), json!(leaf));
    out.insert("ordinal".to_string(), json!(parsed.origin.ordinal));
    out.insert("frame_bytes".to_string(), json!(frame.len()));

    out.insert("link_type".to_string(), json!(link_type));

    // UNIX_EPOCH, not `now()`: this field never reaches the response. The
    // resolver returns the frame's bytes without the capture record that framed
    // them, so any time put here would be invented, and `parse_packet` needs one
    // to build a packet at all.
    let packet = crate::capture::packet::Packet::with_source(
        chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        frame.to_vec(),
        frame.len(),
        frame.len(),
        Some(leaf.as_str().into()),
        link_type,
    );
    let decoded = match crate::capture::parse::parse_packet(&packet) {
        Ok(d) => d,
        Err(e) => {
            out.insert(
                "decode_unavailable".to_string(),
                json!(format!(
                    "frame {} of '{leaf}' carries no SIP-bearing transport: {e}",
                    parsed.origin.ordinal
                )),
            );
            return Value::Object(out);
        }
    };

    out.insert(
        "network".to_string(),
        json!({
            "src_addr": decoded.src_addr.to_string(),
            "dst_addr": decoded.dst_addr.to_string(),
            "src_port": decoded.src_port,
            "dst_port": decoded.dst_port,
            "transport": decoded.transport.as_str(),
        }),
    );
    out.insert("payload_bytes".to_string(), json!(decoded.payload.len()));

    // Where the transport payload sits in the frame, which turns a
    // message-relative header range into a frame-relative one. Found by search
    // rather than by subtracting header lengths, because a decapsulated or
    // reassembled payload need not be a contiguous slice of the frame at all —
    // and when it is not, this reports nothing instead of an offset.
    let payload_offset = unique_offset(frame, &decoded.payload);
    if let Some(offset) = payload_offset {
        out.insert("payload_offset".to_string(), json!(offset));
    }

    let message = match crate::sip::parser::parse_sip_bytes(
        &decoded.payload,
        decoded.timestamp,
        decoded.src_addr,
        decoded.dst_addr,
        decoded.src_port,
        decoded.dst_port,
        decoded.transport,
    ) {
        Ok(m) => m,
        Err(e) => {
            out.insert("not_sip".to_string(), json!(e.to_string()));
            return Value::Object(out);
        }
    };

    out.insert(
        "sip".to_string(),
        Value::Object(sip_view(&message, payload_offset, field)),
    );
    Value::Object(out)
}

/// The SIP half of the decode: start line, headers, and where each one sits.
fn sip_view(
    message: &crate::sip::SipMessage,
    payload_offset: Option<usize>,
    field: Option<&str>,
) -> Map<String, Value> {
    let raw = &message.raw;
    let mut sip = Map::new();
    sip.insert("is_request".to_string(), json!(message.is_request));
    if let Some(method) = &message.method {
        sip.insert("method".to_string(), json!(method.as_str()));
    }
    if let Some(code) = message.status_code {
        sip.insert("status_code".to_string(), json!(code));
    }
    if let Some(reason) = &message.reason {
        // The responder wrote this phrase. RFC 3261 fixes the CODE, never the
        // text beside it, so a proxy is free to answer `486 <anything>`.
        sip.insert(
            "reason".to_string(),
            json!(crate::mcp::shape::fence_field(reason)),
        );
    }
    if let Some(line) = memchr::memmem::find(raw, b"\r\n")
        .and_then(|end| raw.get(..end))
        .and_then(|line| std::str::from_utf8(line).ok())
    {
        // The request line carries the Request-URI, which the sender chose
        // in full. Fenced as a FIELD: a start line is one line by definition,
        // so a line break in this string is something the sender put there.
        sip.insert(
            "start_line".to_string(),
            json!(crate::mcp::shape::fence_field(line)),
        );
    }

    // The ranges come from the parse itself. `SipHeader::line_span` is recorded
    // by `parse_headers_and_body` as it walks, so a range cannot disagree with
    // the header beside it -- there is only one walk now. What this replaced
    // was a SECOND walk of the same grammar paired positionally, which parted
    // company over a line with no colon and cost every other header its range.
    let mut missing_spans = 0usize;
    let mut rows = Vec::new();
    for (index, header) in message.headers.iter().enumerate() {
        if let Some(wanted) = field
            && !header.name.eq_ignore_ascii_case(wanted)
        {
            continue;
        }
        let mut row = Map::new();
        // The largest run of sender-authored text this surface returns:
        // `decode_evidence` exists to show what the bytes actually say, so it
        // hands back EVERY header verbatim, name and value. The name is
        // fenced too -- a header name is a `token` the sender chose and an
        // unknown one is reported rather than dropped, so it is as free-form
        // as the value beside it.
        row.insert(
            "name".to_string(),
            json!(crate::mcp::shape::fence_field(header.name.as_ref())),
        );
        row.insert(
            "value".to_string(),
            json!(crate::mcp::shape::fence_field(&header.value)),
        );
        // The index a lint finding cites, so a caller holding a finding can pair
        // the two without matching on header names.
        row.insert("index".to_string(), json!(index));
        match &header.line_span {
            Some(span) => {
                let (start, end) = (span.start as usize, span.end as usize);
                row.insert("message_byte_start".to_string(), json!(start));
                row.insert("message_byte_end".to_string(), json!(end));
                if let Some(offset) = payload_offset {
                    row.insert("frame_byte_start".to_string(), json!(offset + start));
                    row.insert("frame_byte_end".to_string(), json!(offset + end));
                }
            }
            // A header that came from no bytes: synthesized, or rewritten by a
            // transform. It gets no range rather than a plausible one.
            None => missing_spans += 1,
        }
        rows.push(Value::Object(row));
    }

    sip.insert("header_count".to_string(), json!(message.headers.len()));
    sip.insert("headers_returned".to_string(), json!(rows.len()));
    sip.insert("headers".to_string(), Value::Array(rows));
    if missing_spans > 0 {
        sip.insert(
            "ranges_unavailable".to_string(),
            json!(format!(
                "{missing_spans} header(s) carry no byte range, because they \
                 came from no bytes in this message -- synthesized, or \
                 rewritten after the parse. A plausible range for one of those \
                 would point at bytes that never said it."
            )),
        );
    }
    sip
}

use crate::capture::packet::unique_offset;

// ── Tests ────────────────────────────────────────────────────────────

/// Following a pointer to a header's bytes, and refusing when the answer would
/// be a guess.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtp::stream_store::StreamStore;
    use crate::sip::dialog_store::DialogStore;
    use parking_lot::RwLock;
    use std::sync::Arc;

    type TestError = Box<dyn std::error::Error>;

    /// A server with empty stores and a file root, which is all these tools use.
    fn server_rooted(root: &std::path::Path) -> SipnabMcp {
        SipnabMcp::new(
            Arc::new(RwLock::new(DialogStore::new(16, false))),
            Arc::new(RwLock::new(StreamStore::new(16))),
        )
        .with_file_root(root)
    }

    /// A server holding a ring with one frame already in it.
    fn server_with_ring(budget: usize, frames: &[(&'static str, u64, &[u8])]) -> SipnabMcp {
        let ring = crate::capture::evidence_ring::EvidenceRing::with_capacity_bytes(budget);
        let ring = Arc::new(RwLock::new(ring));
        {
            let mut w = ring.write();
            for (source, ordinal, bytes) in frames {
                w.insert(source, *ordinal, bytes::Bytes::copy_from_slice(bytes));
            }
        }
        SipnabMcp::new(
            Arc::new(RwLock::new(DialogStore::new(16, false))),
            Arc::new(RwLock::new(StreamStore::new(16))),
        )
        .with_evidence_ring(Some(ring))
    }

    /// Without a ring, a live pointer is refused rather than half-answered.
    ///
    /// The standing answer, and it must stay standing: a run that kept nothing
    /// cannot answer. What matters here is that the refusal does not borrow the
    /// ring's vocabulary -- no "evicted", no "has not reached" -- because those
    /// describe a ring that looked, and no ring looked.
    ///
    /// It does not name the flag either, and that is a real limit rather than
    /// an oversight: `eth0` and `capture.pcap` are both just strings at this
    /// point, so a hint about live capture would be printed for a mistyped
    /// filename just as readily.
    #[test]
    fn a_live_pointer_without_a_ring_is_refused_without_the_rings_vocabulary()
    -> Result<(), TestError> {
        let server = server_rooted(std::path::Path::new("/nonexistent"));
        let value = decode_one(&server, "eth0#7", None);
        assert_eq!(
            value.get("status").and_then(Value::as_str),
            Some("unresolvable"),
            "a run with no ring must not answer a live pointer: {value}"
        );
        let reason = value["reason"].as_str().unwrap_or_default();
        assert!(
            !reason.contains("moved past") && !reason.contains("has not reached"),
            "the refusal claims a ring looked when none did: {reason}"
        );
        Ok(())
    }

    /// A retained live frame comes back, labeled for what it is.
    ///
    /// Not "resolved". A live frame is gone the instant it was read, so these
    /// bytes are what this process kept and no second reader can confirm them.
    /// That is a weaker claim than a file seek and the response says so rather
    /// than leaving a reader to assume they are the same thing.
    #[test]
    fn a_retained_live_frame_is_answered_and_labeled_retained() -> Result<(), TestError> {
        let server = server_with_ring(4096, &[("eth0", 7, b"\x45\x00 a frame")]);
        let value = decode_one(&server, "eth0#7", None);
        assert_eq!(
            value.get("resolvable").and_then(Value::as_str),
            Some("retained"),
            "a ring answer must not claim to be a re-read: {value}"
        );
        assert_eq!(value.get("frame").and_then(Value::as_u64), Some(7));
        assert!(
            value
                .get("note")
                .and_then(Value::as_str)
                .is_some_and(|n| n.contains("cannot be read again")),
            "the weaker claim is not stated: {value}"
        );
        Ok(())
    }

    /// An evicted frame says so, and says how far it missed by.
    ///
    /// The verdict an operator acts on. "Evicted" means the pointer was good
    /// and the window is too small, which is a different instruction from every
    /// other miss this can produce.
    #[test]
    fn an_evicted_live_frame_says_the_window_was_too_small() -> Result<(), TestError> {
        let frames: Vec<(&'static str, u64, &[u8])> = (0..20u64)
            .map(|o| ("eth0", o, &b"0123456789012345678901234567890123456789"[..]))
            .collect();
        let server = server_with_ring(200, &frames);
        let value = decode_one(&server, "eth0#0", None);
        let reason = value["reason"].as_str().unwrap_or_default();
        assert!(
            reason.contains("moved past it") && reason.contains("oldest"),
            "an evicted frame must say the pointer was good: {reason}"
        );
        Ok(())
    }

    /// An ordinal the ring has not reached is a different answer entirely.
    ///
    /// Reporting this as evicted would tell an operator to spend memory on a
    /// frame that never existed.
    #[test]
    fn an_unreached_ordinal_is_not_reported_as_evicted() -> Result<(), TestError> {
        let server = server_with_ring(4096, &[("eth0", 3, b"frame")]);
        let value = decode_one(&server, "eth0#900", None);
        let reason = value["reason"].as_str().unwrap_or_default();
        assert!(
            reason.contains("has not reached") && reason.contains("Nothing was lost"),
            "an unreached ordinal was described as a loss: {reason}"
        );
        assert!(
            !reason.contains("moved past"),
            "and it must not borrow the eviction story: {reason}"
        );
        Ok(())
    }

    /// A source the ring never saw is left to the file path, not claimed.
    ///
    /// The ring holds nothing for it, and "I hold nothing for this" is not the
    /// same claim as "this cannot be followed" -- the name may well be a
    /// capture file. Answering here would take a question the ring is not
    /// entitled to answer.
    #[test]
    fn a_source_the_ring_never_saw_is_left_to_the_file_path() -> Result<(), TestError> {
        let server = server_with_ring(4096, &[("eth0", 3, b"frame")]);
        let value = decode_one(&server, "eth9#3", None);
        let reason = value["reason"].as_str().unwrap_or_default();
        assert!(
            !reason.contains("moved past") && !reason.contains("has not reached"),
            "the ring answered for a source it never saw: {reason}"
        );
        assert!(
            reason.contains("file root") || reason.contains("file tools"),
            "and the file path must have had its turn: {reason}"
        );
        Ok(())
    }

    /// A private directory named for the test using it.
    ///
    /// Named per test rather than per process: a fixed path shared by two tests
    /// in one binary is state they poison for each other, and the failure is a
    /// flake that only appears under a full run.
    fn scratch(name: &str) -> Result<crate::test_scratch::ScratchDir, TestError> {
        let dir = crate::test_scratch::ScratchDir::new(&format!("sipnab-decode-evidence-{name}-"))
            .map_err(|e| format!("scratch dir: {e}"))?;
        Ok(dir)
    }

    /// Copy one of the repo's sample captures into `root` and return its path.
    fn seed(root: &std::path::Path, sample: &str) -> Result<std::path::PathBuf, TestError> {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/pcap-samples")
            .join(sample);
        let dst = root.join(sample);
        std::fs::copy(&src, &dst)?;
        Ok(dst)
    }

    /// The bytes of frame `ordinal` in a classic little-endian pcap.
    ///
    /// Read here, independently of everything under test, so an assertion can
    /// compare the tool's byte range against the capture on disk rather than
    /// against a number this file wrote down.
    fn frame_bytes(path: &std::path::Path, ordinal: usize) -> Result<Vec<u8>, TestError> {
        let data = std::fs::read(path)?;
        let mut offset = 24;
        for index in 0.. {
            let header: [u8; 16] = data[offset..offset + 16].try_into()?;
            let caplen = u32::from_le_bytes(header[8..12].try_into()?) as usize;
            let body = data[offset + 16..offset + 16 + caplen].to_vec();
            if index == ordinal {
                return Ok(body);
            }
            offset += 16 + caplen;
        }
        Err(format!("pcap holds no record {ordinal}").into())
    }

    /// The JSON payload of a tool result.
    fn payload(result: &CallToolResult) -> Result<Value, TestError> {
        let note = crate::mcp::shape::untrusted_note();
        let text = result
            .content
            .iter()
            .filter_map(|c| c.as_text())
            .map(|t| t.text.clone())
            .find(|t| *t != note)
            .ok_or("a payload block")?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Call the tool for one pointer.
    async fn decode(
        server: &SipnabMcp,
        pointer: &str,
        field: Option<&str>,
    ) -> Result<Value, TestError> {
        let result = server
            .decode_evidence(Parameters(DecodeEvidenceParams {
                frame_ref: pointer.to_string(),
                field: field.map(str::to_string),
            }))
            .await?;
        payload(&result)
    }

    /// THE test: the byte range must land on the header's bytes in the capture.
    ///
    /// This is what #128 asked for and did not have — a finding about a
    /// malformed `Contact` pointing at the `Contact` rather than at the packet.
    /// The assertion slices the capture file itself with the range the tool
    /// returned, so it holds only if the range is right in the file's own
    /// coordinates. Nothing here is a pinned offset: a recompiled fixture moves
    /// both sides together.
    #[tokio::test]
    async fn a_field_range_lands_on_that_header_in_the_capture() -> Result<(), TestError> {
        let root = scratch("field-range")?;
        let capture = seed(&root, "sip-register.pcap")?;
        let frame = frame_bytes(&capture, 0)?;

        let value = decode(
            &server_rooted(&root),
            &format!("{}#0", capture.display()),
            Some("Contact"),
        )
        .await?;

        assert_eq!(
            value["sip"]["headers_returned"], 1,
            "the field filter must keep the one Contact and drop the rest: {value}"
        );
        let row = &value["sip"]["headers"][0];
        let start = row["frame_byte_start"].as_u64().unwrap_or_default() as usize;
        let end = row["frame_byte_end"].as_u64().unwrap_or_default() as usize;
        assert!(
            start < end && end <= frame.len(),
            "the range must sit inside the frame: {value}"
        );
        assert_eq!(
            std::str::from_utf8(&frame[start..end]).unwrap_or_default(),
            "Contact: <sip:alice@192.0.2.101:5060>",
            "the frame-relative range must quote the Contact header out of the \
             capture file itself, header name included: {value}"
        );

        let msg_start = row["message_byte_start"].as_u64().unwrap_or_default() as usize;
        assert!(
            msg_start < start,
            "the message-relative offset must sit before the frame-relative one \
             by the length of the link/IP/transport headers, not equal it: {value}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A pointer carrying a digest reports `verified`; the same pointer without
    /// one reports `unverified`, and never the other way round.
    ///
    /// Collapsing the two is the manufactured confidence the whole mechanism
    /// exists to prevent, so it is asserted here and not inherited from
    /// `show_evidence`.
    #[tokio::test]
    async fn a_digest_separates_verified_from_unverified() -> Result<(), TestError> {
        let root = scratch("digest")?;
        let capture = seed(&root, "sip-register.pcap")?;
        let digest = crate::capture::packet::frame_digest(&frame_bytes(&capture, 0)?);
        let server = server_rooted(&root);

        let bare = decode(&server, &format!("{}#0", capture.display()), None).await?;
        assert_eq!(
            bare["status"], "unverified",
            "a pointer with no digest was checked against nothing and must say \
             so: {bare}"
        );

        let sealed = decode(
            &server,
            &format!("{}#0@{digest:016x}", capture.display()),
            None,
        )
        .await?;
        assert_eq!(
            sealed["status"], "verified",
            "a pointer whose digest matches the frame must report it: {sealed}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// The link type comes from the capture, not from an assumption.
    ///
    /// `linux-sll-pppoe.pcap` is DLT 113 with a PPPoE session inside it, so the
    /// IP header sits 27 bytes further in than Ethernet would put it. Decoding
    /// it as DLT 1 does not fail loudly — it reads addressing out of the wrong
    /// bytes — which is why this asserts the decoded addresses rather than the
    /// absence of an error.
    #[tokio::test]
    async fn the_link_type_comes_from_the_capture_not_from_ethernet() -> Result<(), TestError> {
        let root = scratch("link-type")?;
        let capture = seed(&root, "linux-sll-pppoe.pcap")?;

        let value = decode(
            &server_rooted(&root),
            &format!("{}#0", capture.display()),
            None,
        )
        .await?;

        assert_eq!(
            value["link_type"], 113,
            "DLT 113 is what the file says: {value}"
        );
        assert_eq!(
            value["network"]["src_addr"], "192.0.2.10",
            "the addressing must come out of the SLL/PPPoE frame: {value}"
        );
        assert_eq!(
            value["sip"]["method"], "INVITE",
            "the payload must decode as the INVITE it is: {value}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A pointer whose source escapes the file root returns no decode.
    ///
    /// The reason this tool needs the test more than most: it takes a
    /// caller-supplied string, pulls a path out of it, and reports the contents
    /// of the file there. Asserted on the EFFECT — no addressing, no headers —
    /// so a reworded refusal cannot turn this green while the read succeeds.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_pointer_escaping_the_file_root_decodes_nothing() -> Result<(), TestError> {
        let base = scratch("escape")?;
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root)?;
        std::fs::create_dir_all(&outside)?;
        // A REAL capture outside the root, so a bypass would actually succeed.
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/pcap-samples/sip-register.pcap");
        let hidden = outside.join("hidden.pcap");
        std::fs::copy(&src, &hidden)?;

        let value = decode(
            &server_rooted(&root),
            &format!("{}#0", hidden.display()),
            None,
        )
        .await?;

        assert_eq!(value["status"], "unresolvable", "{value}");
        assert!(
            value.get("network").is_none() && value.get("sip").is_none(),
            "a refused pointer must return no decode at all: {value}"
        );
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    /// A frame that is not SIP says so, and offers no SIP object.
    ///
    /// Frame 7 of `rtp-protocol.pcap` is the first media packet after the
    /// signaling: it decodes cleanly down to UDP and its payload is an RTP
    /// header, so this separates "the frame would not decode" from "the frame
    /// decoded and carries no message".
    #[tokio::test]
    async fn a_frame_that_is_not_sip_says_so_rather_than_showing_an_empty_message()
    -> Result<(), TestError> {
        let root = scratch("not-sip")?;
        let capture = seed(&root, "rtp-protocol.pcap")?;

        let value = decode(
            &server_rooted(&root),
            &format!("{}#7", capture.display()),
            None,
        )
        .await?;

        assert!(
            value.get("sip").is_none(),
            "an RTP frame must not come back with a SIP object: {value}"
        );
        assert!(
            value["not_sip"].as_str().is_some_and(|s| !s.is_empty()),
            "and it must say why the payload is not a message: {value}"
        );
        assert!(
            value["network"]["transport"].as_str().is_some(),
            "the frame still decoded down to transport, so that half stays: \
             {value}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A blank pointer is refused rather than answered with an empty decode.
    #[tokio::test]
    async fn a_blank_pointer_is_refused() -> Result<(), TestError> {
        let root = scratch("blank")?;
        let err = server_rooted(&root)
            .decode_evidence(Parameters(DecodeEvidenceParams {
                frame_ref: "   ".to_string(),
                field: None,
            }))
            .await
            .err()
            .ok_or("a blank pointer must be refused")?;
        assert!(
            err.message.contains("frame_ref"),
            "the refusal must name the parameter at fault: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A malformed pointer is a result with a reason, not a failed call.
    #[tokio::test]
    async fn a_malformed_pointer_answers_with_its_reason() -> Result<(), TestError> {
        let root = scratch("malformed")?;
        let value = decode(&server_rooted(&root), "not a pointer at all", None).await?;
        assert_eq!(value["status"], "unresolvable", "{value}");
        assert!(
            value["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "an unfollowable pointer must say why: {value}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A folded header's range covers the continuation line too.
    ///
    /// The mutation this holds: stopping the span at the first CRLF cites half
    /// a header, and half a header still resolves — which is what makes it read
    /// as evidence.
    #[test]
    fn a_folded_header_is_one_range_covering_both_lines() -> Result<(), TestError> {
        let raw = b"REGISTER sip:example.com SIP/2.0\r\n\
                    Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
                    Contact: <sip:alice@192.0.2.1>\r\n \
                    ;expires=180\r\n\
                    Content-Length: 0\r\n\r\n";
        let message = crate::sip::parser::parse_sip(
            raw,
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            "192.0.2.1".parse()?,
            "192.0.2.2".parse()?,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )?;

        assert_eq!(message.headers.len(), 3, "three headers, folding included");
        let span = message.headers[1]
            .line_span
            .clone()
            .ok_or("a parsed header names its own bytes")?;
        let contact = &message.raw[span.start as usize..span.end as usize];
        assert!(
            contact.ends_with(b";expires=180"),
            "the range must run to the end of the folded continuation, not stop \
             at the first CRLF: {:?}",
            std::str::from_utf8(contact)
        );
        Ok(())
    }

    /// A line the parser drops costs no other header its range.
    ///
    /// This is what threading the span through the parser bought. The ranges
    /// used to come from a SECOND walk of the header grammar, paired with the
    /// parse positionally, and a line with no colon parted the two: the walk
    /// counted it, the parser dropped it, and every later range would have
    /// cited one header early. The only safe answer then was to drop the whole
    /// set and say so.
    ///
    /// There is one walk now, so the junk line simply produces no header and
    /// the three real ones each name their own bytes.
    #[test]
    fn a_line_the_parser_drops_costs_no_other_header_its_range() -> Result<(), TestError> {
        let raw = b"REGISTER sip:example.com SIP/2.0\r\n\
                    Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
                    this line carries no colon\r\n\
                    Contact: <sip:alice@192.0.2.1>\r\n\
                    Content-Length: 0\r\n\r\n";
        let message = crate::sip::parser::parse_sip(
            raw,
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            "192.0.2.1".parse()?,
            "192.0.2.2".parse()?,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )?;

        assert_eq!(
            message.headers.len(),
            3,
            "the parser drops the colon-less line"
        );
        for header in &message.headers {
            let span = header
                .line_span
                .clone()
                .ok_or("every parsed header names its bytes, junk line or not")?;
            let line = &message.raw[span.start as usize..span.end as usize];
            let text = std::str::from_utf8(line)?;
            let (name, value) = text.split_once(':').ok_or("a header line")?;
            assert!(
                name.trim().eq_ignore_ascii_case(header.name.as_ref()),
                "the range cites {name:?} for the header the parser called {:?}",
                header.name
            );
            assert_eq!(value.trim(), header.value, "for {:?}", header.name);
        }

        let view = sip_view(&message, Some(42), None);
        assert!(
            !view.contains_key("ranges_unavailable"),
            "nothing is unavailable any more: {view:?}"
        );
        assert!(
            view["headers"]
                .as_array()
                .is_some_and(|rows| rows.iter().all(|r| r.get("frame_byte_start").is_some())),
            "every header must carry a frame-relative range: {view:?}"
        );
        Ok(())
    }

    /// A header that came from no bytes gets no range, and the view says so.
    ///
    /// Headers are also built by hand — synthesized in a test, or rewritten by
    /// a transform. Those carry no span, and a plausible range invented for one
    /// would point at bytes that never said it. The count of them is reported
    /// rather than left to be inferred from a missing key.
    #[test]
    fn a_header_that_came_from_no_bytes_is_reported_without_a_range() -> Result<(), TestError> {
        let raw = b"REGISTER sip:example.com SIP/2.0\r\n\
                    Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
                    Contact: <sip:alice@192.0.2.1>\r\n\
                    Content-Length: 0\r\n\r\n";
        let mut message = crate::sip::parser::parse_sip(
            raw,
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            "192.0.2.1".parse()?,
            "192.0.2.2".parse()?,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )?;

        message.headers.push(crate::sip::SipHeader {
            name: "X-Added-Later".into(),
            value: "by a transform, not by the sender".to_string(),
            line_span: None,
        });

        let view = sip_view(&message, Some(42), None);
        let why = view["ranges_unavailable"]
            .as_str()
            .ok_or("the view must say a header carries no range")?;
        assert!(why.contains('1'), "the reason must name how many: {why}");
        let rows = view["headers"].as_array().ok_or("rows")?;
        assert!(
            rows.last()
                .is_some_and(|r| r.get("frame_byte_start").is_none()),
            "the synthesized header must carry no range: {rows:?}"
        );
        assert!(
            rows[..rows.len() - 1]
                .iter()
                .all(|r| r.get("frame_byte_start").is_some()),
            "and it must cost the real headers nothing: {rows:?}"
        );
        Ok(())
    }

    /// Every parsed header's range reproduces the value the parser read.
    ///
    /// The invariant the old two-walk design had to CHECK at runtime, which
    /// threading the span through the parser turns into a property of the
    /// parse. It is asserted rather than assumed, because the parser unfolds
    /// continuation lines and a span that stopped at the first one would still
    /// look plausible.
    #[test]
    fn every_range_reproduces_the_value_the_parser_read() -> Result<(), TestError> {
        let raw = b"REGISTER sip:example.com SIP/2.0\r\n\
                    Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
                    Contact: <sip:alice@192.0.2.1>\r\n\
                    Expires: 3600\r\n\
                    Content-Length: 0\r\n\r\n";
        let message = crate::sip::parser::parse_sip(
            raw,
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            "192.0.2.1".parse()?,
            "192.0.2.2".parse()?,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )?;

        assert!(!message.headers.is_empty());
        for header in &message.headers {
            let span = header.line_span.clone().ok_or("a span")?;
            let text = std::str::from_utf8(&message.raw[span.start as usize..span.end as usize])?;
            let (_, value) = text.split_once(':').ok_or("a header line")?;
            assert_eq!(
                value.trim(),
                header.value,
                "the bytes for {:?} carry a different value",
                header.name
            );
        }
        Ok(())
    }

    /// An ambiguous anchor produces no frame-relative range.
    #[test]
    fn an_ambiguous_payload_offset_is_no_offset() -> Result<(), TestError> {
        assert_eq!(unique_offset(b"abcXYZdef", b"XYZ"), Some(3));
        assert_eq!(
            unique_offset(b"XYZabcXYZ", b"XYZ"),
            None,
            "two matches name no single place, and picking the first would be a \
             coin toss dressed as evidence"
        );
        assert_eq!(
            unique_offset(b"abc", b""),
            None,
            "an empty needle is nowhere"
        );
        Ok(())
    }
}
