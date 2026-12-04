// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Neutralizing capture-derived text for embedding in Mermaid source.
//!
//! # Why this module is ungated
//!
//! sipnab renders Mermaid from two places that cannot share a feature: the TUI
//! exporter under `feature = "tui"`, and the browser analyzer in
//! `crate::wasm`, which compiles only for `target_arch = "wasm32"` where
//! `native` is off. `crate::output` is gated on `native`, so it cannot hold a
//! rule the wasm build needs. That gap is not academic — it is why the escaping
//! fix reached one generator and not the other, and why `msg.reason`, the
//! reason phrase written by whoever sent the packet, was interpolated raw into
//! diagram source the website hands to the reader as a `.mmd` download.
//!
//! One rule, one module, reachable from every target.

/// Neutralize untrusted text for embedding in a Mermaid label or note.
///
/// # What it defends against
///
/// A label is sender-written: a SIP reason phrase, a `User-Agent`, an SDP
/// session name, a resolved PTR record. Mermaid's grammar gives several of
/// those characters meaning, so text that arrives from the wire can otherwise
/// end the statement and have what follows parsed as diagram syntax.
///
/// * `\n` and `\r` become spaces. A statement ends at the newline, so a label
///   carrying one splits into an arrow plus an attacker-chosen second line.
/// * `#` becomes `#35;`. It opens Mermaid's own numeric entity escapes, so an
///   unescaped one lets a label spell any character it likes.
/// * `;` becomes `#59;`, `<` becomes `#60;`, `>` becomes `#62;`. Removing raw
///   angle brackets also means the HTML wrapper the TUI writes can never
///   receive label-injected markup.
/// * `%` becomes `#37;`. `%%` introduces a Mermaid comment: the vendored
///   renderer's lexer carries `%%(?!\{)[^\n]+\n?` and message-text rules of the
///   form `%%)|[^\n\r]*)`, so a label containing `%%` truncates there. A
///   truncated label is a quiet wrong answer rather than a loud one, which is
///   the worse failure.
///
/// Every replacement is a Mermaid numeric entity, so the rendered diagram shows
/// the original glyph. The reader sees what the packet said; the parser does
/// not.
///
/// # Arguments
///
/// * `s` — capture-derived text.
///
/// # Returns
///
/// The same text with the characters above replaced. Non-special characters,
/// including every non-ASCII one, pass through unchanged.
#[must_use]
pub fn escape_mermaid_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' | '\r' => out.push(' '),
            '#' => out.push_str("#35;"),
            '%' => out.push_str("#37;"),
            ';' => out.push_str("#59;"),
            '<' => out.push_str("#60;"),
            '>' => out.push_str("#62;"),
            _ => out.push(ch),
        }
    }
    out
}

/// A Mermaid participant id derived from a position, not from an address.
///
/// # Why positional
///
/// The previous scheme mapped `.` and `:` to `_` in the address. That is
/// ambiguous for IPv6 — `fd00::1` and `fd00:0:0:1` collapse to the same id, so
/// two distinct endpoints silently merge into one lifeline — and it puts
/// capture-derived text where Mermaid expects an identifier. A positional id
/// cannot collide and cannot carry a payload; the address belongs in the `as`
/// label, where it is escaped like any other capture-derived text.
#[must_use]
pub fn participant_id(index: usize) -> String {
    format!("p{index}")
}

/// Edges the vendored renderer accepts before it refuses the diagram.
///
/// `website/static/js/mermaid.min.js` carries `maxEdges:500` and
/// `maxTextSize:5e4`. Past either it renders NOTHING — no partial picture, no
/// error a reader would connect to the cause — so a diagram that walks past
/// this is a blank panel, which is the worst way for an export to fail.
pub const RENDERER_MAX_EDGES: usize = 500;

/// Messages any sipnab-generated diagram will draw.
///
/// Below [`RENDERER_MAX_EDGES`] with room to spare: an arrow is one edge, but
/// a `Note` is another, and a diagram that only just fits is one feature away
/// from not fitting.
pub const MAX_MESSAGES: usize = 200;

// Asserted at compile time rather than in a test: both are constants, and a
// cap that drifted past the renderer's limit would produce blank exports on
// the one surface that actually renders them.
const _: () = assert!(
    MAX_MESSAGES < RENDERER_MAX_EDGES,
    "the message cap must leave the renderer room, or the export renders as \
     nothing at all"
);

/// A Mermaid `sequenceDiagram` for one dialog's messages.
///
/// # Why this lives here
///
/// The TUI has had a Mermaid exporter for some time and `render_ladder` — the
/// MCP tool named for a ladder — returned tables. An agent asking for a ladder
/// got a call report. This module is ungated, so the same generator serves the
/// agent surface, and the escaping rule is the one every target already shares.
///
/// # Bounds
///
/// The vendored renderer refuses a diagram over `maxEdges: 500` or
/// `maxTextSize: 50000` outright rather than degrading, so the output is
/// capped and says so **inside the diagram** — a truncated ladder that does not
/// admit it is a wrong picture rather than a partial one. Truncation lands on
/// a message boundary, never mid-exchange.
///
/// # Arguments
///
/// * `rows` — `(from, to, label, is_request)` per message, in capture order.
/// * `max_messages` — how many arrows to draw before truncating.
///
/// # Returns
///
/// Mermaid source. Participants are positional ids with the address carried
/// only in the label, so no capture-derived text reaches an identifier.
#[must_use]
pub fn sequence_diagram(rows: &[(String, String, String, bool)], max_messages: usize) -> String {
    let rows: Vec<DiagramRow> = rows
        .iter()
        .map(|(from, to, label, is_request)| DiagramRow {
            from: from.clone(),
            to: to.clone(),
            label: label.clone(),
            is_request: *is_request,
            note: None,
        })
        .collect();
    sequence_diagram_rows(&rows, &|endpoint| endpoint.to_string(), max_messages)
}

/// One message in a sequence diagram.
///
/// `note` carries what the ladder computed and the export used to throw away:
/// the timestamp offset, the post-dial delay, an SDP badge, a diagnosis. Those
/// annotations are the reason to draw the diagram at all — seven bare arrows
/// are a picture of the protocol, not of the call.
#[derive(Debug, Clone)]
pub struct DiagramRow {
    /// Sending endpoint identity.
    pub from: String,
    /// Receiving endpoint identity.
    pub to: String,
    /// The arrow's own label — a method, or a status line.
    pub label: String,
    /// Requests draw a solid arrow, responses a dashed one.
    pub is_request: bool,
    /// What the ladder knew about this message, if anything.
    pub note: Option<String>,
}

/// The full form: rows that may carry annotations, plus a label resolver.
///
/// # Arguments
/// * `rows` — messages in capture order.
/// * `label_for` — display name for an endpoint identity.
/// * `max_messages` — arrows to draw before truncating.
#[must_use]
pub fn sequence_diagram_rows(
    rows: &[DiagramRow],
    label_for: &dyn Fn(&str) -> String,
    max_messages: usize,
) -> String {
    let mut participants: Vec<&str> = Vec::new();
    for row in rows {
        for endpoint in [row.from.as_str(), row.to.as_str()] {
            if !participants.contains(&endpoint) {
                participants.push(endpoint);
            }
        }
    }

    let mut out = String::from(
        "sequenceDiagram
    autonumber
",
    );
    for (i, p) in participants.iter().enumerate() {
        // The id is positional and the address is escaped into the label: an
        // id cannot carry a payload, and an IPv6 address mangled into an
        // identifier can collide with a different one.
        out.push_str(&format!(
            "    participant {} as {}
",
            participant_id(i),
            escape_mermaid_label(&label_for(p))
        ));
    }
    out.push('\n');

    let index = |addr: &str| {
        participants
            .iter()
            .position(|p| *p == addr)
            .map_or_else(|| "p0".to_string(), participant_id)
    };

    for row in rows.iter().take(max_messages) {
        out.push_str(&format!(
            "    {}{}{}: {}
",
            index(&row.from),
            if row.is_request { "->>" } else { "-->>" },
            index(&row.to),
            escape_mermaid_label(&row.label)
        ));
        // What the ladder knew, attached to the arrow it belongs to. Without
        // this the export is seven bare arrows: a picture of the protocol
        // rather than of the call, and the annotations are the reason to draw
        // it at all.
        if let Some(note) = &row.note
            && !note.is_empty()
        {
            out.push_str(&format!(
                "    Note right of {}: {}
",
                index(&row.to),
                escape_mermaid_label(note)
            ));
        }
    }

    if rows.len() > max_messages {
        // In sipnab's own voice, and inside the diagram so it cannot be
        // separated from the picture it qualifies.
        out.push_str(&format!(
            "    Note over {},{}: sipnab: {} of {} messages shown (message cap)\n",
            participant_id(0),
            participant_id(participants.len().saturating_sub(1)),
            max_messages,
            rows.len()
        ));
    }
    out
}

/// The same diagram, with a caller-supplied display name per endpoint.
///
/// The TUI resolves an endpoint to a name (`--name-mode`, static or DNS) and
/// shows that instead of the bare address. Routing its export through the
/// address-only form would have silently dropped the operator's own name
/// resolution from every exported diagram — the identity stays the address,
/// because two endpoints can resolve to the same truncated name, and only the
/// LABEL changes.
///
/// # Arguments
///
/// * `rows` — `(from, to, label, is_request)` per message, in capture order.
///   `from`/`to` are identities, not display text.
/// * `label_for` — display name for an endpoint identity.
/// * `max_messages` — how many arrows to draw before truncating.
#[must_use]
pub fn sequence_diagram_with_labels(
    rows: &[(String, String, String, bool)],
    label_for: &dyn Fn(&str) -> String,
    max_messages: usize,
) -> String {
    let rows: Vec<DiagramRow> = rows
        .iter()
        .map(|(from, to, label, is_request)| DiagramRow {
            from: from.clone(),
            to: to.clone(),
            label: label.clone(),
            is_request: *is_request,
            note: None,
        })
        .collect();
    sequence_diagram_rows(&rows, label_for, max_messages)
}

/// Codec names an SDP session offers, across all media sections, in
/// appearance order.
///
/// Prefers `a=rtpmap` encoding names; a media section with no rtpmap falls
/// back to the well-known static payload types (0/8/9/18/4/3/101) and passes
/// unknown formats through verbatim. Shared by the TUI ladder and
/// [`dialog_rows`], so a badge reads the same on every surface.
#[must_use]
pub fn codec_list(session: &crate::sip::sdp::SdpSession) -> Vec<String> {
    let mut codecs = Vec::new();
    for media in &session.media {
        for rm in &media.rtpmap {
            codecs.push(rm.encoding.clone());
        }
        if media.rtpmap.is_empty() {
            for f in &media.formats {
                let name = match f.as_str() {
                    "0" => "PCMU",
                    "8" => "PCMA",
                    "9" => "G722",
                    "18" => "G729",
                    "4" => "G723",
                    "3" => "GSM",
                    "101" => "telephone-event",
                    o => o,
                };
                codecs.push(name.to_string());
            }
        }
    }
    codecs
}

/// What changed between a call's previous SDP and this one: codecs added
/// (`+X`), removed (`−X`, U+2212), and a move onto or off hold.
///
/// `None` when nothing changed. Shared by the TUI ladder and [`dialog_rows`].
#[must_use]
pub fn sdp_badge(
    previous: (&[String], crate::sip::sdp::SdpDirection),
    current: (&[String], crate::sip::sdp::SdpDirection),
) -> Option<String> {
    use crate::sip::sdp::SdpDirection;
    let (prev_codecs, prev_dir) = previous;
    let (codecs, dir) = current;
    let mut parts: Vec<String> = Vec::new();
    for c in codecs {
        if !prev_codecs.contains(c) {
            parts.push(format!("+{c}"));
        }
    }
    for c in prev_codecs {
        if !codecs.contains(c) {
            parts.push(format!("\u{2212}{c}"));
        }
    }
    match (dir, prev_dir) {
        (SdpDirection::SendOnly | SdpDirection::Inactive, SdpDirection::SendRecv) => {
            parts.push("HOLD".to_string());
        }
        (SdpDirection::SendRecv, SdpDirection::SendOnly | SdpDirection::Inactive) => {
            parts.push("UNHOLD".to_string());
        }
        _ => {}
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// Diagram rows for one dialog's messages, each with what the ladder knows
/// about it as its note.
///
/// The note joins, with a middle dot: the offset from the first message;
/// `PDD <n>ms` on the first 180 when `pdd_ms` is known; the SDP change badge
/// ([`sdp_badge`]); and `retransmission`. Endpoints are written with
/// [`crate::net::endpoint_label`], so an IPv6 address is bracketed and its
/// port cannot be read as part of it. MCP's `render_ladder` and the browser
/// analyzer both draw from this, so the two cannot annotate differently.
#[must_use]
pub fn dialog_rows(
    messages: &[crate::sip::message::SipMessage],
    pdd_ms: Option<i64>,
) -> Vec<DiagramRow> {
    let first = messages.first().map(|m| m.timestamp);
    let mut pdd_noted = false;
    let mut last_sdp: std::collections::HashMap<
        String,
        (Vec<String>, crate::sip::sdp::SdpDirection),
    > = std::collections::HashMap::new();
    messages
        .iter()
        .map(|m| {
            let label = m.label();
            let mut parts: Vec<String> = Vec::new();
            if let Some(first) = first {
                let ms = m.timestamp.signed_duration_since(first).num_milliseconds();
                parts.push(format!("+{:.3}s", ms as f64 / 1000.0));
            }
            if !pdd_noted
                && !m.is_request
                && m.status_code == Some(180)
                && let Some(pdd) = pdd_ms
            {
                parts.push(format!("PDD {pdd}ms"));
                pdd_noted = true;
            }
            if let Some(session) = m.sdp() {
                let codecs = codec_list(&session);
                let dir = session
                    .media
                    .first()
                    .map_or(crate::sip::sdp::SdpDirection::SendRecv, |x| x.direction);
                let call = m.call_id().unwrap_or("").to_string();
                if let Some((prev_codecs, prev_dir)) = last_sdp.get(&call)
                    && let Some(badge) = sdp_badge((prev_codecs, *prev_dir), (&codecs, dir))
                {
                    parts.push(badge);
                }
                last_sdp.insert(call, (codecs, dir));
            }
            if m.is_retransmission {
                parts.push("retransmission".to_string());
            }
            DiagramRow {
                from: crate::net::endpoint_label(m.src_addr, m.src_port),
                to: crate::net::endpoint_label(m.dst_addr, m.dst_port),
                label,
                is_request: m.is_request,
                note: (!parts.is_empty()).then(|| parts.join(" \u{b7} ")),
            }
        })
        .collect()
}

/// The browser analyzer's diagram of one dialog: [`dialog_rows`] drawn by
/// [`sequence_diagram_rows`] with each endpoint as its own label, capped at
/// [`MAX_MESSAGES`].
///
/// `wasm::Analyzer::export_mermaid` compiles only for wasm32, so the native
/// suite cannot call it; it delegates here, and this is what the tests drive.
#[must_use]
pub fn messages_diagram(
    messages: &[crate::sip::message::SipMessage],
    pdd_ms: Option<i64>,
) -> String {
    sequence_diagram_rows(
        &dialog_rows(messages, pdd_ms),
        &|endpoint: &str| endpoint.to_string(),
        MAX_MESSAGES,
    )
}

/// The browser analyzer's Mermaid export: the dialog `call_id` names in
/// `store`, drawn by [`messages_diagram`] with its post-dial delay, or an
/// empty string when the store holds no such dialog.
///
/// `wasm::Analyzer::export_mermaid` is one call to this, so the lookup and the
/// PDD are covered by the native suite rather than only by a wasm32 build
/// nothing runs.
#[must_use]
pub fn dialog_diagram(store: &crate::sip::dialog_store::DialogStore, call_id: &str) -> String {
    store.get(call_id).map_or_else(String::new, |dialog| {
        messages_diagram(&dialog.messages, dialog.timing.pdd_ms())
    })
}

/// Both Mermaid generators (the TUI export and the browser analyzer) build
/// their source with [`sequence_diagram_rows`], so these properties hold for
/// whatever text a capture puts in a label, a note or an endpoint.
#[cfg(test)]
mod injection_properties {
    use super::*;

    /// `out` with every Mermaid entity (`#<digits>;`) and both arrow tokens
    /// removed: what is left must hold no character Mermaid gives a meaning.
    fn without_entities_and_arrows(out: &str) -> String {
        let arrows = out.replace("->>", "");
        let mut kept = String::with_capacity(arrows.len());
        let mut rest = arrows.as_str();
        while let Some(i) = rest.find('#') {
            kept.push_str(&rest[..i]);
            let after = &rest[i + 1..];
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && after.as_bytes().get(digits) == Some(&b';') {
                rest = &after[digits + 1..];
            } else {
                kept.push('#');
                rest = after;
            }
        }
        kept.push_str(rest);
        kept
    }

    fn rows_strategy() -> impl proptest::strategy::Strategy<Value = Vec<DiagramRow>> {
        use proptest::prelude::{Just, Strategy, any, prop_oneof};
        let endpoint = prop_oneof![
            Just("198.51.100.1:5060".to_string()),
            Just("[2001:db8::1]:5060".to_string()),
            any::<String>(),
        ];
        proptest::collection::vec(
            (
                endpoint.clone(),
                endpoint,
                any::<String>(),
                any::<bool>(),
                proptest::option::of(any::<String>()),
            )
                .prop_map(|(from, to, label, is_request, note)| DiagramRow {
                    from,
                    to,
                    label,
                    is_request,
                    note,
                }),
            1..8,
        )
    }

    proptest::proptest! {
        /// No label, note or endpoint name can add a statement: the line
        /// count is fixed by the rows alone.
        #[test]
        fn capture_text_cannot_add_a_statement(rows in rows_strategy()) {
            let out = sequence_diagram_rows(&rows, &|e: &str| e.to_string(), MAX_MESSAGES);
            let mut participants: Vec<&str> = Vec::new();
            for r in &rows {
                for e in [r.from.as_str(), r.to.as_str()] {
                    if !participants.contains(&e) {
                        participants.push(e);
                    }
                }
            }
            let notes = rows.iter().filter(|r| r.note.as_ref().is_some_and(|n| !n.is_empty())).count();
            let expected = 2 + participants.len() + 1 + rows.len() + notes;
            proptest::prop_assert_eq!(out.lines().count(), expected, "{}", out);
        }

        /// Every character Mermaid reads as syntax reaches the source only as
        /// an entity, whichever field of the capture carried it.
        #[test]
        fn capture_text_reaches_the_source_only_as_entities(rows in rows_strategy()) {
            let out = sequence_diagram_rows(&rows, &|e: &str| e.to_string(), MAX_MESSAGES);
            let left = without_entities_and_arrows(&out);
            for special in ['#', '%', ';', '<', '>', '\r'] {
                proptest::prop_assert!(
                    !left.contains(special),
                    "{:?} reached the diagram source unescaped: {}",
                    special,
                    out
                );
            }
        }
    }

    #[test]
    fn the_entity_stripper_keeps_a_bare_introducer() {
        assert_eq!(
            without_entities_and_arrows("a#59;b#c#;d->>e"),
            "ab#c#;de",
            "an entity and an arrow are removed; a lone # and a #; that is not an entity stay"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestError = Box<dyn std::error::Error>;

    /// A reason phrase cannot end the statement it sits in.
    ///
    /// The defect this module exists for: `SIP/2.0 500 x\nNote over a,b: owned`
    /// as a reason phrase put an attacker-chosen Mermaid statement into the
    /// diagram.
    #[test]
    fn a_newline_cannot_split_a_label_into_a_second_statement() -> Result<(), TestError> {
        let out = escape_mermaid_label("Busy\nNote over p0,p1: injected");
        assert!(!out.contains('\n'), "got {out:?}");
        assert!(out.starts_with("Busy Note"), "got {out:?}");
        Ok(())
    }

    /// A carriage return is neutralized too.
    ///
    /// SIP is CRLF-framed, so a reason phrase that survives a lenient parse is
    /// far likelier to carry `\r` than `\n`. Handling only `\n` would leave the
    /// commoner case open.
    #[test]
    fn a_carriage_return_is_neutralized() -> Result<(), TestError> {
        assert!(!escape_mermaid_label("Busy\r\nx").contains(['\r', '\n']));
        Ok(())
    }

    /// `#` is escaped, or a label can spell any character through Mermaid's own
    /// entity syntax.
    #[test]
    fn the_entity_introducer_is_itself_escaped() -> Result<(), TestError> {
        assert_eq!(escape_mermaid_label("#59;"), "#35;59#59;");
        Ok(())
    }

    /// `%%` cannot truncate a label.
    ///
    /// The gap that survived the first fix. `%%` opens a Mermaid comment, so an
    /// unescaped one silently drops the rest of the label — and a silently
    /// shortened label is worse than a loud parse error, because nothing says
    /// the diagram is incomplete.
    #[test]
    fn a_comment_introducer_cannot_truncate_a_label() -> Result<(), TestError> {
        let out = escape_mermaid_label("Busy %% here");
        assert!(!out.contains("%%"), "got {out:?}");
        assert!(out.ends_with("here"), "the tail must survive: {out:?}");
        Ok(())
    }

    /// Angle brackets never reach the HTML wrapper.
    ///
    /// The TUI writes the diagram into a `<pre>` inside a generated page, so a
    /// label carrying markup is an injection into that page as well as into the
    /// diagram.
    #[test]
    fn angle_brackets_cannot_reach_the_html_wrapper() -> Result<(), TestError> {
        let out = escape_mermaid_label("<script>alert(1)</script>");
        assert!(!out.contains('<') && !out.contains('>'), "got {out:?}");
        Ok(())
    }

    /// A semicolon becomes an entity rather than a statement terminator.
    ///
    /// Asserted as the exact output, not as "contains no `;`": the entity
    /// `#59;` ends in a semicolon by construction, so the absence test can
    /// never pass and would have to be weakened into something vacuous. What
    /// matters is that no BARE semicolon survives.
    #[test]
    fn a_semicolon_becomes_an_entity() -> Result<(), TestError> {
        assert_eq!(escape_mermaid_label("a;b"), "a#59;b");
        Ok(())
    }

    /// No bare separator survives, stated as one property over every character
    /// the escaper claims to handle.
    ///
    /// The per-character tests above each pin one replacement. This one pins
    /// the invariant they exist to serve: after escaping, the only occurrences
    /// of a special character are the ones that close an entity sipnab wrote.
    #[test]
    fn every_special_character_leaves_only_entities_behind() -> Result<(), TestError> {
        let out = escape_mermaid_label("a<b>c#d%e;f");
        assert_eq!(out, "a#60;b#62;c#35;d#37;e#59;f");
        // Every `;` in the result closes a `#NN` entity — none is a bare one.
        let bare = out
            .match_indices(';')
            .filter(|(i, _)| !out[..*i].ends_with(|c: char| c.is_ascii_digit()))
            .count();
        assert_eq!(bare, 0, "a bare semicolon survived: {out:?}");
        Ok(())
    }

    /// Ordinary text is unchanged, including non-ASCII.
    ///
    /// The negative case for the escaper itself: over-escaping would corrupt
    /// every reason phrase in a non-English deployment, and nothing else would
    /// report it.
    #[test]
    fn ordinary_text_passes_through_untouched() -> Result<(), TestError> {
        for s in [
            "Busy Here",
            "Service Unavailable",
            "Занято",
            "話中",
            "occupé",
        ] {
            assert_eq!(escape_mermaid_label(s), s, "{s} must survive unchanged");
        }
        Ok(())
    }

    /// The empty string survives.
    #[test]
    fn the_empty_string_is_empty() -> Result<(), TestError> {
        assert_eq!(escape_mermaid_label(""), "");
        Ok(())
    }

    /// Participant ids are positional and cannot collide.
    ///
    /// Two IPv6 endpoints that differ only in zero-compression produced the
    /// same id under the address-mangling scheme, silently merging two
    /// lifelines. A positional id cannot.
    #[test]
    fn participant_ids_are_distinct_by_construction() -> Result<(), TestError> {
        let ids: Vec<String> = (0..4).map(participant_id).collect();
        assert_eq!(ids, ["p0", "p1", "p2", "p3"]);
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "ids must be unique");
        Ok(())
    }

    /// A participant id carries no capture-derived text at all.
    ///
    /// The structural half: an id that cannot contain a payload needs no
    /// escaping and cannot be got wrong by a future caller.
    #[test]
    fn a_participant_id_is_alphanumeric() -> Result<(), TestError> {
        assert!(
            participant_id(17)
                .chars()
                .all(|c| c.is_ascii_alphanumeric()),
            "got {}",
            participant_id(17)
        );
        Ok(())
    }
    /// The shared builder escapes every label it writes.
    ///
    /// The substance behind the source gate in
    /// `tests/mermaid_one_escaper_test.rs`. Both Mermaid generators delegate
    /// here rather than escaping themselves, so this is now the ONE place the
    /// escaping actually happens — for the arrow labels and for the
    /// participant names alike, both of which can be capture-derived.
    #[test]
    fn the_shared_builder_escapes_every_label_it_writes() -> Result<(), TestError> {
        // `#` starts a Mermaid entity, `;` and a newline end a statement, and
        // `<`/`>` matter to the HTML wrapper the TUI writes around this.
        let nasty = "BAD#;<b>\nsecond line";
        let rows = vec![(
            "198.51.100.1:5060".to_string(),
            "198.51.100.2:5060".to_string(),
            nasty.to_string(),
            true,
        )];

        let out = sequence_diagram(&rows, MAX_MESSAGES);
        assert!(
            !out.contains("BAD#;"),
            "the raw message label reached the diagram: {out}"
        );
        assert!(
            out.lines().filter(|l| l.contains("->>")).count() == 1,
            "an unescaped newline split one arrow into two statements: {out}"
        );

        // And the participant label, which a resolver can supply.
        let labeled = sequence_diagram_with_labels(&rows, &|_| nasty.to_string(), MAX_MESSAGES);
        assert!(
            !labeled.contains("BAD#;"),
            "the raw participant label reached the diagram: {labeled}"
        );
        assert_eq!(
            labeled
                .lines()
                .filter(|l| l.trim_start().starts_with("participant "))
                .count(),
            2,
            "an unescaped newline in a participant label added a statement: \
             {labeled}"
        );
        Ok(())
    }

    /// A caller-supplied label changes the display name and nothing else.
    ///
    /// The identity stays the endpoint string: two endpoints that resolve to
    /// the same name are still two lifelines, because collapsing them would
    /// merge two hosts into one row of the ladder.
    #[test]
    fn a_shared_label_does_not_merge_two_endpoints() -> Result<(), TestError> {
        let rows = vec![(
            "198.51.100.1:5060".to_string(),
            "198.51.100.2:5060".to_string(),
            "INVITE".to_string(),
            true,
        )];
        let out = sequence_diagram_with_labels(&rows, &|_| "same-name".to_string(), MAX_MESSAGES);
        assert_eq!(
            out.lines()
                .filter(|l| l.trim_start().starts_with("participant "))
                .count(),
            2,
            "two endpoints sharing a resolved name are still two lifelines: \
             {out}"
        );
        Ok(())
    }
}

/// The shared row builder MCP and the browser analyzer draw from.
#[cfg(test)]
mod dialog_rows_tests {
    use super::*;
    use crate::capture::parse::TransportProto;
    use crate::sip::message::SipMessage;
    use chrono::{DateTime, TimeZone, Utc};
    type TestError = Box<dyn std::error::Error>;

    fn at(ms: i64) -> Result<DateTime<Utc>, TestError> {
        Ok(Utc.timestamp_opt(1_700_000_000, 0).single().ok_or("ts")?
            + chrono::Duration::milliseconds(ms))
    }

    fn msg(
        first_line: &str,
        ms: i64,
        sdp: Option<&str>,
        src: &str,
        dst: &str,
    ) -> Result<SipMessage, TestError> {
        let body = sdp.unwrap_or("");
        let ct = if sdp.is_some() {
            "Content-Type: application/sdp"
        } else {
            "X-Pad: 1"
        };
        let len = format!("Content-Length: {}", body.len());
        let raw = crate::test_utils::build_sip_message(
            first_line,
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKm",
                "From: <sip:a@x>;tag=1",
                "To: <sip:b@y>",
                "Call-ID: rows@test",
                "CSeq: 1 INVITE",
                ct,
                &len,
            ],
            body.as_bytes(),
        );
        let (s_ip, s_port) = src.rsplit_once(':').ok_or("src")?;
        let (d_ip, d_port) = dst.rsplit_once(':').ok_or("dst")?;
        let ip = |s: &str| {
            s.trim_matches(|c| c == '[' || c == ']')
                .parse::<std::net::IpAddr>()
                .map_err(|e| format!("ip: {e:?}"))
        };
        Ok(crate::sip::parser::parse_sip(
            &raw,
            at(ms)?,
            ip(s_ip)?,
            ip(d_ip)?,
            s_port.parse().map_err(|e| format!("port: {e:?}"))?,
            d_port.parse().map_err(|e| format!("port: {e:?}"))?,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parses: {e:?}"))?)
    }

    fn sdp(codec_pts: &str, rtpmaps: &[&str], direction: &str) -> String {
        let mut s = format!(
            "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n\
             m=audio 4000 RTP/AVP {codec_pts}\r\n"
        );
        for r in rtpmaps {
            s.push_str(&format!("a=rtpmap:{r}\r\n"));
        }
        s.push_str(&format!("a={direction}\r\n"));
        s
    }

    const A: &str = "10.0.0.1:5060";
    const B: &str = "10.0.0.2:5060";

    /// Every row carries its offset from the first message.
    #[test]
    fn every_row_carries_its_offset_from_the_first_message() -> Result<(), TestError> {
        let msgs = vec![
            msg("INVITE sip:b@y SIP/2.0", 0, None, A, B)?,
            msg("SIP/2.0 100 Trying", 15, None, B, A)?,
        ];
        let rows = dialog_rows(&msgs, None);
        assert_eq!(rows[0].note.as_deref(), Some("+0.000s"));
        assert_eq!(rows[1].note.as_deref(), Some("+0.015s"));
        Ok(())
    }

    /// The browser analyzer's diagram escapes a reason phrase the sender wrote.
    #[test]
    fn the_analyzer_diagram_escapes_a_crafted_reason_phrase() -> Result<(), TestError> {
        let reason = "Busy#;<b>%x";
        let msgs = vec![
            msg("INVITE sip:b@y SIP/2.0", 0, None, A, B)?,
            msg(&format!("SIP/2.0 486 {reason}"), 20, None, B, A)?,
        ];
        let out = messages_diagram(&msgs, None);
        assert!(
            !out.contains(reason),
            "the raw reason reached the diagram: {out}"
        );
        assert!(
            out.contains(&escape_mermaid_label(reason)),
            "the reason is drawn, escaped: {out}"
        );
        assert_eq!(
            out.lines().filter(|l| l.contains("->>")).count(),
            2,
            "two messages, two arrows: {out}"
        );
        Ok(())
    }

    /// Post-dial delay is noted on the first 180, and only there.
    #[test]
    fn pdd_is_noted_on_the_first_ringing_only() -> Result<(), TestError> {
        let msgs = vec![
            msg("INVITE sip:b@y SIP/2.0", 0, None, A, B)?,
            msg("SIP/2.0 180 Ringing", 847, None, B, A)?,
            msg("SIP/2.0 180 Ringing", 900, None, B, A)?,
        ];
        let rows = dialog_rows(&msgs, Some(847));
        assert_eq!(rows[1].note.as_deref(), Some("+0.847s · PDD 847ms"));
        assert_eq!(rows[2].note.as_deref(), Some("+0.900s"));
        Ok(())
    }

    /// A later SDP that changes codecs or puts the call on hold is badged
    /// the way the TUI ladder badges it.
    #[test]
    fn an_sdp_change_is_badged() -> Result<(), TestError> {
        let offer = sdp("0", &["0 PCMU/8000"], "sendrecv");
        let reinvite = sdp("9", &["9 G722/8000"], "sendonly");
        let msgs = vec![
            msg("INVITE sip:b@y SIP/2.0", 0, Some(&offer), A, B)?,
            msg("INVITE sip:b@y SIP/2.0", 5000, Some(&reinvite), A, B)?,
        ];
        let rows = dialog_rows(&msgs, None);
        assert_eq!(
            rows[0].note.as_deref(),
            Some("+0.000s"),
            "first SDP: no badge"
        );
        assert_eq!(
            rows[1].note.as_deref(),
            Some("+5.000s · +G722 \u{2212}PCMU HOLD")
        );
        Ok(())
    }

    /// A retransmission says so.
    #[test]
    fn a_retransmission_is_noted() -> Result<(), TestError> {
        let mut second = msg("INVITE sip:b@y SIP/2.0", 500, None, A, B)?;
        second.is_retransmission = true;
        let msgs = vec![msg("INVITE sip:b@y SIP/2.0", 0, None, A, B)?, second];
        let rows = dialog_rows(&msgs, None);
        assert_eq!(rows[1].note.as_deref(), Some("+0.500s · retransmission"));
        Ok(())
    }

    /// An IPv6 endpoint is bracketed, so its port cannot be read as part of
    /// the address.
    #[test]
    fn an_ipv6_endpoint_is_bracketed() -> Result<(), TestError> {
        let msgs = vec![msg(
            "INVITE sip:b@y SIP/2.0",
            0,
            None,
            "[2001:db8::1]:5060",
            B,
        )?];
        let rows = dialog_rows(&msgs, None);
        assert_eq!(rows[0].from, "[2001:db8::1]:5060");
        Ok(())
    }

    /// The rendered diagram carries the notes.
    #[test]
    fn the_diagram_draws_the_notes() -> Result<(), TestError> {
        let msgs = vec![
            msg("INVITE sip:b@y SIP/2.0", 0, None, A, B)?,
            msg("SIP/2.0 180 Ringing", 847, None, B, A)?,
        ];
        let out = sequence_diagram_rows(
            &dialog_rows(&msgs, Some(847)),
            &|e: &str| e.to_string(),
            MAX_MESSAGES,
        );
        assert!(out.contains("PDD 847ms"), "{out}");
        Ok(())
    }
}

/// SDP-LABEL2: a message that carries SDP is labeled `(SDP)` here, by
/// `SipMessage::label`.
#[cfg(test)]
mod sdp_label_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    #[test]
    fn a_ladder_arrow_marks_a_message_that_carries_sdp() -> Result<(), TestError> {
        let (offer, answer) = crate::test_utils::sdp_offer_and_answer("mermaid-sdp")?;
        let rows = dialog_rows(&[offer, answer], None);
        let labels: Vec<&str> = rows.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, ["INVITE (SDP)", "200 OK (SDP)"]);
        Ok(())
    }
}

/// [`dialog_diagram`] is the whole of the browser analyzer's Mermaid export:
/// the dialog lookup, its PDD, and the drawing.
#[cfg(test)]
mod dialog_diagram_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// A store holding one answered call, `call_id`.
    fn store_with(call_id: &str) -> Result<crate::sip::dialog_store::DialogStore, TestError> {
        let mut store = crate::sip::dialog_store::DialogStore::new(16, false);
        for msg in crate::test_utils::sdp_call(call_id)? {
            store.process_message(msg);
        }
        Ok(store)
    }

    /// A known call is drawn from its own messages, with its own PDD.
    #[test]
    fn a_known_call_is_drawn_with_its_pdd() -> Result<(), TestError> {
        let store = store_with("diagram-known")?;
        let dialog = store.get("diagram-known").ok_or("the call is stored")?;
        let pdd = dialog.timing.pdd_ms();
        assert!(pdd.is_some(), "the fixture has a 180, so a PDD");
        let drawn = dialog_diagram(&store, "diagram-known");
        assert_eq!(
            drawn,
            messages_diagram(&dialog.messages, pdd),
            "the export is the dialog's messages drawn with its PDD"
        );
        assert!(
            drawn.contains("PDD "),
            "the PDD note reaches the diagram: {drawn}"
        );
        assert!(
            drawn.contains("INVITE (SDP)"),
            "the call's messages are drawn: {drawn}"
        );
        Ok(())
    }

    /// A Call-ID the store does not hold draws nothing, so the page offers
    /// no download rather than an empty diagram.
    #[test]
    fn an_unknown_call_draws_nothing() -> Result<(), TestError> {
        let store = store_with("diagram-known")?;
        assert_eq!(
            dialog_diagram(&store, "diagram-unknown"),
            "",
            "a Call-ID the store does not hold draws nothing"
        );
        let empty = crate::sip::dialog_store::DialogStore::new(16, false);
        assert_eq!(
            dialog_diagram(&empty, "diagram-known"),
            "",
            "an empty store draws nothing for any Call-ID"
        );
        Ok(())
    }
}
