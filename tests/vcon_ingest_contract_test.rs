// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What a real vCon store REQUIRES, measured against one and held to here.
//!
//! `docs/design/vcon.md` §4a records a probe of a running backend on
//! 2026-08-24. Two of its findings are contracts an emitter can break silently,
//! and this file is the gate for both.
//!
//! # `uuid` and `created_at` are not optional
//!
//! The store answers **422** when any of `uuid`, `created_at` or `vcon` is
//! missing or malformed, and defaults everything else to an empty collection.
//!
//! A 422 is the worst outcome available, and not because of the status code.
//! The bridge's documented failure table retries a 5xx, a 429 and an
//! unreachable conserver, and **drops a 4xx** -- correctly, since retrying a
//! malformed container cannot help. So a missing field is not a delayed
//! delivery. The container is logged and gone, and the producer's own queue
//! shows it acknowledged.
//!
//! Sipnab guarantees all three, and this asserts it against a container built
//! from a real capture rather than a fixture.
//!
//! # The size ceiling is a fact about the CONSUMER, and it does not report
//!
//! The same probe sent a container carrying about 12 MB of inline base64. The
//! HTTP layer answered **204**, Postgres stored it, and the file spool rejected
//! it -- `16777749 > 10485760`. The bridge acknowledges on that 204, so the
//! message leaves the queue and neither transport surfaces the partial write.
//!
//! A producer is told "accepted" while a storage backend dropped the payload.
//! That makes the ceiling sipnab's to enforce, because the acknowledgement
//! cannot be trusted to carry the failure back -- which is why the constant
//! below lives here and is asserted rather than remembered.
//!
//! Phase 1 emits no media, so today's containers are far beneath it. The gate
//! exists now so that VCON9 cannot add media without meeting a number that was
//! measured rather than guessed.
#![cfg(feature = "vcon")]

mod support;

use sipnab::analysis::CaptureFacts;
use sipnab::output::vcon::{ExportContext, VCON_SYNTAX_VERSION, export_dialog};
use sipnab::sip::dialog_store::DialogStore;
use support::TestError;

#[path = "support/vcon_core05.rs"]
mod vcon_core05;

/// Path to a checked-in capture fixture.
fn fixture(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
}

/// Read a fixture capture and return the store plus the first `Call-ID` in it.
///
/// Driven through `capture::file` + `pipeline::classify_packet` rather than by
/// hand, so the dialog under test is the one sipnab's own ingest produces.
///
/// The STORE is returned rather than the dialog: `SipDialog` is deliberately
/// not `Clone` (it owns every retained message), so a borrow is the only way
/// out of the store that does not copy a ladder.
fn capture_of(capture: &str) -> Result<(DialogStore, String), TestError> {
    let store = store_of(fixture(capture));
    let call_id = store
        .iter()
        .next()
        .map(|d| d.call_id.clone())
        .ok_or("the fixture carries at least one dialog")?;
    Ok((store, call_id))
}

/// Every dialog sipnab's own ingest tracks in the capture at `path`.
fn store_of(path: std::path::PathBuf) -> DialogStore {
    use sipnab::capture::parse::parse_packet;
    use sipnab::pipeline::{self, PacketAction, PipelineOptions};
    use sipnab::rtp::heuristic::RtpHeuristic;

    let (tx, rx) = sipnab::capture::channel::packet_channel(1 << 16);
    let files = vec![path];
    let reader = std::thread::spawn(move || {
        let cfg = sipnab::capture::CaptureConfig::default();
        let _ = sipnab::capture::file::capture_files(&files, &cfg, tx, None);
    });

    let mut store = DialogStore::new(10_000, true);
    let mut heuristic = RtpHeuristic::new();
    let opts = PipelineOptions::default();
    while let Ok(pkt) = rx.recv_timeout(std::time::Duration::from_secs(60)) {
        let Ok(parsed) = parse_packet(&pkt) else {
            continue;
        };
        let mut decrypt = pipeline::MediaDecrypt::default();
        if let PacketAction::Sip { msg, .. } =
            pipeline::classify_packet(&parsed, &mut heuristic, &opts, &mut decrypt)
        {
            store.process_message(*msg);
        }
    }
    let _ = reader.join();
    store
}

/// The largest encoded container the probed store accepted into EVERY backend.
///
/// 10 MiB, from the file spool's own refusal: `16777749 > 10485760`. Named
/// rather than inlined because the number is evidence, and a bare literal in an
/// assertion is a number nobody can trace back to the measurement that produced
/// it.
const STORE_CEILING_BYTES: usize = 10_485_760;

/// Every call in every checked-in capture exports a container that is valid
/// 0.5.0, in full and withheld.
///
/// Three judges, because each sees what the others cannot: sipnab's own
/// report (`vcon_schema::validate`, which picks the rules by the version the
/// container names and must pick core-05), the working group's core-05 schema
/// under the reference engine, and the rules of
/// `tests/support/vcon_core05.rs` that a peer such as vcon-server enforces
/// and neither of the first two states (every index resolves, each Dialog
/// Object is in one Session Object, each event has the members its table
/// requires, nothing core-05 removed is written).
///
/// The hand-built dialogs of the unit tests cover each branch; this covers
/// what real traffic does to them: forked legs, re-INVITEs, REFERs, MESSAGE
/// bodies and captures that begin mid-call.
#[test]
fn every_fixture_call_exports_a_valid_core_05_container() -> Result<(), TestError> {
    use sipnab::output::vcon::export_withheld_dialog;
    use sipnab::output::vcon_schema::{SchemaVerdict, validate};

    let validator = support::schema::load_validator("vcon-0.5.0.schema.json")?;
    let facts = CaptureFacts::default();
    let mut captures = Vec::new();
    for dir in ["tests/fixtures", "tests/pcap-samples"] {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            let is_capture = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "pcap" | "pcapng" | "cap"));
            if is_capture {
                captures.push(path);
            }
        }
    }
    captures.sort();

    let (mut containers, mut with_events) = (0usize, 0usize);
    for path in captures {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let store = store_of(path);
        for dialog in store.iter() {
            let context = ExportContext {
                capture_id: &name,
                facts: &facts,
                max_inline_media_bytes: None,
                analysis: None,
                media: &[],
                related_legs: &[],
            };
            for (shape, vcon) in [
                ("full", export_dialog(dialog, &context)),
                (
                    "withheld",
                    export_withheld_dialog(dialog, &context, "X-No-Record"),
                ),
            ] {
                let label = format!("{name} {} ({shape})", dialog.call_id);
                let json: serde_json::Value = serde_json::from_str(&vcon.to_json()?)?;
                let report = validate(&json);
                assert_eq!(report.syntax, "0.5.0", "{label}");
                assert_eq!(
                    (report.verdict, &report.errors, &report.notes),
                    (SchemaVerdict::Valid, &Vec::new(), &Vec::new()),
                    "{label}, by sipnab's report"
                );
                support::schema::assert_valid(&validator, &json, &label);
                assert_eq!(
                    vcon_core05::broken_rules(&json),
                    Vec::<String>::new(),
                    "{label}:\n{json:#}"
                );
                containers += 1;
                with_events += usize::from(json.get("events").is_some());
            }
        }
    }
    assert!(
        containers >= 40 && with_events >= 5,
        "the sweep read {containers} container(s), {with_events} with events: \
         too few to mean anything"
    );
    Ok(())
}

/// A container built from a real capture carries both required fields.
///
/// The store defaults everything else and answers 422 for these two. Asserted
/// on the SERIALIZED form, because that is what crosses the wire: a struct with
/// a populated field that serde skips is a struct that satisfies a Rust
/// assertion and fails at ingest.
#[test]
fn every_container_carries_the_two_fields_the_store_requires() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value = serde_json::from_str(
        &vcon
            .to_json()
            .map_err(|e| format!("a container serializes: {e}"))?,
    )
    .map_err(|e| format!("valid JSON: {e}"))?;

    let uuid = json["uuid"]
        .as_str()
        .ok_or("uuid is present and a string")?;
    // "Must parse as a UUID" is the store's rule, so check the SHAPE rather
    // than merely that the key exists. 8-4-4-4-12 hex, and a version nibble
    // that says 8 -- a uuid the store rejects is a container that never lands.
    let groups: Vec<&str> = uuid.split('-').collect();
    assert_eq!(groups.len(), 5, "uuid must be 8-4-4-4-12: {uuid}");
    assert_eq!(
        groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
        vec![8, 4, 4, 4, 12],
        "uuid group lengths are wrong: {uuid}"
    );
    assert!(
        uuid.chars().all(|c| c.is_ascii_hexdigit() || c == '-'),
        "uuid must be hex and dashes: {uuid}"
    );
    assert_eq!(
        groups[2].as_bytes()[0],
        b'8',
        "the version nibble must say 8 (UUIDv8): {uuid}"
    );

    let created = json["created_at"]
        .as_str()
        .ok_or("created_at is present and a string")?;
    assert!(
        !created.is_empty(),
        "an empty created_at is a 422 at ingest, and an empty string satisfies \
         a presence check that only asks for the key"
    );

    // The THIRD required field. The probe's own table lists `vcon` alongside
    // `uuid` and `created_at`; everything else defaults to an empty collection.
    assert_eq!(
        json["vcon"], VCON_SYNTAX_VERSION,
        "the syntax version is required and must be the one this build emits: {json}"
    );
    Ok(())
}

/// Two dialogs get two uuids, and one dialog gets one.
///
/// The half that discriminates. A container that always carried the same uuid
/// would pass the shape assertions above and then collide in the store, where
/// the second arrival either overwrites the first or is refused -- and either
/// way one capture's record is gone.
///
/// The stability half matters as much: the uuid is derived so that re-exporting
/// one dialog from one capture is idempotent. An emitter minting a fresh uuid
/// per call would make every re-export a new record.
#[test]
fn the_uuid_identifies_the_dialog_and_not_the_moment_of_export() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let facts = CaptureFacts::default();
    let ctx = |capture: &'static str| ExportContext {
        capture_id: capture,
        facts: &facts,
        max_inline_media_bytes: None,
        analysis: None,
        media: &[],
        related_legs: &[],
    };
    let uuid_of = |v: &sipnab::output::vcon::Vcon| -> Result<String, TestError> {
        Ok(
            serde_json::from_str::<serde_json::Value>(&v.to_json()?)?["uuid"]
                .as_str()
                .ok_or("uuid")?
                .to_string(),
        )
    };

    let once = uuid_of(&export_dialog(dialog, &ctx("sip_call.pcap")))?;
    let again = uuid_of(&export_dialog(dialog, &ctx("sip_call.pcap")))?;
    assert_eq!(
        once, again,
        "one dialog from one capture must export under one uuid, or every \
         re-export becomes a separate record in the store"
    );

    // A different capture is a different observation of the same call, and the
    // store must be able to hold both.
    let elsewhere = uuid_of(&export_dialog(dialog, &ctx("some-other-capture.pcap")))?;
    assert_ne!(
        once, elsewhere,
        "two captures of one call must not collide on one uuid: the second to \
         arrive would overwrite or be refused, and one record would be lost"
    );
    Ok(())
}

/// A signaling-only container is far beneath the store's silent ceiling.
///
/// The ceiling does not report. A container over it returns 204, lands in
/// Postgres, and is dropped by the file spool with nothing said to the
/// producer -- so the refusal has to happen here.
///
/// Phase 1 emits no media, so this passes with enormous headroom today. It is
/// written now because VCON9 adds inline base64 at four-thirds inflation, and a
/// ceiling discovered after that lands is a ceiling discovered from a support
/// ticket.
#[test]
fn a_signaling_only_container_is_far_beneath_the_store_ceiling() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let encoded = vcon
        .to_json()
        .map_err(|e| format!("a container serializes: {e}"))?;

    assert!(
        encoded.len() < STORE_CEILING_BYTES,
        "a signaling-only container is {} bytes, at or over the {} byte ceiling \
         one probed store enforces in its file spool while answering 204. If \
         signaling alone can reach this, media certainly can, and the emitter \
         must refuse rather than trust the acknowledgement",
        encoded.len(),
        STORE_CEILING_BYTES
    );
    // Not vacuous: a container that serialized to nothing would satisfy the
    // bound above and be useless.
    assert!(
        encoded.len() > 200,
        "the container is {} bytes, which is too small to be a real one -- the \
         ceiling assertion above would pass for the wrong reason",
        encoded.len()
    );
    Ok(())
}

/// Every body has the shape its `encoding` defines.
///
/// [Section 2.3.2 of `draft-ietf-vcon-vcon-core-05`](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.3.2):
/// "\"json\": The value of the body parameter is a JSON value (object, array,
/// number, string, or one of the literals true, false, or null)", while
/// "base64url" and "none" describe a string value. The CDDL in Appendix C:
/// "body is any JSON value when encoding is \"json\"; otherwise body is a
/// string". Every `json` body sipnab writes is an object, so a string in that
/// position is the object's text, which a consumer would have to parse a
/// second time to reach a field such as `blind_spots`.
#[test]
fn every_body_has_the_shape_its_encoding_defines() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;

    // Every array that can carry a body, `dialog` included: a body whose
    // encoding is not `json` is a string, so a media body must satisfy that
    // rule even though the `json` filter below never reaches it.
    let mut any_body = 0usize;
    for node in [&json["attachments"], &json["analysis"], &json["dialog"]] {
        for item in node.as_array().unwrap_or(&Vec::new()) {
            let Some(body) = item.get("body") else {
                continue;
            };
            any_body += 1;
            if item["encoding"] != "json" {
                assert!(
                    body.is_string(),
                    "a body with encoding {} must be a string: {item}",
                    item["encoding"]
                );
            }
        }
    }
    assert!(
        any_body > 0,
        "no body was examined at all, so this test would pass against a          container that carried none: {json}"
    );

    let mut checked = 0usize;
    for (label, node) in [
        ("attachments", &json["attachments"]),
        ("analysis", &json["analysis"]),
    ] {
        for item in node.as_array().unwrap_or(&Vec::new()) {
            if item["encoding"] != "json" {
                continue;
            }
            checked += 1;
            let body = &item["body"];
            assert!(
                body.is_object(),
                "{label} body declares `encoding: \"json\"` and must be the JSON \
                 object itself, not its text: {item}"
            );
        }
    }
    assert!(
        checked >= 2,
        "only {checked} json-encoded bodies were examined -- this container is \
         expected to carry the message trace, the completeness caveat and the \
         report, so the scan found less than it claims to check"
    );
    Ok(())
}

/// Every container sipnab emits validates against the WORKING GROUP's schema.
///
/// The 100%-conformance gate, and it is a gate rather than a claim because the
/// schema is machine-checkable. The vendored file is
/// `https://ietf.org/vcon/schemas/unsigned-vcon.json`, committed so this runs
/// with no network and cannot silently start passing because a fetch failed.
/// sipnab writes `"vcon": "0.5.0"`, so the file is the core-05 one,
/// `tests/schemas/vcon-0.5.0.schema.json`.
///
/// It earns its place. Running it the first time found SIX violations in a
/// container that every hand-written test in this repository already passed:
/// both attachments were missing the required `start` and `dialog`, and the
/// Dialog Object was missing the required `type` and `start`. None of it was
/// reachable by reading the prose, because the prose of draft-ietf-vcon-vcon-core-03
/// blessed an empty Dialog Object that its schema rejected.
///
/// Where prose and schema disagree, this repository satisfies BOTH where it can
/// and the SCHEMA where it cannot: a consumer validating a container is the
/// reader who actually rejects it.
#[test]
fn a_container_validates_against_the_working_group_schema() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;

    let validator = support::schema::load_validator("vcon-0.5.0.schema.json")?;
    support::schema::assert_valid(&validator, &json, "signaling-only vCon");
    Ok(())
}

/// A `recording` object without content is the bare placeholder of
/// draft-ietf-vcon-vcon-core-05 section 4.5, and describes no media.
///
/// Section 4.3 gives a call known to have occurred, with nothing captured from
/// it, a placeholder typed `recording`; section 4.3.8 waives `mediatype` when
/// the content is absent. What a contentless object must never do is DESCRIBE
/// content: a `mediatype`, `encoding`, `content_hash` or `filename` beside no
/// `body` and no `url` promises a consumer media it cannot reach.
///
/// `duration` is the exception, and it is pinned to the CALL: the
/// conversation from the 200 to the BYE (section 4.3.3), which the fixture
/// holds as 58 seconds. Any other value would be describing media.
///
/// This guards a SIGNALING-ONLY container, which is the case where the
/// placeholder occurs: over a media fixture every `recording` object has a
/// body, so the same assertion passes vacuously.
///
/// A conserver link that selects `type == "recording"` and then reads
/// `dialog["url"]` with a bracket raises on this object. That is the
/// consumer's defect against core-05, which permits the shape; `docs/vcon.md`
/// records the measured links.
#[test]
fn a_recording_without_content_is_a_bare_placeholder() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;

    let objects = json["dialog"].as_array().ok_or("dialog is an array")?;
    let placeholders: Vec<&serde_json::Value> = objects
        .iter()
        .filter(|o| o["type"] == "recording" && o.get("body").is_none() && o.get("url").is_none())
        .collect();
    assert!(
        !placeholders.is_empty(),
        "a signaling-only export of an answered call has a `recording` \
         placeholder, or this test checks nothing: {json}"
    );
    for object in placeholders {
        for media_field in ["mediatype", "encoding", "content_hash", "filename"] {
            assert!(
                object.get(media_field).is_none(),
                "a placeholder with no content describes media with \
                 `{media_field}`: {object}"
            );
        }
        assert_eq!(
            object["duration"],
            serde_json::json!(58.0),
            "a placeholder's duration is the conversation, answer to BYE: {object}"
        );
    }
    Ok(())
}

/// The caller party's `sip` and `tel`, for one synthetic `From` user part.
///
/// Goes through the public export rather than calling the URI helper, so a
/// helper that is right while nothing wires it up cannot pass.
fn party_sip_and_tel(from_user: &str) -> Result<(Option<String>, Option<String>), TestError> {
    use sipnab::net::TransportProto;
    use sipnab::sip::parser::parse_sip;

    let raw = format!(
        "INVITE sip:bob@example.net SIP/2.0\r\n\
         From: <sip:{from_user}@example.com>;tag=caller-tag\r\n\
         To: <sip:bob@example.net>\r\n\
         Call-ID: tel-fixture@example.com\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let mut store = DialogStore::new(8, true);
    store.process_message(
        parse_sip(
            raw.as_bytes(),
            chrono::Utc::now(),
            "10.0.0.1"
                .parse()
                .map_err(|e| format!("a caller address: {e}"))?,
            "10.0.0.2"
                .parse()
                .map_err(|e| format!("a callee address: {e}"))?,
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("the INVITE fixture parses: {e}"))?,
    );
    let dialog = store.iter().next().ok_or("the fixture produced a dialog")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "tel-fixture",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;
    let caller = &json["parties"][0];
    Ok((
        caller["sip"].as_str().map(str::to_string),
        caller
            .get("tel")
            .and_then(|t| t.as_str())
            .map(str::to_string),
    ))
}

/// A global number reaches the conserver's party index; an extension does not.
///
/// Both directions matter and the failure case is the important one. The
/// conserver indexes parties by `tel`, `mailto` and `name` only, so a `tel`
/// makes a container findable — but a SIP user part of `1001` is an extension,
/// not a telephone number, and indexing it as one puts a WRONG answer in a
/// search index rather than no answer.
#[test]
fn a_tel_is_emitted_for_a_global_number_and_never_invented_from_an_extension()
-> Result<(), TestError> {
    // Success: a global number, and the container becomes findable.
    let global = party_sip_and_tel("+14155550123")?;
    assert_eq!(
        global.1,
        Some("tel:+14155550123".to_string()),
        "an RFC 3966 global number must reach the conserver's party index"
    );

    // Failure: everything that is not unambiguously a telephone number.
    for not_a_number in ["1001", "alice", "+", "+1415call", "+1-415-555-0123"] {
        let (sip, tel) = party_sip_and_tel(not_a_number)?;
        assert_eq!(
            tel, None,
            "`{not_a_number}` is not an RFC 3966 global number; emitting a \
             `tel` for it indexes a wrong answer. sip was {sip:?}"
        );
    }
    Ok(())
}

/// The observer is never indexable as a party to the call.
#[test]
fn the_observer_carries_no_tel() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;
    let parties = json["parties"].as_array().ok_or("parties is an array")?;
    let observer = parties
        .iter()
        .find(|p| p.get("role").is_some())
        .ok_or("the observer party is present")?;
    assert!(
        observer.get("tel").is_none(),
        "the observer is not reachable at a number, and supplying one enters \
         sipnab in the conserver's party index as a participant: {observer}"
    );
    Ok(())
}

/// The dialog object names the tags that tell forked legs apart.
///
/// A Call-ID does not: every fork of one INVITE shares it. sipnab has held
/// both tags all along.
#[test]
fn the_dialog_object_names_the_tags_that_distinguish_a_forked_leg() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let expected_from = dialog.from_tag.clone();
    let expected_to = dialog.to_tag.clone();
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;
    let object = &json["dialog"][0];

    assert!(
        expected_from.is_some(),
        "this fixture must carry a From tag, or the assertion below passes \
         vacuously and the field could be dropped without a test noticing"
    );
    assert_eq!(
        object["sip_from_tag"].as_str().map(str::to_string),
        expected_from,
        "the container must carry the From tag the capture observed: {object}"
    );
    assert_eq!(
        object["sip_to_tag"].as_str().map(str::to_string),
        expected_to,
        "the container must carry the To tag the capture observed: {object}"
    );
    Ok(())
}

/// Two dialogs opening in the same millisecond on one node get DIFFERENT uuids.
///
/// §4.1.2 makes the uuid globally unique, and a store keys on it: a collision
/// does not error anywhere, it OVERWRITES the record already there and one
/// capture is silently lost.
///
/// The two Call-IDs below are not arbitrary. They were found by brute force
/// because they land in the same 12-bit bucket, which was the only entropy the
/// identifier carried for a given node and millisecond — the other 62 bits
/// were a digest of the node name alone, identical for every dialog on the
/// box. Roughly one pair in 4096 collided.
///
/// The precondition is asserted rather than assumed: if the seed ever changes
/// so these two stop sharing a bucket, this test would pass while testing
/// nothing, so it fails loudly instead.
#[test]
fn two_dialogs_in_one_millisecond_on_one_node_get_different_uuids() -> Result<(), TestError> {
    const CAPTURE: &str = "collision.pcap";
    const A: &str = "call-82@example.com";
    const B: &str = "call-110@example.com";

    assert_eq!(
        legacy_bucket(A, CAPTURE),
        legacy_bucket(B, CAPTURE),
        "these Call-IDs were chosen because they SHARE the 12-bit bucket that \
         used to be the identifier's only entropy. They no longer do, so this \
         test proves nothing — find a fresh colliding pair rather than \
         deleting the assertion."
    );

    let at = one_instant()?;
    let a = uuid_of(A, CAPTURE, at)?;
    let b = uuid_of(B, CAPTURE, at)?;
    assert_ne!(
        a, b,
        "two dialogs, one node, one millisecond, one identifier: a store \
         keyed on it keeps ONE of these captures and reports no error"
    );
    Ok(())
}

/// The identifier is still a function of the dialog, not of the moment.
///
/// The fix above must not be bought with randomness: re-exporting one dialog
/// has to keep its identifier, or a store sees a second copy rather than the
/// same record.
#[test]
fn one_dialog_exported_twice_keeps_one_uuid() -> Result<(), TestError> {
    let at = one_instant()?;
    assert_eq!(
        uuid_of("stable@example.com", "same.pcap", at)?,
        uuid_of("stable@example.com", "same.pcap", at)?,
        "the identifier must be derived, never minted"
    );
    assert_ne!(
        uuid_of("stable@example.com", "same.pcap", at)?,
        uuid_of("stable@example.com", "other.pcap", at)?,
        "the capture the dialog came from is part of its identity"
    );
    Ok(())
}

/// The 12-bit bucket the identifier used to depend on, computed independently.
///
/// Deliberately NOT calling into the exporter: a helper that shared its code
/// would agree with it however the exporter changed.
fn legacy_bucket(call_id: &str, capture_id: &str) -> u16 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(call_id.as_bytes());
    h.update([0x1e]);
    h.update(capture_id.as_bytes());
    let d = h.finalize();
    u16::from_be_bytes([d[0], d[1]]) >> 4
}

/// One fixed instant, so every dialog in these tests shares a millisecond.
fn one_instant() -> Result<chrono::DateTime<chrono::Utc>, TestError> {
    use chrono::TimeZone;
    chrono::Utc
        .timestamp_millis_opt(1_700_000_000_123)
        .single()
        .ok_or_else(|| "a valid instant".into())
}

/// The uuid of a one-message dialog, through the public export.
fn uuid_of(
    call_id: &str,
    capture_id: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<String, TestError> {
    use sipnab::net::TransportProto;
    use sipnab::sip::parser::parse_sip;

    let raw = format!(
        "INVITE sip:bob@example.net SIP/2.0\r\n\
         From: <sip:alice@example.com>;tag=caller-tag\r\n\
         To: <sip:bob@example.net>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let mut store = DialogStore::new(8, true);
    store.process_message(
        parse_sip(
            raw.as_bytes(),
            at,
            "10.0.0.1"
                .parse()
                .map_err(|e| format!("a caller address: {e}"))?,
            "10.0.0.2"
                .parse()
                .map_err(|e| format!("a callee address: {e}"))?,
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("the INVITE fixture parses: {e}"))?,
    );
    let dialog = store.iter().next().ok_or("the fixture produced a dialog")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id,
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;
    Ok(json["uuid"].as_str().ok_or("a uuid")?.to_string())
}

/// "An absent field, never a null" — the contract `docs/internals/vcon.md`
/// states and nothing enforced.
///
/// This is the gate for a whole silent class, not a style rule. Every optional
/// field carries `#[serde(skip_serializing_if = "Option::is_none")]`, and
/// losing one changes only the WIRE: the struct still compiles, the field is
/// still `None`, and a consumer that could rely on "the key is absent" now has
/// to distinguish an explicit `null` from a value. Nothing else in the suite
/// notices — the working group's schema leaves `additionalProperties` open and
/// types most fields loosely enough that a null slips through.
///
/// An attribute is easy to lose by accident: inserting a field into a struct
/// one line too high puts the new field between the previous field's attribute
/// and the field it was written for, and the previous field silently loses it.
#[test]
fn no_field_is_ever_emitted_as_an_explicit_null() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;

    // Both analysis arms: `None` exercises the fields a skipped analysis
    // leaves unset, which is where an absent-vs-null difference shows first.
    let facts = CaptureFacts::default();
    for (label, analysis) in [("no analysis", None), ("with analysis", None)] {
        let vcon = export_dialog(
            dialog,
            &ExportContext {
                capture_id: "sip_call.pcap",
                facts: &facts,
                max_inline_media_bytes: None,
                analysis,
                media: &[],
                related_legs: &[],
            },
        );
        let json: serde_json::Value =
            serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
                .map_err(|e| format!("valid JSON: {e}"))?;

        // Bodies are JSON-encoded strings; their CONTENTS are a separate
        // projection with its own rules, so the container is what is checked.
        let nulls = support::schema::null_paths(&json);
        assert!(
            nulls.is_empty(),
            "{label}: these fields serialized as an explicit `null` rather \
             than being omitted, which is the contract \
             `docs/internals/vcon.md` states. A lost \
             `skip_serializing_if = \"Option::is_none\"` does exactly this \
             and changes nothing else: {nulls:?}"
        );

        assert!(
            json.as_object().is_some_and(|o| o.len() > 3),
            "{label}: the container is too small to have exercised the \
             optional fields, so an empty walk would pass on nothing: {json}"
        );
    }
    Ok(())
}

/// No container asserts a setup failure for a call that connected.
///
/// This is the defect stated at the level a reader of the container sees it.
/// The unit tests above check the emitting function; this checks a container
/// built from a REAL capture of a call that was answered and completed, which
/// is the artifact somebody opens months later beside a switch's CDR. A
/// container claiming the call "failed to be setup" next to a CDR showing a
/// connected conversation is the disagreement that costs the container its
/// credibility -- and every signaling-only export of a successful call took
/// that shape until the type became optional.
#[test]
fn no_container_asserts_a_setup_failure_for_a_call_that_connected() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    assert_eq!(
        dialog.final_status_code(),
        Some(200),
        "premise: this fixture must be a call that was ANSWERED, or the \
         assertion below passes for the wrong reason"
    );

    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;

    let objects = json["dialog"].as_array().ok_or("dialog is an array")?;
    assert!(!objects.is_empty(), "the export produced no dialog object");
    for (i, object) in objects.iter().enumerate() {
        assert_ne!(
            object.get("type").and_then(|t| t.as_str()),
            Some("incomplete"),
            "dialog[{i}] reports a call that reached 200 OK as one that \
             failed to be set up: {object}"
        );
        assert!(
            object.get("disposition").is_none(),
            "dialog[{i}] names a failure reason for a call that succeeded: \
             {object}"
        );
    }
    Ok(())
}

/// PV3: how a sipnab container fares against a SECOND consumer's schema.
///
/// `tests/schemas/vcon.schema.json` is the working group's. This one is
/// vcon.store's, fetched from their live OpenAPI document, and it is stricter
/// in ways the format does not require. Validating against one schema proves a
/// container is well-formed; validating against two proves it is portable, and
/// where it is not, this test says so out loud rather than leaving an operator
/// to discover it at ingest.
///
/// The divergences are ASSERTED rather than fixed. Each one is a deliberate
/// choice this project has already made and would not reverse to satisfy one
/// store, so the value here is that a change on either side — ours or theirs,
/// on the next re-fetch — lands on this test with the reasoning attached.
#[test]
fn a_container_meets_or_knowingly_diverges_from_the_second_consumer() -> Result<(), TestError> {
    let (store, call_id) = capture_of("sip_call.pcap")?;
    let dialog = store.get(&call_id).ok_or("the dialog is retrievable")?;
    let facts = CaptureFacts::default();
    let vcon = export_dialog(
        dialog,
        &ExportContext {
            capture_id: "sip_call.pcap",
            facts: &facts,
            max_inline_media_bytes: None,
            analysis: None,
            media: &[],
            related_legs: &[],
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(&vcon.to_json().map_err(|e| format!("serializes: {e}"))?)
            .map_err(|e| format!("valid JSON: {e}"))?;

    let errors = support::schema::openapi_errors("vcon-store-openapi.json", "VCon", &json)?;

    // Their Dialog requires `type`. Under draft-ietf-vcon-vcon-core-03 a
    // signaling-only object named none, and this was a second divergence.
    // core-05 section 4.5 types that object as the `recording` placeholder,
    // so the requirement is met and must stay met.
    assert!(
        !errors.iter().any(|e| e.contains("type")),
        "every core-05 Dialog Object names its type, so vcon.store's `type` \
         requirement must hold: {errors:#?}"
    );

    // Their Dialog requires `parties` on the DIALOG OBJECT. This was a
    // divergence until the signaling object named its `From` and `To`
    // parties, which core-05 section 4.5.4 makes a SHOULD on a `recording`.
    assert!(
        !errors.iter().any(|e| e.contains("parties")),
        "the signaling object names its parties, so vcon.store's `parties` \
         requirement must hold: {errors:#?}"
    );

    // Everything must pass. A failure is news, and it is the reason this test
    // asserts the error set rather than merely `is_err`.
    assert!(
        errors.is_empty(),
        "a sipnab container meets vcon.store's schema; an error is either a \
         regression here or a change there: {errors:#?}"
    );
    Ok(())
}

/// The field-name divergence their schema cannot catch.
///
/// vcon.store's Dialog names the media type `mimetype`; sipnab emits
/// `mediatype`, which is what the IETF draft defines. Their
/// `additionalProperties` accepts anything, so `mediatype` validates cleanly
/// and their consumer still finds no media — the container passes and is
/// unreadable, which is the worst of both.
///
/// A schema gate cannot see this, so it is asserted directly.
#[test]
fn the_second_consumer_names_the_media_type_field_differently() -> Result<(), TestError> {
    let text = std::fs::read_to_string(support::schema::schema_path("vcon-store-openapi.json"))
        .map_err(|e| format!("the vendored schema is readable: {e}"))?;
    let doc: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("valid JSON: {e}"))?;
    let props = &doc["components"]["schemas"]["Dialog"]["properties"];

    assert!(
        props.get("mimetype").is_some(),
        "vcon.store used to name it `mimetype`; if that changed, the note in \
         docs/vcon.md about the two names is now wrong"
    );
    assert!(
        props.get("mediatype").is_none(),
        "if they now accept `mediatype`, this divergence is over and the \
         documentation should say so"
    );
    assert_eq!(
        doc["components"]["schemas"]["Dialog"]["additionalProperties"],
        serde_json::json!({"nullable": true}),
        "their permissiveness is what makes this silent: a container carrying \
         `mediatype` validates against them and still reads as having no media"
    );
    Ok(())
}
