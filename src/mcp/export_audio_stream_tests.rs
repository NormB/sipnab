// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The MCP `export_audio` tool with `ssrc`: one stream of a call, by the
//! rule the CLI and REST apply ([`crate::rtp::stream_select::select`]).

use crate::mcp::server::{ExportAudioParams, SipnabMcp};
use crate::rtp::stream_select::fixture::{self, CALL, FixtureError};
use crate::sip::dialog_store::DialogStore;
use parking_lot::RwLock;
use rmcp::handler::server::wrapper::Parameters;
use std::sync::Arc;

/// The four selector parts of one call.
#[derive(Default)]
struct Pick<'a> {
    /// `ssrc`.
    ssrc: Option<&'a str>,
    /// `src`.
    src: Option<&'a str>,
    /// `dst`.
    dst: Option<&'a str>,
    /// `session`.
    session: Option<u32>,
}

/// What one tool call left: its answer or its refusal, and the file root.
struct Outcome {
    /// The JSON payload, or the refusal's code, `data` and message.
    result: Result<serde_json::Value, (i32, serde_json::Value, String)>,
    /// The file root; `call.wav` is the file the tool writes.
    dir: tempfile::TempDir,
}

impl Outcome {
    /// The refusal, which must be one.
    fn refusal(&self) -> Result<&(i32, serde_json::Value, String), FixtureError> {
        self.result
            .as_ref()
            .err()
            .ok_or_else(|| format!("expected a refusal, got {:?}", self.result).into())
    }

    /// The written file's bytes.
    fn wav(&self) -> Result<Vec<u8>, FixtureError> {
        Ok(std::fs::read(self.dir.path().join("call.wav"))?)
    }

    /// Whether the tool wrote a file.
    fn wrote(&self) -> bool {
        self.dir.path().join("call.wav").exists()
    }
}

/// Call `export_audio` for `call_id` on a server holding the fixture call.
async fn export(call_id: &str, retain: bool, pick: Pick<'_>) -> Result<Outcome, FixtureError> {
    let dir = tempfile::tempdir()?;
    let srv = SipnabMcp::new(
        Arc::new(RwLock::new(DialogStore::new(16, false))),
        Arc::new(RwLock::new(fixture::store(retain)?)),
    )
    .with_file_root(dir.path())
    .with_export();
    let r = srv
        .export_audio(Parameters(ExportAudioParams {
            call_id: call_id.to_string(),
            filename: "call.wav".to_string(),
            ssrc: pick.ssrc.map(str::to_string),
            src: pick.src.map(str::to_string),
            dst: pick.dst.map(str::to_string),
            session: pick.session,
        }))
        .await;
    let result = match r {
        Ok(ok) => {
            let note = crate::mcp::shape::untrusted_note();
            let text = ok
                .content
                .iter()
                .filter_map(|c| c.as_text())
                .map(|t| t.text.clone())
                .find(|t| *t != note)
                .ok_or("a payload block")?;
            Ok(serde_json::from_str(&text)?)
        }
        Err(e) => Err((
            e.code.0,
            e.data.clone().unwrap_or_default(),
            e.message.to_string(),
        )),
    };
    Ok(Outcome { result, dir })
}

/// An `ssrc`-only pick.
fn ssrc(text: &str) -> Pick<'_> {
    Pick {
        ssrc: Some(text),
        ..Pick::default()
    }
}

/// Assert a refusal is `invalid_params` with `reason` on `param`.
fn assert_refused(out: &Outcome, reason: &str, param: &str) -> Result<String, FixtureError> {
    let (code, data, message) = out.refusal()?;
    assert_eq!(*code, -32602, "invalid_params: {message}");
    assert_eq!(data["reason"], reason, "{data} {message}");
    assert_eq!(data["param"], param, "{data} {message}");
    assert!(!out.wrote(), "no file for a refusal: {message}");
    Ok(message.clone())
}

/// Assert a refusal is the decoder's: `internal_error` (-32603), the code
/// docs/mcp-tools.md and docs/mcp-tools-media.md give it, and no file.
fn assert_decoder_refused(out: &Outcome) -> Result<String, FixtureError> {
    let (code, _, message) = out.refusal()?;
    assert_eq!(*code, -32603, "internal_error: {message}");
    assert!(!out.wrote(), "no file for a refusal: {message}");
    Ok(message.clone())
}

// ── success ───────────────────────────────────────────────────────────

#[tokio::test]
async fn one_ssrc_writes_that_stream_alone_in_mono() -> Result<(), FixtureError> {
    let b = fixture::legs()?[1];
    let out = export(CALL, true, ssrc("0xB002")).await?;
    out.result.as_ref().map_err(|e| format!("{e:?}"))?;
    let wav = out.wav()?;
    assert_eq!(fixture::channels(&wav)?, 1, "one stream is mono");
    assert_eq!(
        fixture::values(&wav)?,
        std::iter::once(fixture::g711(b.pt, b.byte)).collect(),
        "only stream B's samples"
    );
    Ok(())
}

#[tokio::test]
async fn src_picks_the_second_sender_of_a_shared_ssrc() -> Result<(), FixtureError> {
    let a2 = fixture::legs()?[2];
    let out = export(
        CALL,
        true,
        Pick {
            src: Some("203.0.113.30:40002"),
            ..ssrc("a001")
        },
    )
    .await?;
    out.result.as_ref().map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        fixture::values(&out.wav()?)?,
        std::iter::once(fixture::g711(a2.pt, a2.byte)).collect(),
        "only the A-law sender's samples"
    );
    Ok(())
}

#[tokio::test]
async fn no_selector_writes_the_whole_call_as_before() -> Result<(), FixtureError> {
    let out = export(CALL, true, Pick::default()).await?;
    out.result.as_ref().map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        fixture::channels(&out.wav()?)?,
        2,
        "the whole call is stereo"
    );
    Ok(())
}

#[tokio::test]
async fn the_file_is_the_cli_file_byte_for_byte() -> Result<(), FixtureError> {
    let out = export(CALL, true, ssrc("b002")).await?;
    out.result.as_ref().map_err(|e| format!("{e:?}"))?;
    let cli_dir = tempfile::tempdir()?;
    let cli_path = cli_dir.path().join("call.wav");
    let selector =
        crate::rtp::stream_select::StreamSelector::from_parts(Some("b002"), None, None, None)?;
    crate::output::query::audio::export_audio(
        &DialogStore::new(16, false),
        &fixture::store(true)?,
        CALL,
        selector.as_ref(),
        &cli_path,
    )?;
    assert!(
        out.wav()? == std::fs::read(&cli_path)?,
        "MCP and the CLI's core wrote different WAVs for one stream"
    );
    Ok(())
}

// ── failure ───────────────────────────────────────────────────────────

#[tokio::test]
async fn an_unknown_ssrc_is_not_found_on_ssrc() -> Result<(), FixtureError> {
    let out = export(CALL, true, ssrc("0xD004")).await?;
    let message = assert_refused(&out, "not_found", "ssrc")?;
    assert!(
        message.contains("0x0000B002"),
        "lists the streams: {message}"
    );
    Ok(())
}

#[tokio::test]
async fn a_shared_ssrc_alone_is_refused_listing_the_matches() -> Result<(), FixtureError> {
    let out = export(CALL, true, ssrc("0xA001")).await?;
    let message = assert_refused(&out, "invalid_value", "ssrc")?;
    assert!(message.contains("2 streams"), "counts them: {message}");
    Ok(())
}

#[tokio::test]
async fn a_non_hex_ssrc_is_invalid() -> Result<(), FixtureError> {
    let out = export(CALL, true, ssrc("zz")).await?;
    let message = assert_refused(&out, "invalid_value", "ssrc")?;
    assert!(message.contains("'zz'"), "quoted: {message}");
    Ok(())
}

#[tokio::test]
async fn src_without_ssrc_is_refused_on_ssrc() -> Result<(), FixtureError> {
    let out = export(
        CALL,
        true,
        Pick {
            src: Some("192.0.2.10:40000"),
            ..Pick::default()
        },
    )
    .await?;
    assert_refused(&out, "invalid_value", "ssrc")?;
    Ok(())
}

#[tokio::test]
async fn a_bad_dst_is_refused_on_dst() -> Result<(), FixtureError> {
    let out = export(
        CALL,
        true,
        Pick {
            dst: Some("not-a-socket"),
            ..ssrc("b002")
        },
    )
    .await?;
    assert_refused(&out, "invalid_value", "dst")?;
    Ok(())
}

#[tokio::test]
async fn a_stream_with_no_retained_audio_is_the_decoders_refusal() -> Result<(), FixtureError> {
    let out = export(CALL, false, ssrc("b002")).await?;
    let message = assert_decoder_refused(&out)?;
    assert!(
        message.contains("No audio payload retained"),
        "the decoder's reason: {message}"
    );
    Ok(())
}

#[tokio::test]
async fn an_undecodable_stream_is_the_decoders_refusal() -> Result<(), FixtureError> {
    let out = export(CALL, true, ssrc("c003")).await?;
    let message = assert_decoder_refused(&out)?;
    assert!(
        message.contains("decodes to WAV"),
        "the decoder's reason: {message}"
    );
    Ok(())
}

/// The whole call keeps the refusal it had before a selector existed.
#[tokio::test]
async fn a_whole_call_with_no_retained_audio_is_refused_as_before() -> Result<(), FixtureError> {
    let out = export(CALL, false, Pick::default()).await?;
    let message = assert_decoder_refused(&out)?;
    assert!(
        message.starts_with("writing ") && message.contains("No audio payload retained"),
        "the lead docs/mcp-tools-media.md quotes, then the decoder's reason: {message}"
    );
    Ok(())
}

/// One stream of a call whose other direction was captured: the file's
/// note does not say the capture saw only one direction.
#[tokio::test]
async fn one_stream_of_a_two_way_call_is_not_called_one_way() -> Result<(), FixtureError> {
    let out = export(CALL, true, ssrc("b002")).await?;
    let v = out.result.as_ref().map_err(|e| format!("{e:?}"))?;
    assert!(
        v["summary"]
            .as_str()
            .is_some_and(|s| !s.contains("ONE direction")),
        "stream A goes the other way: {v}"
    );
    Ok(())
}

// ── edge ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_unknown_call_with_a_selector_is_not_found_on_call_id() -> Result<(), FixtureError> {
    let out = export("elsewhere@example.com", true, ssrc("b002")).await?;
    assert_refused(&out, "not_found", "call_id")?;
    Ok(())
}

#[tokio::test]
async fn a_session_no_stream_has_is_not_found() -> Result<(), FixtureError> {
    let out = export(
        CALL,
        true,
        Pick {
            session: Some(7),
            ..ssrc("b002")
        },
    )
    .await?;
    let message = assert_refused(&out, "not_found", "ssrc")?;
    assert!(message.contains("session 7"), "named: {message}");
    Ok(())
}

#[test]
fn the_selector_parts_are_optional_in_the_schema() -> Result<(), FixtureError> {
    let schema = serde_json::to_value(rmcp::schemars::schema_for!(ExportAudioParams))?;
    let required: Vec<&str> = schema["required"]
        .as_array()
        .ok_or("a required list")?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(
        required,
        vec!["call_id", "filename"],
        "an old client's call stays valid"
    );
    for part in ["ssrc", "src", "dst", "session"] {
        assert!(
            schema["properties"].get(part).is_some(),
            "{part} is offered: {schema}"
        );
    }
    Ok(())
}

#[test]
fn arguments_without_a_selector_still_deserialize() -> Result<(), FixtureError> {
    let p: ExportAudioParams =
        serde_json::from_value(serde_json::json!({"call_id": CALL, "filename": "a.wav"}))?;
    assert_eq!(
        (p.ssrc, p.src, p.dst, p.session),
        (None, None, None, None),
        "absent parts are None"
    );
    Ok(())
}
