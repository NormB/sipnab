// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `GET /v1/dialogs/{call_id}/audio?ssrc=`: one stream of a call, by the
//! rule the CLI and MCP apply ([`crate::rtp::stream_select::select`]).

use super::build_router;
use super::tests::{body_to_string, make_state, test_request};
use crate::rtp::stream_select::fixture::{self, CALL, FixtureError};
use axum::http::StatusCode;
use http_body_util::BodyExt;
use tower::ServiceExt;

/// A status, the headers a test reads, and the body.
struct Answer {
    /// The HTTP status.
    status: StatusCode,
    /// The `Content-Disposition` header, if any.
    disposition: Option<String>,
    /// The `sipnab-dialog-seen` header, if any.
    dialog_seen: Option<String>,
    /// The `sipnab-audio-partial` header, if any.
    partial: Option<String>,
    /// The body bytes.
    body: Vec<u8>,
}

impl Answer {
    /// The body as text, for a refusal.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Ask `uri` of a server holding the fixture call (payload retained when
/// `retain`; its dialog held when `dialog`).
async fn get(uri: &str, retain: bool, dialog: bool) -> Result<Answer, FixtureError> {
    let state = make_state();
    fixture::fill(&mut state.stream_store.write(), &fixture::legs()?, retain)?;
    if dialog {
        *state.dialog_store.write() = fixture::dialogs_with(CALL)?;
    }
    let resp = build_router(state)
        .oneshot(test_request(uri)?)
        .await
        .map_err(|e| format!("oneshot: {e:?}"))?;
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let status = resp.status();
    let disposition = header("content-disposition");
    let dialog_seen = header("sipnab-dialog-seen");
    let partial = header("sipnab-audio-partial");
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("collect body: {e:?}"))?
        .to_bytes()
        .to_vec();
    Ok(Answer {
        status,
        disposition,
        dialog_seen,
        partial,
        body,
    })
}

/// The fixture call's audio route with `query`.
fn audio(query: &str) -> String {
    format!("/v1/dialogs/{CALL}/audio{query}")
}

// ── success ───────────────────────────────────────────────────────────

#[tokio::test]
async fn one_ssrc_answers_that_stream_alone_in_mono() -> Result<(), FixtureError> {
    let b = fixture::legs()?[1];
    let a = get(&audio("?ssrc=0xB002"), true, false).await?;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(fixture::channels(&a.body)?, 1, "one stream is mono");
    assert_eq!(
        fixture::values(&a.body)?,
        std::iter::once(fixture::g711(b.pt, b.byte)).collect(),
        "only stream B's samples"
    );
    Ok(())
}

#[tokio::test]
async fn one_stream_of_a_two_way_call_is_not_partial() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=b002"), true, false).await?;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(
        a.partial.as_deref(),
        Some("false"),
        "stream A goes the other way, so the capture saw both directions"
    );
    Ok(())
}

#[tokio::test]
async fn the_download_name_carries_the_ssrc() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=b002"), true, false).await?;
    assert_eq!(
        a.disposition.as_deref(),
        Some("attachment; filename=\"one-stream_example.com_0x0000B002.wav\""),
        "the name --export-audio writes by default"
    );
    Ok(())
}

#[tokio::test]
async fn src_picks_the_second_sender_of_a_shared_ssrc() -> Result<(), FixtureError> {
    let a2 = fixture::legs()?[2];
    let a = get(&audio("?ssrc=a001&src=203.0.113.30:40002"), true, false).await?;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(
        fixture::values(&a.body)?,
        std::iter::once(fixture::g711(a2.pt, a2.byte)).collect(),
        "only the A-law sender's samples"
    );
    Ok(())
}

#[tokio::test]
async fn ssrc_dst_and_session_together_pick_one_stream() -> Result<(), FixtureError> {
    let a = get(
        &audio("?ssrc=a001&dst=198.51.100.20:50000&session=0"),
        true,
        false,
    )
    .await?;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(fixture::channels(&a.body)?, 1, "one stream is mono");
    Ok(())
}

#[tokio::test]
async fn no_selector_answers_the_whole_call_as_before() -> Result<(), FixtureError> {
    let a = get(&audio(""), true, false).await?;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(fixture::channels(&a.body)?, 2, "the whole call is stereo");
    assert_eq!(
        a.disposition.as_deref(),
        Some("attachment; filename=\"one-stream_example.com.wav\""),
        "the whole call keeps its name"
    );
    Ok(())
}

// ── failure ───────────────────────────────────────────────────────────

#[tokio::test]
async fn an_unknown_ssrc_is_404_listing_the_calls_streams() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=0xD004"), true, false).await?;
    assert_eq!(a.status, StatusCode::NOT_FOUND, "{}", a.text());
    assert!(
        a.text().contains("0x0000B002"),
        "the call's streams: {}",
        a.text()
    );
    Ok(())
}

#[tokio::test]
async fn a_shared_ssrc_alone_is_400_listing_the_matches() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=0xA001"), true, false).await?;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.text());
    assert!(
        a.text().contains("2 streams"),
        "the matches are counted: {}",
        a.text()
    );
    Ok(())
}

#[tokio::test]
async fn a_non_hex_ssrc_is_400() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=zz"), true, false).await?;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.text());
    assert!(a.text().contains("'zz'"), "quoted: {}", a.text());
    Ok(())
}

#[tokio::test]
async fn src_without_ssrc_is_400() -> Result<(), FixtureError> {
    let a = get(&audio("?src=192.0.2.10:40000"), true, false).await?;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.text());
    assert!(a.text().contains("ssrc"), "names ssrc: {}", a.text());
    Ok(())
}

#[tokio::test]
async fn a_src_that_is_not_a_socket_is_400() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=a001&src=192.0.2.10"), true, false).await?;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.text());
    assert!(
        a.text().contains("IP:port"),
        "what is accepted: {}",
        a.text()
    );
    Ok(())
}

#[tokio::test]
async fn a_stream_with_no_retained_audio_is_422() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=0xB002"), false, false).await?;
    assert_eq!(a.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", a.text());
    assert!(
        a.text().contains("No audio payload retained"),
        "the decoder's reason: {}",
        a.text()
    );
    Ok(())
}

#[tokio::test]
async fn an_undecodable_stream_is_422() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=0xC003"), true, false).await?;
    assert_eq!(a.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", a.text());
    assert!(
        a.text().contains("decodes to WAV"),
        "the decoder's reason: {}",
        a.text()
    );
    Ok(())
}

#[tokio::test]
async fn a_signed_stream_id_is_400_on_the_streams_route_too() -> Result<(), FixtureError> {
    let state = make_state();
    fixture::fill(&mut state.stream_store.write(), &fixture::legs()?, true)?;
    let resp = build_router(state)
        .oneshot(test_request("/v1/streams/+B002")?)
        .await
        .map_err(|e| format!("oneshot: {e:?}"))?;
    let status = resp.status();
    let body = body_to_string(resp.into_body()).await?;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "one SSRC rule on both routes: {body}"
    );
    assert!(body.contains("'+B002'"), "the refusal quotes it: {body}");
    Ok(())
}

// ── edge ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_session_no_stream_has_is_404() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=b002&session=7"), true, false).await?;
    assert_eq!(a.status, StatusCode::NOT_FOUND, "{}", a.text());
    assert!(a.text().contains("session 7"), "named: {}", a.text());
    Ok(())
}

#[tokio::test]
async fn an_unknown_call_with_a_selector_is_the_calls_404() -> Result<(), FixtureError> {
    let a = get(
        "/v1/dialogs/elsewhere@example.com/audio?ssrc=b002",
        true,
        false,
    )
    .await?;
    assert_eq!(a.status, StatusCode::NOT_FOUND, "{}", a.text());
    assert!(
        a.text().contains("no SIP dialog and no RTP stream"),
        "the call is unknown before any stream is: {}",
        a.text()
    );
    Ok(())
}

#[tokio::test]
async fn one_stream_still_says_the_dialog_was_seen() -> Result<(), FixtureError> {
    let a = get(&audio("?ssrc=b002"), true, true).await?;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(
        a.dialog_seen.as_deref(),
        Some("true"),
        "the header holds for one stream"
    );
    Ok(())
}

#[tokio::test]
async fn an_ipv6_src_in_brackets_is_read() -> Result<(), FixtureError> {
    let a = get(
        &audio("?ssrc=a001&src=%5B2001:db8::10%5D:5004"),
        true,
        false,
    )
    .await?;
    assert_eq!(
        a.status,
        StatusCode::NOT_FOUND,
        "a well-formed IPv6 socket no stream has: {}",
        a.text()
    );
    assert!(
        a.text().contains("src [2001:db8::10]:5004"),
        "named: {}",
        a.text()
    );
    Ok(())
}
