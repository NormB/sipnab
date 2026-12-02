// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The early-answer rule, its body watch and its drain, driven in process.
//! The listeners themselves are driven over sockets, plain and TLS, in
//! tests/http_early_answer_test.rs.

use super::super::{DRAIN_MAX_BYTES, Drained};
use super::{Left, Watched, close_after_early_answers, drain};
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::header;
use axum::response::Response;
use axum::routing::post;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tower::ServiceExt as _;

type TestError = Box<dyn std::error::Error>;

/// A body that yields `chunks`, then never ends: a client that stopped
/// sending.
struct Stalled {
    chunks: Vec<Bytes>,
}

impl HttpBody for Stalled {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        if self.chunks.is_empty() {
            Poll::Pending
        } else {
            let chunk = self.chunks.remove(0);
            Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
        }
    }
}

/// A body that fails on its first read: a client that went away.
struct Broken;

impl HttpBody for Broken {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        Poll::Ready(Some(Err(axum::Error::new("the client went away"))))
    }
}

/// A body of `n` bytes sent as one frame, with no length in its size hint,
/// as a chunked body arrives.
fn chunked(n: usize) -> Body {
    Body::from_stream(once_stream(Bytes::from(vec![b'x'; n])))
}

/// A one-item stream, without a stream crate.
fn once_stream(
    bytes: Bytes,
) -> impl futures_core::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    struct Once(Option<Bytes>);
    impl futures_core::Stream for Once {
        type Item = Result<Bytes, std::io::Error>;
        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(self.0.take().map(Ok))
        }
    }
    Once(Some(bytes))
}

/// A router whose one route answers `status` and reads the body first when
/// `read` is set, behind [`close_after_early_answers`].
fn router(read: bool) -> axum::Router {
    let route = post(move |request: Request| async move {
        if read {
            let _ = axum::body::to_bytes(request.into_body(), 4 * 1024 * 1024).await;
            axum::http::StatusCode::OK
        } else {
            axum::http::StatusCode::UNAUTHORIZED
        }
    });
    close_after_early_answers(axum::Router::new().route("/r", route))
}

/// `POST /r` with `body` and the extra `headers`.
fn request(body: Body, headers: &[(&str, &str)]) -> Result<Request, TestError> {
    let mut builder = axum::http::Request::builder().method("POST").uri("/r");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    Ok(builder.body(body)?)
}

/// Whether `response` says `Connection: close`.
fn says_close(response: &Response) -> bool {
    response
        .headers()
        .get(header::CONNECTION)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"close"))
}

// ── The watched body ─────────────────────────────────────────────────────

#[tokio::test]
async fn a_body_dropped_unread_hands_back_its_rest() {
    let left: Left = Arc::default();
    let watched = Watched {
        inner: Some(Body::from("unread")),
        left: Arc::clone(&left),
    };
    drop(watched);
    assert!(left.lock().is_some(), "the unread body is handed back");
}

#[tokio::test]
async fn a_body_read_to_its_end_hands_back_nothing() -> Result<(), TestError> {
    let left: Left = Arc::default();
    let watched = Watched {
        inner: Some(Body::from("read")),
        left: Arc::clone(&left),
    };
    let bytes = axum::body::to_bytes(Body::new(watched), 1024).await?;
    assert_eq!(&bytes[..], b"read", "the bytes pass through");
    assert!(left.lock().is_none(), "nothing is left");
    Ok(())
}

#[tokio::test]
async fn a_failed_body_hands_back_nothing() {
    let left: Left = Arc::default();
    let watched = Watched {
        inner: Some(Body::new(Broken)),
        left: Arc::clone(&left),
    };
    let read = axum::body::to_bytes(Body::new(watched), 1024).await;
    assert!(read.is_err(), "the failure reaches the reader");
    assert!(left.lock().is_none(), "a failed body has nothing to drain");
}

#[test]
fn the_size_hint_passes_through() {
    let watched = Watched {
        inner: Some(Body::from(vec![0u8; 77])),
        left: Arc::default(),
    };
    assert_eq!(
        watched.size_hint().exact(),
        Some(77),
        "a body limit must see the declared length"
    );
}

#[test]
fn an_ended_body_says_so() {
    let watched = Watched {
        inner: None,
        left: Arc::default(),
    };
    assert!(watched.is_end_stream(), "no body is an ended body");
    assert_eq!(watched.size_hint().exact(), Some(0), "and holds nothing");
}

// ── The drain ────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_drain_reads_to_the_end() {
    let drained = drain(Body::from(vec![0u8; 4096]), 8192, Duration::from_secs(5)).await;
    assert_eq!(drained, Drained::Ended(4096), "every byte is read");
}

#[tokio::test]
async fn a_drain_stops_past_its_byte_bound() {
    let drained = drain(chunked(10_000), 9_999, Duration::from_secs(5)).await;
    assert_eq!(drained, Drained::OverBytes(10_000), "stops past the bound");
}

#[tokio::test]
async fn a_drain_at_its_byte_bound_ends() {
    let drained = drain(chunked(10_000), 10_000, Duration::from_secs(5)).await;
    assert_eq!(drained, Drained::Ended(10_000), "the bound is inclusive");
}

#[tokio::test]
async fn a_drain_stops_at_its_time_bound() {
    let stalled = Body::new(Stalled {
        chunks: vec![Bytes::from_static(b"first")],
    });
    let drained = drain(stalled, 1024, Duration::from_millis(100)).await;
    assert_eq!(drained, Drained::OverTime, "a stalled client is let go");
}

#[tokio::test]
async fn a_drain_of_a_failed_body_says_so() {
    let drained = drain(Body::new(Broken), 1024, Duration::from_secs(5)).await;
    assert_eq!(drained, Drained::Failed(0), "a client that went away");
}

#[tokio::test]
async fn a_drain_of_an_empty_body_ends_at_once() {
    let drained = drain(Body::empty(), 0, Duration::from_secs(5)).await;
    assert_eq!(drained, Drained::Ended(0), "nothing to read");
}

// ── The middleware ───────────────────────────────────────────────────────

#[tokio::test]
async fn an_answer_that_leaves_the_body_unread_says_close() -> Result<(), TestError> {
    let response = router(false)
        .oneshot(request(
            Body::from(vec![0u8; 1024]),
            &[("content-length", "1024")],
        )?)
        .await?;
    assert_eq!(response.status(), 401, "the handler's answer");
    assert!(says_close(&response), "an unread body ends the connection");
    Ok(())
}

#[tokio::test]
async fn an_answer_after_the_body_is_read_keeps_the_connection() -> Result<(), TestError> {
    let response = router(true)
        .oneshot(request(
            Body::from(vec![0u8; 1024]),
            &[("content-length", "1024")],
        )?)
        .await?;
    assert_eq!(response.status(), 200, "the handler's answer");
    assert!(!says_close(&response), "a read body keeps the connection");
    Ok(())
}

#[tokio::test]
async fn an_answer_to_a_request_without_a_body_keeps_the_connection() -> Result<(), TestError> {
    let response = router(false).oneshot(request(Body::empty(), &[])?).await?;
    assert_eq!(response.status(), 401, "the handler's answer");
    assert!(!says_close(&response), "no body, nothing unread");
    Ok(())
}

#[tokio::test]
async fn an_unread_chunked_body_says_close() -> Result<(), TestError> {
    let response = router(false).oneshot(request(chunked(2048), &[])?).await?;
    assert!(says_close(&response), "a chunked body left unread");
    Ok(())
}

#[tokio::test]
async fn an_unread_body_after_100_continue_says_close() -> Result<(), TestError> {
    let response = router(false)
        .oneshot(request(
            Body::from(vec![0u8; 64]),
            &[("content-length", "64"), ("expect", "100-continue")],
        )?)
        .await?;
    assert!(says_close(&response), "the client is told not to reuse it");
    Ok(())
}

#[tokio::test]
async fn an_unread_body_over_the_bound_says_close() -> Result<(), TestError> {
    let declared = (DRAIN_MAX_BYTES + 1).to_string();
    let response = router(false)
        .oneshot(request(
            Body::from(vec![0u8; 16]),
            &[("content-length", declared.as_str())],
        )?)
        .await?;
    assert!(
        says_close(&response),
        "a body too long to drain still closes"
    );
    Ok(())
}

#[tokio::test]
async fn a_route_that_does_not_match_says_close_for_its_body() -> Result<(), TestError> {
    let response = router(true)
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/no-such-route")
                .header("content-length", "8")
                .body(Body::from("12345678"))?,
        )
        .await?;
    assert_eq!(response.status(), 404, "the fallback answers");
    assert!(says_close(&response), "the fallback is covered too");
    Ok(())
}

#[tokio::test]
async fn a_method_the_route_does_not_take_says_close_for_its_body() -> Result<(), TestError> {
    let app = close_after_early_answers(
        axum::Router::new().route("/g", axum::routing::get(|| async { "ok" })),
    );
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/g")
                .header("content-length", "8")
                .body(Body::from("12345678"))?,
        )
        .await?;
    assert_eq!(response.status(), 405, "the method is refused");
    assert!(says_close(&response), "a 405 leaves the body unread");
    Ok(())
}

#[tokio::test]
async fn a_body_limit_refusal_with_more_to_come_says_close() -> Result<(), TestError> {
    let app = close_after_early_answers(
        axum::Router::new()
            .route(
                "/r",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .layer(axum::extract::DefaultBodyLimit::max(16)),
    );
    // Two frames, as a body larger than one read arrives: the limit is
    // passed in the first, and the second is never read.
    let body = Body::new(Stalled {
        chunks: vec![Bytes::from(vec![0u8; 64]), Bytes::from(vec![0u8; 64])],
    });
    let response = app
        .oneshot(request(body, &[("content-length", "128")])?)
        .await?;
    assert_eq!(response.status(), 413, "over the limit");
    assert!(
        says_close(&response),
        "the rest of the body was left unread"
    );
    Ok(())
}

#[tokio::test]
async fn a_body_within_the_limit_keeps_the_connection() -> Result<(), TestError> {
    let app = close_after_early_answers(
        axum::Router::new()
            .route(
                "/r",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .layer(axum::extract::DefaultBodyLimit::max(128)),
    );
    let response = app
        .oneshot(request(
            Body::from(vec![0u8; 64]),
            &[("content-length", "64")],
        )?)
        .await?;
    assert_eq!(response.status(), 200, "within the limit");
    assert!(!says_close(&response), "the extractor read it all");
    Ok(())
}
