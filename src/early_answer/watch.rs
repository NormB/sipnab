// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The early-answer rule for the axum servers: the REST API (its console
//! included), the fleet center and MCP over HTTP.
//!
//! [`watch`] wraps each HTTP/1 request body so that whatever is left of it
//! when the handler lets go comes back here. An answer that left body bytes
//! unread gets `Connection: close`, which hyper honors by ending the
//! connection after the answer, and the rest of the body is read and dropped
//! within [`DRAIN_MAX_BYTES`] and [`DRAIN_MAX_TIME`], so hyper reads the
//! request to its end and closes with a FIN, and over TLS with
//! `close_notify`.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::{HeaderValue, Version, header};
use axum::middleware::Next;
use axum::response::Response;

use super::{AfterAnswer, DRAIN_MAX_BYTES, DRAIN_MAX_TIME, Drained, after_answer};

/// The slot a [`Watched`] body puts its unread rest into when it is dropped.
type Left = Arc<parking_lot::Mutex<Option<Body>>>;

/// A request body that hands back whatever is left of it when it is dropped
/// before its end.
struct Watched {
    /// The body; `None` once it has ended or failed.
    inner: Option<Body>,
    /// Where the unread rest goes.
    left: Left,
}

impl HttpBody for Watched {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        let Some(body) = self.inner.as_mut() else {
            return Poll::Ready(None);
        };
        let polled = Pin::new(body).poll_frame(cx);
        // An end, or an error: nothing more can be read from it.
        if matches!(polled, Poll::Ready(None | Some(Err(_)))) {
            self.inner = None;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        // Passed through: a body limit refuses a declared length by it.
        self.inner
            .as_ref()
            .map_or_else(|| http_body::SizeHint::with_exact(0), HttpBody::size_hint)
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        if let Some(body) = self.inner.take()
            && !body.is_end_stream()
        {
            *self.left.lock() = Some(body);
        }
    }
}

/// Read `body` to its end and drop what it holds, within `max_bytes` and
/// `max_time`.
///
/// # Returns
///
/// How the drain ended. When it stops early the body is dropped with the
/// rest unread, and hyper closes the connection.
pub(super) async fn drain(mut body: Body, max_bytes: u64, max_time: Duration) -> Drained {
    let read = async {
        let mut read = 0u64;
        loop {
            match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                None => return Drained::Ended(read),
                Some(Err(_)) => return Drained::Failed(read),
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        read = read.saturating_add(data.len() as u64);
                        if read > max_bytes {
                            return Drained::OverBytes(read);
                        }
                    }
                }
            }
        }
    };
    tokio::time::timeout(max_time, read)
        .await
        .unwrap_or(Drained::OverTime)
}

/// Middleware: apply [`after_answer`] to every HTTP/1 request with a body.
///
/// # Side effects
///
/// Sets `Connection: close` on an answer that left its body unread, and
/// spawns the drain on the current tokio runtime.
async fn watch(request: Request, next: Next) -> Response {
    if request.version() >= Version::HTTP_2 || request.body().is_end_stream() {
        return next.run(request).await;
    }
    let headers = request.headers();
    let continue_asked = headers
        .get(header::EXPECT)
        .is_some_and(|v| super::is_continue(v.as_bytes()));
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| super::content_length(v.as_bytes()));
    let left: Left = Arc::default();
    let slot = Arc::clone(&left);
    let request = request.map(|body| {
        Body::new(Watched {
            inner: Some(body),
            left: slot,
        })
    });
    let mut response = next.run(request).await;
    let rest = left.lock().take();
    match after_answer(rest.is_some(), continue_asked, declared, DRAIN_MAX_BYTES) {
        AfterAnswer::Keep => {}
        AfterAnswer::Close => say_close(&mut response),
        AfterAnswer::CloseAndDrain => {
            say_close(&mut response);
            if let Some(body) = rest {
                tokio::spawn(drain(body, DRAIN_MAX_BYTES, DRAIN_MAX_TIME));
            }
        }
    }
    response
}

/// Mark `response` as the connection's last.
fn say_close(response: &mut Response) {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
}

/// `router` with [`watch`] around every route, the fallback included.
pub(crate) fn close_after_early_answers(router: axum::Router) -> axum::Router {
    router.layer(axum::middleware::from_fn(watch))
}

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;
