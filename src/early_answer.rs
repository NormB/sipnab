// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! An HTTP/1.1 answer given before the request body is read ends the
//! connection, says so, and ends it cleanly.
//!
//! Every sipnab HTTP listener can answer before it reads a body: a missing
//! token, a foreign `Host`, a method the route does not take, a body over
//! the limit. A client such as Python's `requests` writes the whole body,
//! reads the answer, and keeps the connection for its next request unless
//! the answer says `Connection: close`. If the server then closes the
//! connection with the body unread, the kernel answers the unread bytes with
//! a reset, no `close_notify` reaches a TLS client, and the client's next
//! request fails (`SSLEOFError`, `RemoteDisconnected`).
//!
//! The REST API (its console included), the fleet center and MCP over HTTP
//! run on hyper through `crate::http_serve`. hyper 1.x writes a server answer's
//! head without `Connection: close` unless the service set that header
//! (`proto/h1/role.rs`, `Server::encode`), and only after the head is
//! written does its dispatcher see that the handler dropped the body: it
//! drains what is already buffered, then gives up on the rest and closes the
//! read side (`proto/h1/conn.rs`, `poll_drain_or_close_read`), which ends the
//! connection the answer said would stay open. [`watch`] fixes that for all
//! of them. The metrics endpoint answers every request on a connection of
//! its own and says `Connection: close`, but it never read a body, so its
//! close was a reset too; [`linger_close`] fixes that.
//!
//! [`after_answer`] is the one rule both apply.

#[cfg(feature = "api")]
mod watch;
#[cfg(feature = "api")]
pub(crate) use watch::close_after_early_answers;

use std::time::Duration;

/// The most bytes of an unread body read and dropped after an early answer.
/// Above the largest body any sipnab listener accepts (the fleet center's
/// 4 MiB batch), so a body refused for its token or its `Host`, whatever
/// route it was sent to, is read to its end.
pub(crate) const DRAIN_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// The longest an unread body is read for after an early answer. A client
/// that sends slower than this loses the connection with the rest unread.
pub(crate) const DRAIN_MAX_TIME: Duration = Duration::from_secs(5);

/// What happens to a connection once its answer is ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AfterAnswer {
    /// The body was read to its end, or there was none: nothing to do.
    Keep,
    /// The answer says `Connection: close`, and the rest of the body is read
    /// and dropped within the bounds, so the close is clean.
    CloseAndDrain,
    /// The answer says `Connection: close`, and the rest of the body is not
    /// read: the client was told to wait before sending it, or it is declared
    /// longer than the bound.
    Close,
}

/// The rule: what follows an answer, from whether body bytes are left unread
/// and what the request's head said about them.
///
/// Pure, so each case is driven by its arguments in tests.
///
/// # Arguments
///
/// * `body_left` — body bytes are left unread when the answer is ready.
/// * `expects_continue` — the request carried `Expect: 100-continue`.
/// * `declared` — its `Content-Length`, when it had one.
/// * `max_bytes` — the most bytes a drain reads.
pub(crate) fn after_answer(
    body_left: bool,
    expects_continue: bool,
    declared: Option<u64>,
    max_bytes: u64,
) -> AfterAnswer {
    if !body_left {
        AfterAnswer::Keep
    } else if expects_continue || declared.is_some_and(|n| n > max_bytes) {
        AfterAnswer::Close
    } else {
        AfterAnswer::CloseAndDrain
    }
}

/// Whether an `Expect` header value asks for `100-continue`.
pub(crate) fn is_continue(value: &[u8]) -> bool {
    value.trim_ascii().eq_ignore_ascii_case(b"100-continue")
}

/// A `Content-Length` header value, when it is one number.
pub(crate) fn content_length(value: &[u8]) -> Option<u64> {
    std::str::from_utf8(value).ok()?.trim().parse().ok()
}

/// How a drain ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Drained {
    /// The body ended, or the peer closed, after this many bytes.
    Ended(u64),
    /// More than the byte bound arrived; reading stopped.
    OverBytes(u64),
    /// The time bound passed first.
    OverTime,
    /// The read failed (the peer reset) after this many bytes.
    Failed(u64),
}

/// End a blocking connection whose answer has been written: say no more is
/// coming (a FIN), then read and drop what the peer still sends until it
/// closes, within `max_bytes` and `max_time`. The peer then reads the whole
/// answer and a clean end, not a reset.
///
/// Over TLS the caller sends `close_notify` first and passes the socket under
/// the session: what follows is the peer's records, dropped unread.
///
/// # Returns
///
/// How the read ended.
///
/// # Side effects
///
/// Shuts down the write half of `sock` and changes its read timeout.
#[cfg(feature = "metrics")]
pub(crate) fn linger_close(
    sock: &mut std::net::TcpStream,
    max_bytes: u64,
    max_time: Duration,
) -> Drained {
    use std::io::Read as _;
    let _ = sock.shutdown(std::net::Shutdown::Write);
    use std::time::Instant;
    let until = Instant::now() + max_time;
    let mut read = 0u64;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Drained::OverTime;
        }
        let _ = sock.set_read_timeout(Some(left));
        match sock.read(&mut buf) {
            Ok(0) => return Drained::Ended(read),
            Ok(n) => {
                read = read.saturating_add(n as u64);
                if read > max_bytes {
                    return Drained::OverBytes(read);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Drained::OverTime;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Drained::Failed(read),
        }
    }
}

#[cfg(test)]
mod rule_tests;
