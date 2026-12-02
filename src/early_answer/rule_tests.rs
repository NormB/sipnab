// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The early-answer rule, the head values it reads, and the blocking
//! lingering close the metrics endpoint uses. The listeners themselves are
//! driven over sockets, plain and TLS, in tests/http_early_answer_test.rs.

use super::{AfterAnswer, DRAIN_MAX_BYTES, after_answer, content_length, is_continue};

// ── The rule ─────────────────────────────────────────────────────────────

#[test]
fn nothing_left_keeps_the_connection() {
    assert_eq!(
        after_answer(false, false, Some(10), 100),
        AfterAnswer::Keep,
        "a read body"
    );
}

#[test]
fn nothing_left_keeps_it_whatever_the_head_said() {
    assert_eq!(
        after_answer(false, true, Some(1_000), 100),
        AfterAnswer::Keep,
        "the head does not matter once the body is read"
    );
}

#[test]
fn a_left_body_within_the_bound_is_drained() {
    assert_eq!(
        after_answer(true, false, Some(100 * 1024), DRAIN_MAX_BYTES),
        AfterAnswer::CloseAndDrain,
        "a 100 KiB body is read to its end"
    );
}

#[test]
fn a_left_body_exactly_at_the_bound_is_drained() {
    assert_eq!(
        after_answer(true, false, Some(100), 100),
        AfterAnswer::CloseAndDrain,
        "the bound is inclusive"
    );
}

#[test]
fn a_left_body_one_past_the_bound_is_not_read() {
    assert_eq!(
        after_answer(true, false, Some(101), 100),
        AfterAnswer::Close,
        "one byte over the bound"
    );
}

#[test]
fn a_chunked_left_body_is_drained() {
    assert_eq!(
        after_answer(true, false, None, 100),
        AfterAnswer::CloseAndDrain,
        "no declared length: the drain's own bound applies"
    );
}

#[test]
fn a_body_the_client_waits_to_send_is_not_read() {
    assert_eq!(
        after_answer(true, true, Some(10), 100),
        AfterAnswer::Close,
        "Expect: 100-continue"
    );
}

#[test]
fn a_waited_chunked_body_is_not_read() {
    assert_eq!(
        after_answer(true, true, None, 100),
        AfterAnswer::Close,
        "Expect: 100-continue without a length"
    );
}

#[cfg(feature = "api")]
#[test]
fn the_bound_covers_every_listeners_body_limit() {
    let largest = crate::app::fleet_center::MAX_INGEST_BYTES as u64;
    assert!(
        DRAIN_MAX_BYTES > largest,
        "a body at the fleet center's limit must be drained, not cut"
    );
}

// ── Reading the head ─────────────────────────────────────────────────────

#[test]
fn continue_is_read_in_any_case() {
    assert!(
        is_continue(b"100-Continue"),
        "the token is case-insensitive"
    );
    assert!(is_continue(b" 100-continue "), "surrounding spaces");
}

#[test]
fn another_expectation_is_not_continue() {
    assert!(!is_continue(b"something-else"), "only 100-continue");
    assert!(!is_continue(b""), "an empty value");
}

#[test]
fn a_declared_length_is_read() {
    assert_eq!(content_length(b" 1024 "), Some(1024), "trimmed and parsed");
    assert_eq!(content_length(b"0"), Some(0), "zero");
}

#[test]
fn a_length_that_is_not_one_number_is_none() {
    assert_eq!(content_length(b"12, 12"), None, "a list is not one number");
    assert_eq!(content_length(b"-1"), None, "negative");
    assert_eq!(content_length(b"\xff"), None, "not text");
}

// ── The lingering close ──────────────────────────────────────────────────

#[cfg(feature = "metrics")]
mod linger {
    use super::super::{Drained, linger_close};
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    type TestError = Box<dyn std::error::Error>;

    /// A connected pair over loopback: (the server's end, the client's end).
    /// The listener is dropped only after both ends exist.
    fn pair() -> Result<(TcpStream, TcpStream), TestError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        Ok((server, client))
    }

    #[test]
    fn a_linger_reads_what_the_client_still_sends_until_it_closes() -> Result<(), TestError> {
        let (mut server, mut client) = pair()?;
        client.write_all(&[7u8; 40_000])?;
        drop(client);
        let drained = linger_close(&mut server, 1024 * 1024, Duration::from_secs(10));
        assert_eq!(drained, Drained::Ended(40_000), "every byte is read");
        Ok(())
    }

    #[test]
    fn a_linger_sends_a_clean_end_first() -> Result<(), TestError> {
        let (mut server, mut client) = pair()?;
        server.write_all(b"answer")?;
        client.write_all(b"unread body")?;
        // Bounded, so a server that never ends its side fails the test.
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let read = client.read_to_end(&mut got);
            (read.map_err(|e| e.kind()), got)
        });
        let drained = linger_close(&mut server, 1024, Duration::from_secs(10));
        let (read, got) = reader.join().map_err(|_| "the reader panicked")?;
        assert_eq!(read, Ok(6), "the client reads the answer, then a clean end");
        assert_eq!(got, b"answer", "the whole answer");
        assert_eq!(
            drained,
            Drained::Ended(11),
            "the body is read, then the end"
        );
        Ok(())
    }

    #[test]
    fn a_linger_stops_past_its_byte_bound() -> Result<(), TestError> {
        let (mut server, mut client) = pair()?;
        client.write_all(&[1u8; 5000])?;
        drop(client);
        let drained = linger_close(&mut server, 4096, Duration::from_secs(10));
        assert!(
            matches!(drained, Drained::OverBytes(n) if n > 4096),
            "stops once past 4096: {drained:?}"
        );
        Ok(())
    }

    #[test]
    fn a_linger_at_its_byte_bound_ends() -> Result<(), TestError> {
        let (mut server, mut client) = pair()?;
        client.write_all(&[1u8; 4096])?;
        drop(client);
        let drained = linger_close(&mut server, 4096, Duration::from_secs(10));
        assert_eq!(drained, Drained::Ended(4096), "the bound is inclusive");
        Ok(())
    }

    #[test]
    fn a_linger_stops_at_its_time_bound() -> Result<(), TestError> {
        let (mut server, client) = pair()?;
        let drained = linger_close(&mut server, 1024, Duration::from_millis(200));
        assert_eq!(drained, Drained::OverTime, "a client that keeps it open");
        drop(client);
        Ok(())
    }

    #[test]
    fn a_linger_with_no_time_reads_nothing() -> Result<(), TestError> {
        let (mut server, _client) = pair()?;
        let drained = linger_close(&mut server, 1024, Duration::ZERO);
        assert_eq!(drained, Drained::OverTime, "no time, no read");
        Ok(())
    }

    #[test]
    fn a_linger_reports_a_reset() -> Result<(), TestError> {
        let (mut server, client) = pair()?;
        let client = socket2::Socket::from(client);
        client.set_linger(Some(Duration::ZERO))?;
        client.send(b"abc")?;
        drop(client);
        let drained = linger_close(&mut server, 1024, Duration::from_secs(10));
        assert!(
            matches!(drained, Drained::Failed(_)),
            "a reset ends the read: {drained:?}"
        );
        Ok(())
    }

    #[test]
    fn a_linger_of_a_closed_client_ends_at_once() -> Result<(), TestError> {
        let (mut server, client) = pair()?;
        drop(client);
        let drained = linger_close(&mut server, 1024, Duration::from_secs(10));
        assert_eq!(drained, Drained::Ended(0), "nothing left to read");
        Ok(())
    }
}
