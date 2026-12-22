// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Tests of the fleet center's front door.

use super::{
    BodyRefusal, Budgets, CertBinding, MEMBER_WINDOW, Window, binds, network_of, read_body,
};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The networks of IPv4, IPv4-mapped and IPv6 peers.
#[test]
fn success_a_network_is_the_address_for_ipv4_and_the_64_for_ipv6() {
    let v6: IpAddr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd"
        .parse()
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    assert_eq!(
        network_of(v6).to_string(),
        "2001:db8:1:2::",
        "an IPv6 peer is counted by its /64"
    );
    let mapped: IpAddr = "::ffff:192.0.2.7"
        .parse()
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    assert_eq!(
        network_of(mapped).to_string(),
        "192.0.2.7",
        "an IPv4-mapped peer is counted as its IPv4 address"
    );
}

/// A full table forgets the key heard from longest ago and admits a new
/// one; the key it forgot starts over.
#[test]
fn edge_a_full_window_forgets_the_oldest_key_and_admits_a_new_one() {
    let now = Instant::now();
    let mut window = Window::new(1, 2, now);
    assert!(window.check("a", now), "a's first request");
    assert!(window.check("b", now), "b's first request");
    assert!(
        window.check("c", now),
        "a new key is admitted to a full table"
    );
    assert_eq!(window.tracked(), 2, "the table holds at most its capacity");
    assert!(!window.check("c", now), "c's second request in the second");
    assert!(
        window.check("a", now),
        "a was forgotten for c, so it starts over"
    );
}

/// A key past its allowance waits for the next second.
#[test]
fn failure_a_key_past_its_allowance_waits_for_the_next_window() {
    let now = Instant::now();
    let mut window = Window::new(2, 8, now);
    assert!(window.check(1, now), "the first request");
    assert!(window.check(1, now), "the second request");
    assert!(!window.check(1, now), "the third in the same second");
    assert!(
        window.check(1, now + Duration::from_secs(1)),
        "the next second starts over"
    );
}

/// `0` requests a second counts nothing.
#[test]
fn edge_zero_requests_a_second_counts_nothing() {
    let now = Instant::now();
    let mut window = Window::new(0, 2, now);
    assert!(
        (0..100).all(|n| window.check(n, now)),
        "every request passes with the limit off"
    );
    assert_eq!(window.tracked(), 0, "and no key is held");
}

/// A member past its bytes waits for the window's end; another member is
/// not touched; the next window starts over.
#[test]
fn failure_a_member_past_its_bytes_waits_and_others_do_not() {
    let now = Instant::now();
    let mut budgets = Budgets::with(100, 1000, now);
    let window = MEMBER_WINDOW.as_secs();
    assert_eq!(
        budgets.spend("edge-a", 100 * window, 1, now),
        Ok(()),
        "the whole window's bytes in one batch"
    );
    assert!(
        budgets.exhausted("edge-a", now).is_some(),
        "edge-a spent its bytes"
    );
    assert_eq!(
        budgets.spend("edge-a", 1, 1, now + Duration::from_secs(3)),
        Err(window - 3),
        "one byte more waits for the rest of the window"
    );
    assert_eq!(
        budgets.exhausted("edge-b", now),
        None,
        "edge-b has its own budget"
    );
    assert_eq!(
        budgets.spend("edge-a", 1, 1, now + MEMBER_WINDOW),
        Ok(()),
        "the next window starts over"
    );
}

/// A member past its records waits too.
#[test]
fn failure_a_member_past_its_records_waits() {
    let now = Instant::now();
    let mut budgets = Budgets::with(1_000_000, 1, now);
    let window = MEMBER_WINDOW.as_secs();
    assert_eq!(
        budgets.spend("edge-a", 10, window, now),
        Ok(()),
        "the window's records"
    );
    assert!(
        budgets.spend("edge-a", 10, 1, now).is_err(),
        "one record more is refused"
    );
}

/// The first batch of a window is taken even when it is over the budget
/// alone, so a budget never refuses every batch of a member.
#[test]
fn edge_the_first_batch_of_a_window_is_taken_whatever_its_size() {
    let now = Instant::now();
    let mut budgets = Budgets::with(1, 1, now);
    assert_eq!(
        budgets.spend("edge-a", 1 << 20, 1000, now),
        Ok(()),
        "the first batch of the window"
    );
}

/// A body is read whole, up to the bound.
#[tokio::test]
async fn success_a_body_up_to_the_bound_is_read() {
    let read = read_body(
        axum::body::Body::from(vec![b'x'; 10]),
        10,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        read.map(|bytes| bytes.len()),
        Ok(10),
        "exactly the bound is read"
    );
}

/// A body past the bound is refused.
#[tokio::test]
async fn failure_a_body_past_the_bound_is_too_large() {
    let read = read_body(
        axum::body::Body::from(vec![b'x'; 11]),
        10,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(read, Err(BodyRefusal::TooLarge), "one byte past the bound");
}

/// A body that never ends is refused once its time is up.
#[tokio::test]
async fn failure_a_body_that_does_not_arrive_is_too_slow() {
    let read = read_body(axum::body::Body::new(Never), 10, Duration::from_millis(50)).await;
    assert_eq!(read, Err(BodyRefusal::TooSlow), "nothing arrived in time");
}

/// A body that never yields a frame.
struct Never;

impl http_body::Body for Never {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

/// The names each binding reads off a certificate.
#[test]
fn success_each_binding_reads_its_own_name() {
    let client = crate::tls_listener::ClientIdentity {
        subject: "CN=edge-c,O=Example".to_string(),
        dns_names: vec!["Edge-B".to_string()],
        uris: vec!["spiffe://example.org/fleet/edge-a".to_string()],
    };
    let named = |binding| {
        ["edge-a", "edge-b", "edge-c"]
            .into_iter()
            .filter(|id| binds(binding, &client, id))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        named(CertBinding::SanUri),
        ["edge-a"],
        "san-uri reads the URI's last part"
    );
    assert_eq!(
        named(CertBinding::SanDns),
        ["edge-b"],
        "san-dns reads the DNS name without regard to case"
    );
    assert_eq!(
        named(CertBinding::Cn),
        ["edge-c"],
        "cn reads the subject's CN"
    );
}
