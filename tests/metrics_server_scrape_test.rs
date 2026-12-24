// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The standalone `--metrics` server must publish the same wired counters as
//! the REST API's `/metrics`.
//!
//! Both surfaces build their exposition from `PrometheusMetrics`, and both
//! used to start from `Default` — so both published `sipnab_capture_packets_total 0`
//! against a running capture and dropped the labeled families entirely. The
//! REST API side is covered in `metrics_wiring_test.rs`; this drives the
//! standalone server, which has no HTTP framework and a separate collector.
#![cfg(feature = "metrics")]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use sipnab::capture::{Packet, PacketProcessor};
use sipnab::output::prometheus_server::{MetricsAccess, start_metrics_server};
use sipnab::rtp::stream_store::StreamStore;
use sipnab::sip::dialog_store::DialogStore;

/// The error a fallible test returns: any error, boxed, so `?` works on
/// I/O, parse and JSON errors alike.
type TestError = Box<dyn std::error::Error>;

/// The access of `--metrics-plain-http`: no certificate, on loopback.
fn on_loopback() -> MetricsAccess {
    MetricsAccess {
        plain_http: sipnab::plain_http::PlainHttp {
            on_loopback: true,
            on_network: false,
        },
        ..MetricsAccess::default()
    }
}

/// Where every server here is bound: loopback, port 0, so the kernel chooses
/// and the address the server reports back is the one to scrape.
///
/// Never a port picked here and released for the server to bind again: in
/// that gap a parallel test can take it, and the server then fails with
/// "Address already in use" (PORT-RACE-HEP).
const EPHEMERAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

/// Issue one raw HTTP/1.1 request and read the response to EOF.
///
/// # Arguments
/// * `addr` — the metrics server's address.
/// * `raw` — the full request text.
///
/// # Returns
/// The response, status line and headers included.
fn http_request(addr: SocketAddr, raw: &str) -> Result<String, TestError> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("read timeout: {e}"))?;
    stream
        .write_all(raw.as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("read response: {e}"))?;
    Ok(resp)
}

/// Parse one SIP message and fold it into `store`.
///
/// # Arguments
/// * `store` — the dialog store to populate.
/// * `raw` — the message bytes.
fn feed(store: &mut DialogStore, raw: &'static [u8]) -> Result<(), TestError> {
    let data = bytes::Bytes::from_static(raw);
    let msg = sipnab::sip::parser::parse_sip_bytes(
        &data,
        chrono::Utc::now(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        5060,
        5060,
        sipnab::capture::parse::TransportProto::Udp,
    )
    .map_err(|e| format!("fixture message parses: {e}"))?;
    store.process_message(msg);
    Ok(())
}

/// One INVITE answered by a `200 OK` — a dialog with a 2xx response in it.
///
/// # Returns
/// A shared dialog store holding that dialog.
fn answered_call() -> Result<Arc<RwLock<DialogStore>>, TestError> {
    let mut ds = DialogStore::new(100, false);
    feed(
        &mut ds,
        b"INVITE sip:bob@example.com SIP/2.0\r\n\
          Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-x\r\n\
          From: Alice <sip:alice@example.com>;tag=a1\r\n\
          To: Bob <sip:bob@example.com>\r\n\
          Call-ID: metrics-scrape-1@example.com\r\n\
          CSeq: 1 INVITE\r\n\
          Max-Forwards: 70\r\n\
          Contact: <sip:alice@10.0.0.1:5060>\r\n\
          Content-Length: 0\r\n\r\n",
    )?;
    feed(
        &mut ds,
        b"SIP/2.0 200 OK\r\n\
          Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-x\r\n\
          From: Alice <sip:alice@example.com>;tag=a1\r\n\
          To: Bob <sip:bob@example.com>;tag=b1\r\n\
          Call-ID: metrics-scrape-1@example.com\r\n\
          CSeq: 1 INVITE\r\n\
          Contact: <sip:bob@10.0.0.2:5060>\r\n\
          Content-Length: 0\r\n\r\n",
    )?;
    Ok(Arc::new(RwLock::new(ds)))
}

/// The standalone server's scrape carries the live capture counter and the
/// zero-initialized label sets, not the zeros of a `Default` collector.
#[test]
fn standalone_scrape_publishes_wired_counters() -> Result<(), TestError> {
    // Move the process-wide capture counter, exactly as a capture would.
    let mut processor = PacketProcessor::new();
    let packet = Packet::new(chrono::Utc::now(), vec![0x00; 14], 14, 14, None, 1);
    let _ = processor.process(&packet);

    let (addr, _handle) = start_metrics_server(
        EPHEMERAL,
        answered_call()?,
        Arc::new(RwLock::new(StreamStore::new(100))),
        on_loopback(),
        None,
        None,
        sipnab::output::prometheus_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    )
    .map_err(|e| format!("metrics server binds: {e}"))?;

    let resp = http_request(addr, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp:?}");

    let packets = resp
        .lines()
        .find_map(|l| l.strip_prefix("sipnab_capture_packets_total "))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .ok_or("scrape must expose sipnab_capture_packets_total")?;
    assert!(
        packets > 0,
        "the standalone collector must read the live capture counter, got {packets}"
    );

    assert!(
        resp.contains(r#"sipnab_responses_total{code="2xx"} 1"#),
        "the answered call's 200 must be counted by class; body was:\n{resp}"
    );
    for class in ["1xx", "3xx", "4xx", "5xx", "6xx"] {
        assert!(
            resp.contains(&format!(r#"sipnab_responses_total{{code="{class}"}} 0"#)),
            "class {class} must be present at zero rather than absent"
        );
    }
    for kind in ["one_way_audio", "nat_mismatch", "no_media"] {
        assert!(
            resp.contains(&format!(r#"sipnab_diagnosis_total{{type="{kind}"}}"#)),
            "diagnosis type {kind} must be present even at zero"
        );
    }
    Ok(())
}

/// The undecodable-frame series must be readable HERE, on the standalone
/// server, and not only on the REST API's `/metrics`.
///
/// This is the claim that has to be proved rather than assumed. This repo
/// already carries series that exist on one scrape surface and not the other
/// — `sipnab_rtp_streams_total{status}` is `--api` only, so a panel built on
/// it against `--metrics` stays permanently blank — and the docs page for
/// this feature states "both". A test that read the formatter instead of the
/// socket could not tell those apart.
///
/// The counter is process-global, so this asserts only that the series is
/// PRESENT and that the fraction is emitted even when nothing failed: another
/// test in this binary moves the same counter, and pinning an exact total
/// here would make the two order-dependent.
#[test]
fn standalone_scrape_publishes_the_undecodable_series() -> Result<(), TestError> {
    // A link type with no decoder, driven through the real swallow site.
    let mut processor = PacketProcessor::new();
    let packet = Packet::new(chrono::Utc::now(), vec![0x00; 64], 64, 64, None, 147);
    let _ = processor.process(&packet);

    let (addr, _handle) = start_metrics_server(
        EPHEMERAL,
        answered_call()?,
        Arc::new(RwLock::new(StreamStore::new(100))),
        on_loopback(),
        None,
        None,
        sipnab::output::prometheus_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    )
    .map_err(|e| format!("metrics server binds: {e}"))?;

    let resp = http_request(addr, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp:?}");

    let frames = resp
        .lines()
        .find_map(|l| {
            l.strip_prefix(
                r#"sipnab_capture_undecodable_frames_total{reason="unsupported_link_type_147"} "#,
            )
        })
        .and_then(|v| v.trim().parse::<u64>().ok())
        .ok_or("the standalone scrape must carry the per-reason series, with its DLT number")?;
    assert!(
        frames >= 1,
        "the reason series must count the frame this test fed, got {frames}"
    );

    assert!(
        resp.lines()
            .any(|l| l.starts_with("sipnab_capture_undecoded_fraction ")),
        "the fraction gauge must be on this surface too; body was:\n{resp}"
    );
    Ok(())
}

/// A name given to `--metrics-allowed-host` on the command line is served,
/// and a name nobody listed is refused with `403`; the flag without
/// `--metrics` is a usage error, not a silently ignored name.
#[test]
fn a_metrics_allowed_host_from_the_command_line_is_served_and_another_is_refused()
-> Result<(), TestError> {
    use sipnab::cli::Cli;
    assert!(
        Cli::try_parse_from_args(["sipnab", "--metrics-allowed-host", "prom.example"]).is_err(),
        "--metrics-allowed-host without --metrics must be refused"
    );
    let cli = Cli::try_parse_from_args([
        "sipnab",
        "--metrics",
        "127.0.0.1:0",
        "--metrics-plain-http",
        "--metrics-allowed-host",
        "prom.example",
    ])?;
    let (addr, _handle) = start_metrics_server(
        EPHEMERAL,
        answered_call()?,
        Arc::new(RwLock::new(StreamStore::new(100))),
        MetricsAccess {
            basic_auth: None,
            allowed_hosts: cli.listener_args.metrics_allowed_host.clone(),
            ..on_loopback()
        },
        None,
        None,
        sipnab::output::prometheus_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    )
    .map_err(|e| format!("metrics server binds: {e}"))?;

    let allowed = http_request(addr, "GET /metrics HTTP/1.1\r\nHost: prom.example\r\n\r\n")?;
    assert!(
        allowed.starts_with("HTTP/1.1 200 OK"),
        "the listed name must be served: {allowed:?}"
    );
    let refused = http_request(
        addr,
        "GET /metrics HTTP/1.1\r\nHost: rebind.example\r\n\r\n",
    )?;
    assert!(
        refused.starts_with("HTTP/1.1 403"),
        "an unlisted name must be refused: {refused:?}"
    );
    Ok(())
}
