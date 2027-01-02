// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! No series that `/metrics` publishes as a counter or a histogram falls
//! during a run.
//!
//! Prometheus reads any fall of a counter as a restart of the process and adds
//! the whole new value, so `rate()` over a counter that follows the number of
//! calls in memory reports traffic that never was. The counters have to hold
//! when a call changes state, when a stream's quality changes, and above all
//! when the oldest calls and streams leave memory at their limits.
#![cfg(feature = "native")]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use sipnab::capture::ParsedPacket;
use sipnab::capture::parse::{InputOrigin, TransportProto};
use sipnab::event_counts::{Look, count_ended};
use sipnab::output::prometheus::{PrometheusMetrics, format_metrics, populate_from_stores};
use sipnab::rtp::parser::RtpHeader;
use sipnab::rtp::stream_store::StreamStore;
use sipnab::sip::dialog_store::DialogStore;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// The caller's address.
const CALLER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
/// The called party's address.
const CALLEE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

/// Calls and streams as a capture fills them, with a scrape after each event.
struct Run {
    /// The dialogs, with room for four.
    dialogs: DialogStore,
    /// The streams, with room for four.
    streams: StreamStore,
    /// The capture's clock.
    now: DateTime<Utc>,
    /// The last scrape: every counter and histogram series and its value.
    last: BTreeMap<String, f64>,
    /// Every fall seen so far, as text.
    falls: Vec<String>,
}

impl Run {
    /// An empty run.
    fn new() -> Result<Self, TestError> {
        Ok(Self {
            dialogs: DialogStore::new(4, true),
            streams: StreamStore::new(4),
            now: Utc
                .with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
                .single()
                .ok_or("a valid time")?,
            last: BTreeMap::new(),
            falls: Vec::new(),
        })
    }

    /// Scrape, and note each counter or histogram series that fell or left.
    fn scrape(&mut self, after: &str) {
        let mut metrics = PrometheusMetrics::default();
        populate_from_stores(&mut metrics, &self.dialogs, &self.streams);
        let now = counted_series(&format_metrics(&metrics));
        for (series, was) in &self.last {
            let is = now.get(series).copied();
            if is.is_none_or(|is| is < *was) {
                self.falls
                    .push(format!("after {after}: {series} went from {was} to {is:?}"));
            }
        }
        self.last = now;
    }

    /// Look for calls and streams that are over, as the sweeps of a run do.
    fn look(&mut self, look: Look) {
        count_ended(&mut self.dialogs, &mut self.streams, look);
        self.scrape("a sweep");
    }

    /// One SIP message of call `n`, a second after the last event.
    fn sip(&mut self, n: u16, start: &str, cseq: &str, sdp_port: u16) -> Result<(), TestError> {
        self.now += TimeDelta::seconds(1);
        let request = !start.starts_with("SIP/2.0");
        let (from, to) = if request {
            (CALLER, CALLEE)
        } else {
            (CALLEE, CALLER)
        };
        let to_tag = if request { "" } else { ";tag=b" };
        let body = if sdp_port == 0 {
            String::new()
        } else {
            format!(
                "v=0\r\no=- 1 1 IN IP4 {from}\r\ns=-\r\nc=IN IP4 {from}\r\nt=0 0\r\n\
                 m=audio {sdp_port} RTP/AVP 0\r\n"
            )
        };
        let raw = format!(
            "{start}\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-{n}-{}\r\n\
             From: <sip:a@example.com>;tag=a\r\nTo: <sip:b@example.com>{to_tag}\r\n\
             Call-ID: call-{n}@example.com\r\nCSeq: {cseq}\r\n\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
            cseq.replace(' ', ""),
            body.len(),
        );
        let msg = sipnab::sip::parser::parse_sip(
            raw.as_bytes(),
            self.now,
            from,
            to,
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("the message parses: {e}"))?;
        if sdp_port != 0 {
            self.streams
                .link_endpoint(from, sdp_port, &format!("call-{n}@example.com"), &[]);
        }
        self.dialogs.process_message(msg);
        self.scrape(start);
        Ok(())
    }

    /// One RTP packet from the caller to the called party, `seq` in stream
    /// `ssrc`, `gap_ms` after the last event.
    fn rtp(&mut self, ssrc: u32, port: u16, seq: u16, gap_ms: i64) {
        self.now += TimeDelta::milliseconds(gap_ms);
        let parsed = ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: self.now,
            src_addr: CALLER,
            dst_addr: CALLEE,
            src_port: port,
            dst_port: port + 1000,
            transport: TransportProto::Udp,
            payload: vec![0u8; 172].into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: InputOrigin::Wire,
            hep: None,
        };
        let header = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: seq,
            timestamp: u32::from(seq) * 160,
            ssrc,
            payload_offset: 12,
        };
        self.streams.process_rtp(&parsed, &header, self.now);
        self.scrape("an RTP packet");
    }

    /// Call `n` from its INVITE to the answer of its BYE, with media one way
    /// that first runs well, then loses packets and arrives unevenly.
    fn call(&mut self, n: u16) -> Result<(), TestError> {
        let port = 20_000 + 2 * n;
        self.sip(n, "INVITE sip:b@example.com SIP/2.0", "1 INVITE", port)?;
        self.sip(n, "SIP/2.0 180 Ringing", "1 INVITE", 0)?;
        self.sip(n, "SIP/2.0 200 OK", "1 INVITE", port + 1000)?;
        self.sip(n, "ACK sip:b@example.com SIP/2.0", "1 ACK", 0)?;
        for seq in 1..=10 {
            self.rtp(u32::from(n) + 1, port, seq, 20);
        }
        for seq in 0..10 {
            self.rtp(u32::from(n) + 1, port, 40 + 7 * seq, 90);
        }
        self.sip(n, "BYE sip:b@example.com SIP/2.0", "2 BYE", 0)?;
        self.sip(n, "SIP/2.0 200 OK", "2 BYE", 0)
    }
}

/// Every series of a family whose type is `counter` or `histogram`, with its
/// value. A histogram's `_sum` is among them: every value these histograms
/// observe is zero or more.
fn counted_series(text: &str) -> BTreeMap<String, f64> {
    let counted: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("# TYPE "))
        .filter_map(|l| l.split_once(' '))
        .filter(|(_, kind)| matches!(*kind, "counter" | "histogram"))
        .map(|(name, _)| name)
        .collect();
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.rsplit_once(' '))
        .filter(|(series, _)| {
            let name = series.split('{').next().unwrap_or(series);
            counted.iter().any(|family| {
                name.strip_prefix(family)
                    .is_some_and(|rest| matches!(rest, "" | "_bucket" | "_count" | "_sum"))
            })
        })
        .filter_map(|(series, value)| Some((series.to_string(), value.parse().ok()?)))
        .collect()
}

/// Twelve calls through a store with room for four, a scrape after every
/// message and packet: no counter and no histogram series ever falls, and at
/// the end each of them has counted every call, not the four in memory.
#[test]
fn no_counter_falls_while_calls_come_change_and_leave_memory() -> Result<(), TestError> {
    let mut run = Run::new()?;
    for n in 0..12 {
        run.call(n)?;
        // A stream no call claims.
        run.rtp(900 + u32::from(n), 40_000 + 2 * n, 1, 20);
        for _ in 0..8 {
            run.look(Look::Sweep);
        }
    }
    run.look(Look::End);
    run.dialogs.clear();
    run.streams.clear();
    run.scrape("the stores were cleared");
    assert!(
        run.falls.is_empty(),
        "{} falls, the first of them:\n{}",
        run.falls.len(),
        run.falls[..run.falls.len().min(25)].join("\n")
    );
    for (series, counted) in [
        ("sipnab_dialogs_total{state=\"completed\"}", 12.0),
        ("sipnab_messages_total{method=\"INVITE\"}", 72.0),
        ("sipnab_responses_total{code=\"1xx\"}", 12.0),
        ("sipnab_responses_total{code=\"2xx\"}", 24.0),
        ("sipnab_rtp_streams_total{status=\"established\"}", 12.0),
        ("sipnab_rtp_streams_total{status=\"orphaned\"}", 12.0),
        ("sipnab_diagnosis_total{type=\"one_way_audio\"}", 12.0),
        ("sipnab_pdd_seconds_count", 12.0),
        ("sipnab_mos_count", 24.0),
        ("sipnab_jitter_ms_count", 24.0),
        ("sipnab_loss_percent_count", 24.0),
    ] {
        assert_eq!(run.last.get(series), Some(&counted), "{series}");
    }
    Ok(())
}

/// A stream pauses for less than half a minute, sends on, and ends: its
/// quality is counted once, as it was at the end.
#[test]
fn a_stream_that_pauses_is_counted_once_and_at_its_end() -> Result<(), TestError> {
    let mut run = Run::new()?;
    run.rtp(1, 20_000, 1, 20);
    for _ in 0..5 {
        run.look(Look::Sweep);
    }
    run.rtp(1, 20_000, 2, 20);
    assert_eq!(run.last.get("sipnab_mos_count"), Some(&0.0), "it runs on");
    // Two packets seen of the ten sent: the stream ends with a loss.
    run.rtp(1, 20_000, 11, 20);
    for _ in 0..20 {
        run.look(Look::Sweep);
    }
    run.look(Look::End);
    assert_eq!(
        run.last.get("sipnab_loss_percent_count"),
        Some(&1.0),
        "one stream that paused is one stream"
    );
    assert!(
        run.last.get("sipnab_loss_percent_sum") > Some(&50.0),
        "the loss at the end is the one counted: {:?}",
        run.last.get("sipnab_loss_percent_sum")
    );
    Ok(())
}
