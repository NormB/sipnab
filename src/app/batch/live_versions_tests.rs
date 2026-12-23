// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What a live run writes of a call after it wrote it once
//! ([`crate::app::vcon_versions`]), driven through the sweep the receive loop
//! runs, on a clock of its own.
//!
//! The calls are synthetic, on documentation addresses and numbers: a caller
//! at 192.0.2.10 that sends PCMU from port 40000, answered by 192.0.2.20.

use super::{CaptureRead, LiveVconTracker, RuleAudio, VconRule, live_rules_sweep};
use crate::capture::ParsedPacket;
use crate::cli::Cli;
use crate::net::TransportProto;
use crate::rtp::stream_store::StreamStore;
use crate::sip::SipMessage;
use crate::sip::dialog_store::DialogStore;
use crate::sip::parser::parse_sip;
use crate::sip::sdp::SdpRead;
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

type TestError = Box<dyn std::error::Error>;

/// The Call-ID of every call here.
const CALL: &str = "1-4242@192.0.2.10";
/// The caller's address.
const CALLER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
/// The callee's address.
const CALLEE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));

/// A live run: its stores, its one rule, and its spool.
struct Run {
    /// The flags, all default.
    cli: Cli,
    /// The rule that writes every call with its audio.
    rules: Vec<VconRule>,
    /// What the sweeps wrote.
    trackers: Vec<LiveVconTracker>,
    /// The calls.
    dialogs: DialogStore,
    /// Their media.
    streams: StreamStore,
    /// When the run began.
    start: DateTime<Utc>,
}

impl Run {
    /// A run that writes every call into `spool`.
    fn new(spool: &Path) -> Result<Self, TestError> {
        Ok(Self {
            cli: Cli::parse_from_args(["sipnab"]),
            rules: vec![super::tests::test_rule(
                "all",
                "method == 'INVITE'",
                spool,
                RuleAudio::Inline,
            )?],
            trackers: vec![LiveVconTracker::default()],
            dialogs: DialogStore::new(16, true),
            streams: StreamStore::new(16),
            start: DateTime::from_timestamp(1_760_000_000, 0).ok_or("a valid time")?,
        })
    }

    /// `ms` milliseconds after the start.
    fn at(&self, ms: i64) -> DateTime<Utc> {
        self.start + TimeDelta::milliseconds(ms)
    }

    /// Take in one message, and its SDP's media, as the live path does.
    fn sip(&mut self, first: &str, cseq: &str, to: &str, ms: i64) -> Result<(), TestError> {
        let sdp = if cseq == "1 INVITE" && !first.contains("404") {
            "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
             m=audio 40000 RTP/AVP 0\r\n"
        } else {
            ""
        };
        let raw = format!(
            "{first}\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-4242-{}\r\n\
             From: <sip:+12025550100@example.com>;tag=caller-1\r\n\
             To: <sip:+12025550101@example.com>{to}\r\nCall-ID: {CALL}\r\nCSeq: {cseq}\r\n\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            cseq.split(' ').next().unwrap_or_default(),
            sdp.len()
        );
        let msg: SipMessage = parse_sip(
            raw.as_bytes(),
            self.at(ms),
            CALLER,
            CALLEE,
            5060,
            5060,
            TransportProto::Udp,
        )?;
        let links = crate::sip::sdp::parse_sdp(sdp.as_bytes())
            .map(|sdp| crate::pipeline::extract_sdp_links(&sdp, CALL))
            .unwrap_or_default();
        let reused = self.dialogs.process_message_of_call(msg, &SdpRead::Unread);
        crate::pipeline::link_sdp(
            &mut self.streams,
            reused.as_deref(),
            &links,
            crate::rtp::stream_store::SdpProvenance::unknown(),
        );
        Ok(())
    }

    /// The call's INVITE and its answer as `to`, at `ms`.
    fn answered(&mut self, to: &str, ms: i64) -> Result<(), TestError> {
        self.sip(
            "INVITE sip:+12025550101@example.com SIP/2.0",
            "1 INVITE",
            "",
            ms,
        )?;
        self.sip("SIP/2.0 200 OK", "1 INVITE", &format!(";tag={to}"), ms + 20)
    }

    /// The BYE of the call answered as `to`, and its answer, at `ms`.
    fn ended(&mut self, to: &str, ms: i64) -> Result<(), TestError> {
        let to = format!(";tag={to}");
        self.sip("BYE sip:+12025550101@example.com SIP/2.0", "2 BYE", &to, ms)?;
        self.sip("SIP/2.0 200 OK", "2 BYE", &to, ms + 3)
    }

    /// `frames` PCMU packets of 20 ms from the caller, from `ms`: the same
    /// recording every time, as a load generator plays it.
    fn media(&mut self, frames: u16, ms: i64) {
        for seq in 0..frames {
            let (packet, header) = super::tests::pcmu_frame(40000, 0xF001, seq);
            let packet = ParsedPacket {
                src_addr: CALLER,
                dst_addr: CALLEE,
                timestamp: self.at(ms + i64::from(seq) * 20),
                ..packet
            };
            self.streams.process_rtp(&packet, &header, packet.timestamp);
        }
    }

    /// One sweep at `ms`, as `sweep_if_due` makes it. Returns how many
    /// containers it wrote.
    fn sweep(&mut self, ms: i64) -> usize {
        let now = self.at(ms);
        let wrote = live_rules_sweep(
            &self.cli,
            &self.rules,
            CaptureRead {
                dialogs: &self.dialogs,
                streams: &self.streams,
                frames_read: 1,
            },
            None,
            &mut self.trackers,
            now,
        );
        for tracker in &mut self.trackers {
            super::release_exported_audio(tracker, &self.dialogs, &mut self.streams, now);
        }
        wrote
    }
}

/// The containers in `spool`, by name.
fn containers(spool: &Path) -> Result<Vec<Value>, TestError> {
    crate::app::vcon_forward::pending(spool)?
        .iter()
        .map(|name| Ok(serde_json::from_slice(&std::fs::read(spool.join(name))?)?))
        .collect()
}

/// The capture-completeness body of a container.
fn completeness(vcon: &Value) -> Result<&Value, TestError> {
    vcon["attachments"]
        .as_array()
        .ok_or("attachments")?
        .iter()
        .find(|a| a["purpose"] == "sipnab-capture-completeness")
        .map(|a| &a["body"])
        .ok_or_else(|| "a completeness attachment".into())
}

/// Media stops after 9.58 s and the call goes on without it: it is written
/// two minutes later. The BYE comes 20 s after that. The second version has
/// the audio of the first and the BYE, and says what it replaces and why.
#[test]
fn a_late_bye_is_written_with_the_audio_of_the_first_version() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let mut run = Run::new(tmp.path())?;
    run.answered("callee-1", 0)?;
    run.media(479, 24);
    assert_eq!(run.sweep(60_000), 0, "still up, media a minute ago");
    assert_eq!(run.sweep(130_000), 1, "idle for two minutes");
    let first = containers(tmp.path())?.pop().ok_or("the first version")?;
    assert!(
        first.get("updated_at").is_none(),
        "a first version has no updated_at"
    );
    assert!(
        completeness(&first)?.get("replaces").is_none(),
        "a first version replaces nothing"
    );
    assert_eq!(run.sweep(135_000), 0, "nothing new");

    run.ended("callee-1", 150_608)?;
    assert_eq!(run.sweep(156_000), 1, "the BYE makes a new version due");
    let versions = containers(tmp.path())?;
    assert_eq!(versions.len(), 1, "under the same name");
    let second = &versions[0];
    for kept in ["uuid", "created_at"] {
        assert_eq!(second[kept], first[kept], "{kept}");
    }
    let recorded = |v: &Value| v["dialog"][0]["duration"].clone();
    assert_eq!(
        recorded(second),
        serde_json::json!(9.58),
        "the second version has all of the audio"
    );
    assert_eq!(
        recorded(second),
        recorded(&first),
        "as much audio as the first"
    );
    assert_eq!(
        completeness(second)?["replaces"]["because"],
        "the call ended",
        "the reason names what changed"
    );
    assert_eq!(
        completeness(second)?["replaces"]["written_at"],
        first["created_at"],
        "it names when the first was written"
    );
    use crate::app::vcon_contents::Contents;
    assert!(
        Contents::of(second).covers(&Contents::of(&first)),
        "the second version holds all of the first"
    );
    assert_eq!(run.sweep(200_000), 0, "and nothing after it");
    Ok(())
}

/// A retransmission after a call was written writes nothing, and once the
/// audio is gone a late message does not write a version without it.
#[test]
fn nothing_is_written_over_a_whole_record() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let mut run = Run::new(tmp.path())?;
    run.answered("callee-1", 0)?;
    run.media(100, 24);
    run.ended("callee-1", 2_100)?;
    assert_eq!(run.sweep(8_000), 1, "the ended call is written");
    let first = containers(tmp.path())?;
    run.ended("callee-1", 9_000)?;
    assert_eq!(run.sweep(15_000), 0, "a retransmission");
    assert!(run.streams.audio_bytes_retained() > 0, "kept so far");
    assert_eq!(run.sweep(50_000), 0, "nothing is due");
    assert_eq!(run.streams.audio_bytes_retained(), 0, "released by now");
    run.sip(
        "INFO sip:+12025550101@example.com SIP/2.0",
        "3 INFO",
        ";tag=callee-1",
        51_000,
    )?;
    assert_eq!(run.sweep(57_000), 0, "a version without the audio");
    assert_eq!(containers(tmp.path())?, first, "the record is as it was");
    let beside: Vec<_> = std::fs::read_dir(tmp.path())?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.to_string_lossy().ends_with(".vcon.json.withheld"))
        .collect();
    assert_eq!(beside.len(), 1, "what is new is beside it");
    let withheld: Value = serde_json::from_slice(&std::fs::read(&beside[0])?)?;
    assert_eq!(withheld["uuid"], first[0]["uuid"], "of the same call");
    let trace = withheld["attachments"][0]["body"].to_string();
    assert!(trace.contains("3 INFO"), "with the late message: {trace}");
    Ok(())
}

/// A call that uses the Call-ID of an ended one again, from the same socket
/// and with the same recording, has a container of its own: its own uuid,
/// times, messages and audio. The first one's stays.
#[test]
fn a_reused_call_id_gets_a_container_of_its_own() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let mut run = Run::new(tmp.path())?;
    run.answered("callee-1", 0)?;
    run.media(400, 24);
    run.ended("callee-1", 10_000)?;
    assert_eq!(run.sweep(16_000), 1, "the first call is written");
    let first = containers(tmp.path())?.pop().ok_or("the first call")?;
    assert_eq!(run.sweep(60_000), 0, "nothing is due after it");

    let later = 3 * 3_600_000;
    run.answered("callee-2", later)?;
    run.media(200, later + 24);
    run.ended("callee-2", later + 6_000)?;
    assert_eq!(run.sweep(later + 12_000), 1, "the later call is written");
    let both = containers(tmp.path())?;
    assert_eq!(both.len(), 2, "neither takes the other's place");
    assert!(both.contains(&first), "the first is as it was");
    let second = both.iter().find(|v| **v != first).ok_or("the second")?;
    assert_ne!(second["uuid"], first["uuid"], "each call has its own uuid");
    assert!(second.get("updated_at").is_none(), "a first version");
    let dialog = &second["dialog"][0];
    assert_eq!(dialog["sip_call_id"], CALL, "the Call-ID on the wire");
    assert_eq!(
        dialog["sip_to_tag"], "callee-2",
        "the later call's own answer"
    );
    assert_eq!(
        dialog["duration"],
        serde_json::json!(4.0),
        "the later call's 200 frames alone"
    );
    let began = DateTime::parse_from_rfc3339(dialog["start"].as_str().ok_or("a start")?)?;
    assert_eq!(began, run.at(later + 24), "dated by its own first packet");
    assert_eq!(
        second["dialog"][0]["parties"],
        serde_json::json!([0]),
        "the caller's channel"
    );
    Ok(())
}

/// A run that starts again numbers a reused Call-ID from the first. Its
/// container does not take the place of one still in the spool.
#[test]
fn a_restarted_run_keeps_the_container_still_in_the_spool() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    for hour in 0..2 {
        let mut run = Run::new(tmp.path())?;
        let start = hour * 3_600_000;
        run.answered("callee-1", start)?;
        run.ended("callee-1", start + 5_000)?;
        assert_eq!(run.sweep(start + 11_000), 1, "each run writes its call");
    }
    let both = containers(tmp.path())?;
    assert_eq!(both.len(), 2, "both containers are in the spool");
    assert_ne!(both[0]["uuid"], both[1]["uuid"], "they are two calls");
    Ok(())
}
