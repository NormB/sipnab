// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! AUTOSTOP-DURATION-WAITS-FOR-A-PACKET: the headless receive loop stops at
//! `--autostop duration:N` on a link with no traffic.
//!
//! The loop checked its limits only after a packet. On an idle link the
//! receive timed out every 100 ms and the step returned before the check, so
//! the run captured past N until the next packet arrived. The receive
//! timeout is the loop's existing wakeup; the `--autostop` rule now also runs
//! on it.
//!
//! Each test builds the runner from a command line, as `run` does, and drives
//! [`BatchRunner::receive_step`] itself on the test clock: before each pass
//! the clock moves one step, so time passes without a wait. A run that does
//! not stop by itself is ended after [`PASSES`] passes.
//!
//! Every fixture is synthetic: RFC 5737 documentation addresses and
//! `example.com` names.

use super::{BatchProcessing, BatchRunner, ReceiveLoop};
use crate::cli::Cli;
use crate::config::Config;
use std::time::Duration;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// Passes a run is given before the test ends it.
const PASSES: u32 = 40;

/// Bytes of a classic pcap global header.
const PCAP_HEADER: usize = 24;

/// Bytes of a classic pcap record header.
const RECORD_HEADER: usize = 16;

/// One run's settings.
#[derive(Clone)]
struct Case {
    /// `--autostop duration:N`, in seconds.
    duration: Option<u64>,
    /// `--autostop filesize:N`, in MiB. `--autostop` is given once, so a
    /// case sets this or `duration`, not both.
    filesize_mib: Option<u64>,
    /// `--split`, as typed.
    split: Option<&'static str>,
    /// `--duration`, in seconds.
    run_duration: Option<u64>,
    /// `--count`.
    count: Option<u64>,
    /// Write `-O`.
    output: bool,
    /// How far the clock moves before each pass.
    step: Duration,
    /// Packets queued before the run; the link is idle after them.
    packets: Vec<crate::capture::Packet>,
    /// Keep the channel open after the packets (an idle link); false closes
    /// it (the input ended).
    open: bool,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            duration: None,
            filesize_mib: None,
            split: None,
            run_duration: None,
            count: None,
            output: false,
            step: Duration::from_secs(1),
            packets: Vec::new(),
            open: true,
        }
    }
}

/// What one run left.
struct Run {
    /// The pass on which the loop ended by itself; `None` when the test
    /// ended it.
    stopped_at: Option<u32>,
    /// Frames the loop read.
    frames: u64,
    /// What the run logged at INFO and above.
    logs: String,
    /// How often the loop read its clock.
    clock_reads: u32,
    /// The `-O` file, empty when none was written.
    written: Vec<u8>,
}

thread_local! {
    /// How often this thread read [`counted_now`].
    static CLOCK_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The test clock, counting its readers.
fn counted_now() -> std::time::Instant {
    CLOCK_READS.with(|n| n.set(n.get() + 1));
    crate::test_utils::test_clock_now()
}

/// A classic pcap file with no packets, Ethernet link type: the `-I` the
/// plan opens. The packets the run reads come through the channel.
fn empty_pcap(path: &std::path::Path) -> std::io::Result<()> {
    let mut h = Vec::with_capacity(PCAP_HEADER);
    h.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    h.extend_from_slice(&2u16.to_le_bytes());
    h.extend_from_slice(&4u16.to_le_bytes());
    h.extend_from_slice(&0i32.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes());
    h.extend_from_slice(&65_535u32.to_le_bytes());
    h.extend_from_slice(&1u32.to_le_bytes());
    std::fs::write(path, h)
}

/// Run the headless loop as `case` says, on the test clock.
fn run(case: Case) -> Result<Run, TestError> {
    if crate::signals::shutdown_requested() {
        return Err(
            "another test set the process-wide stop flag; this run cannot be judged".into(),
        );
    }
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("in.pcap");
    empty_pcap(&input)?;
    let out = dir.path().join("out.pcap");
    let mut argv: Vec<String> = vec!["sipnab".into(), "-q".into(), "-I".into()];
    argv.push(input.to_string_lossy().into_owned());
    let autostop = match (case.duration, case.filesize_mib) {
        (Some(_), Some(_)) => return Err("--autostop takes one condition".into()),
        (Some(d), None) => Some(format!("duration:{d}")),
        (None, Some(m)) => Some(format!("filesize:{m}")),
        (None, None) => None,
    };
    if let Some(a) = autostop {
        argv.push("--autostop".into());
        argv.push(a);
    }
    if let Some(s) = case.split {
        argv.push("--split".into());
        argv.push(s.into());
    }
    if let Some(d) = case.run_duration {
        argv.push("--duration".into());
        argv.push(d.to_string());
    }
    if let Some(c) = case.count {
        argv.push("--count".into());
        argv.push(c.to_string());
    }
    if case.output {
        argv.push("-O".into());
        argv.push(out.to_string_lossy().into_owned());
    }
    let cli = Cli::parse_from_args(argv);
    let config = Config::default();
    let plan = crate::app::bootstrap::plan(&cli, &config).map_err(|e| e.message)?;
    let (tx, rx) = crate::capture::channel::packet_channel(64);
    for p in case.packets {
        tx.send(p).map_err(|e| format!("queue a packet: {e:?}"))?;
    }
    let tx = case.open.then_some(tx);
    let batch = BatchProcessing {
        matcher: plan.matcher,
        filter_expr: plan.filter_expr,
        vcon_rules: plan.vcon_rules,
        output_opts: plan.output_opts,
        event_exec: plan.event_exec,
        input_files: Vec::new(),
        second_read: None,
        relay: crate::app::bootstrap::RelayControl::default(),
        #[cfg(feature = "tls")]
        keylog_source: None,
    };
    let capture_config = plan.capture_config;
    let mut runner = BatchRunner::new(cli, &config, batch, plan.policy, None, None, rx.meter())
        .map_err(|e| e.message)?;
    crate::test_utils::test_clock_start();
    let mut lp = ReceiveLoop::new(&mut runner);
    lp.now = counted_now;
    CLOCK_READS.with(|n| n.set(0));
    lp.start = crate::test_utils::test_clock_now();
    let mut stopped_at = None;
    let logs = crate::test_utils::capture_logs(tracing::Level::INFO, || {
        for pass in 1..=PASSES {
            crate::test_utils::test_clock_advance(case.step);
            if runner
                .receive_step(&mut lp, &capture_config, &rx)
                .is_break()
            {
                stopped_at = Some(pass);
                break;
            }
        }
    });
    runner.flush_run_output(&mut lp);
    drop(tx);
    let written = if out.exists() {
        std::fs::read(&out)?
    } else {
        Vec::new()
    };
    Ok(Run {
        stopped_at,
        frames: lp.total_count,
        logs,
        clock_reads: CLOCK_READS.with(std::cell::Cell::get),
        written,
    })
}

/// `n` INVITEs, each its own dialog `n@x`.
fn invites(n: usize) -> Result<Vec<crate::capture::Packet>, TestError> {
    (1..=n)
        .map(|i| crate::test_utils::invite_packet(&format!("{i}@x")).map_err(Into::into))
        .collect()
}

/// Whether the run logged a reached `--autostop` duration.
fn said_duration_stop(run: &Run) -> bool {
    run.logs.contains("Autostop: duration limit reached")
}

/// Whether `bytes` holds `needle`.
fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

// ── The clock is read for a limit and for nothing else ─────────────────

#[test]
fn a_run_without_a_time_limit_never_reads_the_clock() -> Result<(), TestError> {
    for filesize_mib in [None, Some(1)] {
        let r = run(Case {
            packets: invites(3)?,
            filesize_mib,
            output: true,
            open: false,
            ..Case::default()
        })?;
        assert_eq!(r.frames, 3, "all packets are read");
        assert_eq!(r.clock_reads, 0, "file size limit {filesize_mib:?}");
    }
    Ok(())
}

// ── Success: an idle link stops at the limit ───────────────────────────

#[test]
fn success_a_duration_limit_stops_an_idle_link() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3),
        ..Case::default()
    })?;
    assert!(
        r.stopped_at.is_some(),
        "an idle link must stop at --autostop duration:3, not run on; logs: {}",
        r.logs
    );
    Ok(())
}

#[test]
fn success_the_stop_comes_on_the_wakeup_that_reaches_the_limit() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3),
        ..Case::default()
    })?;
    assert_eq!(
        r.stopped_at,
        Some(3),
        "three one-second passes reach three seconds"
    );
    Ok(())
}

#[test]
fn success_the_idle_stop_is_logged_once_with_its_limit() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(2),
        ..Case::default()
    })?;
    assert_eq!(
        r.logs
            .matches("Autostop: duration limit reached (2s)")
            .count(),
        1,
        "one stop, one line naming the limit: {}",
        r.logs
    );
    Ok(())
}

#[test]
fn success_the_idle_stop_closes_o_as_a_whole_pcap() -> Result<(), TestError> {
    let packets = invites(1)?;
    let frame = packets[0].caplen;
    let r = run(Case {
        duration: Some(3),
        output: true,
        packets,
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, Some(3), "the idle link stops at 3 s");
    assert_eq!(
        r.written.len(),
        PCAP_HEADER + RECORD_HEADER + frame,
        "-O holds the header and the one packet, flushed and closed"
    );
    assert!(holds(&r.written, "1@x"), "the packet is in -O");
    Ok(())
}

#[test]
fn success_packets_before_the_limit_are_all_read() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(5),
        packets: invites(2)?,
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, Some(5), "the idle wakeup at 5 s stops");
    assert_eq!(r.frames, 2, "both packets before the limit are read");
    Ok(())
}

#[test]
fn success_an_unreached_count_does_not_hold_the_stop() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3),
        count: Some(10),
        ..Case::default()
    })?;
    assert_eq!(
        r.stopped_at,
        Some(3),
        "--count 10 with no packets does not hold the duration stop"
    );
    Ok(())
}

#[test]
fn success_a_split_output_stops_on_an_idle_link() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3),
        split: Some("duration:3600"),
        output: true,
        packets: invites(1)?,
        ..Case::default()
    })?;
    assert_eq!(
        r.stopped_at,
        Some(3),
        "the duration ends the idle split run"
    );
    assert!(said_duration_stop(&r), "logs: {}", r.logs);
    assert!(holds(&r.written, "1@x"), "the packet is in -O");
    Ok(())
}

#[test]
fn success_a_longer_run_duration_does_not_hold_the_stop() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3),
        run_duration: Some(3600),
        ..Case::default()
    })?;
    assert_eq!(
        r.stopped_at,
        Some(3),
        "--duration 3600 is not reached first"
    );
    assert!(said_duration_stop(&r), "logs: {}", r.logs);
    Ok(())
}

// ── Failure: an idle link short of a limit keeps capturing ─────────────

#[test]
fn failure_an_idle_link_short_of_the_limit_keeps_capturing() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3600),
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, None, "an hour's limit is not reached in 40 s");
    Ok(())
}

#[test]
fn failure_a_limit_not_reached_logs_no_stop() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3600),
        ..Case::default()
    })?;
    assert!(
        !r.logs.contains("Autostop"),
        "no stop is logged: {}",
        r.logs
    );
    Ok(())
}

#[test]
fn failure_without_autostop_an_idle_link_keeps_capturing() -> Result<(), TestError> {
    let r = run(Case::default())?;
    assert_eq!(r.stopped_at, None, "no limit, no stop");
    Ok(())
}

#[test]
fn failure_a_filesize_limit_without_o_never_stops() -> Result<(), TestError> {
    let r = run(Case {
        filesize_mib: Some(1),
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, None, "no -O, no size to reach");
    assert!(!r.logs.contains("Autostop"), "logs: {}", r.logs);
    Ok(())
}

#[test]
fn failure_an_unreached_filesize_limit_keeps_capturing() -> Result<(), TestError> {
    let r = run(Case {
        filesize_mib: Some(1),
        output: true,
        packets: invites(1)?,
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, None, "one INVITE is far below 1 MiB");
    Ok(())
}

#[test]
fn failure_an_input_that_ends_first_is_no_autostop() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3),
        open: false,
        ..Case::default()
    })?;
    assert_eq!(
        r.stopped_at,
        Some(2),
        "the end of the input is carried one pass, then the loop leaves"
    );
    assert!(!r.logs.contains("Autostop"), "logs: {}", r.logs);
    Ok(())
}

#[test]
fn failure_run_duration_alone_is_left_to_the_capture_source() -> Result<(), TestError> {
    // `--duration` is enforced by the capture source on its own bounded
    // poll (capture/live.rs), which then ends the input; the idle wakeup
    // checks only `--autostop`.
    let r = run(Case {
        run_duration: Some(2),
        ..Case::default()
    })?;
    assert_eq!(
        r.stopped_at, None,
        "the open channel here stands for a source that has not ended"
    );
    Ok(())
}

#[test]
fn failure_time_that_stands_still_never_stops() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(1),
        step: Duration::ZERO,
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, None, "no time passed, no limit reached");
    Ok(())
}

// ── Edge: where exactly the idle stop lands ─────────────────────────────

#[test]
fn edge_the_limit_is_reached_at_equality() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(1),
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, Some(1), "one second elapsed meets duration:1");
    Ok(())
}

#[test]
fn edge_a_step_past_the_limit_stops_on_the_first_wakeup() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(1),
        step: Duration::from_secs(10),
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, Some(1), "the first wakeup is past the limit");
    Ok(())
}

#[test]
fn edge_a_limit_between_wakeups_stops_on_the_next_one() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(1),
        step: Duration::from_millis(400),
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, Some(3), "0.4, 0.8, 1.2 s: the third wakeup");
    Ok(())
}

#[test]
fn edge_the_last_pass_still_stops() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(u64::from(PASSES)),
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, Some(PASSES), "the 40th pass reaches 40 s");
    Ok(())
}

#[test]
fn edge_one_second_past_the_horizon_is_not_reached() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(u64::from(PASSES) + 1),
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, None, "41 s is not reached in 40 passes");
    Ok(())
}

#[test]
fn edge_a_packet_just_before_the_limit_is_kept() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(3),
        packets: invites(2)?,
        ..Case::default()
    })?;
    assert_eq!(r.frames, 2, "packets at 1 s and 2 s are read");
    assert_eq!(r.stopped_at, Some(3), "the idle wakeup at 3 s stops");
    Ok(())
}

#[test]
fn edge_a_packet_just_after_the_limit_is_not_read() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(2),
        packets: invites(3)?,
        ..Case::default()
    })?;
    assert_eq!(r.frames, 2, "the packet at 2 s stops the run");
    assert_eq!(r.stopped_at, Some(2), "on the second pass");
    Ok(())
}

#[test]
fn edge_an_idle_stop_with_o_and_no_packet_writes_no_file() -> Result<(), TestError> {
    let r = run(Case {
        duration: Some(2),
        output: true,
        ..Case::default()
    })?;
    assert_eq!(r.stopped_at, Some(2), "the idle link stops");
    assert!(
        r.written.is_empty(),
        "-O opens on the first packet; none came"
    );
    Ok(())
}
