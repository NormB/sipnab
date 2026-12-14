// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Bootstrap planning must be a pure, unit-testable Cli+Config → RunPlan
//! mapping (WS2c): given these arguments and this config, the plan is X —
//! no process exits buried in main(), no CLI-only coverage.
#![cfg(feature = "native")]

use sipnab::app::bootstrap::{self, RunMode};
use sipnab::capture::CaptureSource;
use sipnab::cli::Cli;
use sipnab::config::Config;

/// The error a test returns: any error, boxed, so `?` works on I/O,
/// parse and JSON errors alike.
type TestError = Box<dyn std::error::Error>;

/// Parses `args` as if passed on a `sipnab` command line (the binary name is
/// prepended automatically).
///
/// # Arguments
/// * `args` — flags and positionals, without the leading program name.
///
/// # Returns
/// The parsed `Cli`; panics via clap on invalid input.
fn cli(args: &[&str]) -> Cli {
    let mut full = vec!["sipnab"];
    full.extend_from_slice(args);
    Cli::parse_from_args(full)
}

/// A real capture, because `plan()` now resolves `-I` before returning.
///
/// It used to accept any string: `-I x.pcap` planned happily against a file
/// that did not exist, and the error surfaced later inside the capture thread.
/// Resolving up front is what lets a directory or a glob become a file list at
/// all, and it means a typo fails before any thread starts.
const FIXTURE: &str = "tests/pcap-samples/sip-rtp-g711.pcap";

/// Source selection precedence: `-I file` beats `-d device` beats the
/// config-file device; with none set the plan defers to auto-detection.
#[test]
fn source_selection_precedence() -> Result<(), TestError> {
    let mut config = Config::default();
    config.capture.device = Some("cfg0".into());

    let p = bootstrap::plan(&cli(&["-I", FIXTURE, "-d", "eth9"]), &config)
        .map_err(|e| format!("{e:?}"))?;
    assert!(
        matches!(p.source, Some(CaptureSource::File { .. })),
        "input file must win"
    );

    let p = bootstrap::plan(&cli(&["-d", "eth9"]), &config).map_err(|e| format!("{e:?}"))?;
    match p.source {
        Some(CaptureSource::Live { ref device }) => assert_eq!(device, "eth9"),
        _ => return Err("CLI device must beat config device".into()),
    }

    let p = bootstrap::plan(&cli(&[]), &config).map_err(|e| format!("{e:?}"))?;
    match p.source {
        Some(CaptureSource::Live { ref device }) => assert_eq!(device, "cfg0"),
        _ => return Err("config device must be used when CLI has none".into()),
    }

    let p = bootstrap::plan(&cli(&[]), &Config::default()).map_err(|e| format!("{e:?}"))?;
    assert!(
        p.source.is_none(),
        "no source anywhere ⇒ defer to auto-detect at launch"
    );
    Ok(())
}

/// Portrange resolution: CLI wins, then config, then the default; an
/// invalid range is a plan error with the argument-error exit code (2).
#[test]
fn portrange_resolution_and_error() -> Result<(), TestError> {
    let mut config = Config::default();
    config.capture.portrange = Some("6000-6001".into());

    let p = bootstrap::plan(&cli(&["--portrange", "7000-7010", "-N"]), &config)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(p.portrange, (7000, 7010));

    // Explicitly passing the DEFAULT range must still beat the config —
    // clap can't distinguish "defaulted" from "explicitly set to the
    // default" with a String field, so the flag is an Option now.
    let p = bootstrap::plan(&cli(&["--portrange", "5060-5061", "-N"]), &config)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        p.portrange,
        (5060, 5061),
        "an explicit --portrange equal to the default must override config"
    );

    let p = bootstrap::plan(&cli(&["-N"]), &config).map_err(|e| format!("{e:?}"))?;
    assert_eq!(p.portrange, (6000, 6001), "config fallback");

    let p = bootstrap::plan(&cli(&["-N"]), &Config::default()).map_err(|e| format!("{e:?}"))?;
    assert_eq!(p.portrange, (5060, 5061), "built-in default");

    let err = match bootstrap::plan(&cli(&["--portrange", "9-1", "-N"]), &Config::default()) {
        Err(e) => e,
        Ok(_) => return Err("inverted range must fail".into()),
    };
    assert_eq!(err.exit_code, 2);
    assert!(err.message.contains("--portrange"), "got: {}", err.message);
    Ok(())
}

/// The BPF filter is auto-generated from the portrange for live captures
/// only, and never overrides an explicit filter.
///
/// The generated expression is encapsulation-aware — it is compared against
/// `bootstrap::auto_capture_filter` (the signaling of `auto_bpf_filter` plus
/// the media arm), whose own tests pin it to exact frame counts
/// through libpcap. Here the question is only which runs get one.
#[test]
fn bpf_autogeneration_rules() -> Result<(), TestError> {
    /// The BPF filter `args` plans to, with the plan itself dropped here.
    ///
    /// Extracted so each case's `Cli` and `RunPlan` live in THIS frame and are
    /// gone before the next case runs. Written inline, the seven cases held
    /// seven of each at once — a debug build gives every lexical binding its
    /// own stack slot and never reuses them — and the accumulation put the test
    /// over the 2 MiB libtest thread stack, on top of what clap's generated
    /// `augment_args` already needs for ~250 flags. Measured: the inline form
    /// aborted with `has overflowed its stack` at the default size and passed
    /// at `RUST_MIN_STACK=2129920`. Keep new cases going through here.
    fn bpf_for(args: &[&str]) -> Result<Option<String>, TestError> {
        Ok(bootstrap::plan(&cli(args), &Config::default())
            .map_err(|e| format!("plan: {e:?}"))?
            .capture_config
            .bpf_filter)
    }

    let f = bpf_for(&["-d", "eth0"])?;
    assert_eq!(
        f.as_deref(),
        Some(bootstrap::auto_capture_filter(5060, 5061, &[], true).as_str()),
        "live capture with no explicit filter gets the auto-generated BPF, media included"
    );
    assert_eq!(
        bpf_for(&["-d", "eth0", "--no-rtp"])?.as_deref(),
        Some(bootstrap::auto_bpf_filter(5060, 5061, &[]).as_str()),
        "--no-rtp keeps the generated filter signaling-only"
    );
    assert!(
        f.as_deref()
            .is_some_and(|f| f.starts_with("portrange 5060-5061 or ")),
        "the untagged portrange must still lead the expression"
    );

    assert_eq!(
        bpf_for(&["-d", "eth0", "--portrange", "5080-5080"])?.as_deref(),
        Some(bootstrap::auto_capture_filter(5080, 5080, &[], true).as_str()),
        "degenerate range uses the single-port form"
    );

    // Opt-in UDP tunnel coverage reaches the generated filter, and only when
    // asked for: it captures whole ports, so it can never be a default.
    assert_eq!(
        bpf_for(&["-d", "eth0", "--capture-tunnels"])?.as_deref(),
        Some(
            bootstrap::auto_capture_filter(5060, 5061, bootstrap::TUNNEL_PORTS_DEFAULT, true)
                .as_str()
        ),
        "--capture-tunnels adds the tunnel ports"
    );

    assert_eq!(
        bpf_for(&["-d", "eth0", "--capture-tunnels=8472"])?.as_deref(),
        Some(bootstrap::auto_capture_filter(5060, 5061, &[8472], true).as_str()),
        "a custom tunnel port list is honored verbatim"
    );

    // Positional trailing args are the explicit BPF filter (tcpdump-style).
    assert_eq!(
        bpf_for(&["-d", "eth0", "udp"])?.as_deref(),
        Some("udp"),
        "an explicit filter is never overridden"
    );

    assert!(
        bpf_for(&["-I", FIXTURE])?.is_none(),
        "offline input gets no auto BPF"
    );
    Ok(())
}

/// Mode precedence: `--cores N` with an offline input takes the multi-core
/// file path even when the TUI would otherwise run; `--no-tui` forces batch.
#[test]
fn run_mode_precedence() -> Result<(), TestError> {
    let p = bootstrap::plan(&cli(&["--cores", "4", "-I", FIXTURE]), &Config::default())
        .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(p.mode, RunMode::CoresFile));

    let p = bootstrap::plan(&cli(&["-I", FIXTURE, "-N"]), &Config::default())
        .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(p.mode, RunMode::Batch));

    #[cfg(feature = "tui")]
    {
        let p = bootstrap::plan(&cli(&["-I", FIXTURE]), &Config::default())
            .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(p.mode, RunMode::Tui), "default is the TUI");
    }

    // --cores 1 is the ordinary single-threaded path, not CoresFile.
    let p = bootstrap::plan(
        &cli(&["--cores", "1", "-I", FIXTURE, "-N"]),
        &Config::default(),
    )
    .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(p.mode, RunMode::Batch));
    Ok(())
}

/// MCP forces batch mode (it owns stdio, so the TUI must not start).
#[cfg(feature = "mcp")]
#[test]
fn mcp_forces_batch_mode() -> Result<(), TestError> {
    let p = bootstrap::plan(&cli(&["--mcp", "-I", FIXTURE]), &Config::default())
        .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(p.mode, RunMode::Batch));
    Ok(())
}

/// `--call-report` forces batch mode, because it is only ever read there.
///
/// `Cli::validate` waives the `-N` requirement for `--call-report` and its
/// doc comment states the flag "implies non-interactive output" — but the
/// run-mode selector never consulted `call_report`, so the documented
/// invocation started the TUI instead. `cli.output_args.call_report` is read in exactly
/// one place (`app::batch`), so in TUI mode the flag was silently ignored:
/// `sipnab -I capture.pcap --call-report <id> --markdown > report.md`
/// wrote 122 bytes of alt-screen and mouse-tracking escapes where the docs
/// promised a Markdown report, and exited 0. Measured against the real
/// binary: 6911 bytes with `-N`, 122 without.
///
/// Six published invocations used the no-`-N` form, so this was the
/// documented spelling, not a corner case.
#[test]
fn call_report_forces_batch_mode() -> Result<(), TestError> {
    let p = bootstrap::plan(
        &cli(&["-I", FIXTURE, "--call-report", "abc123@host"]),
        &Config::default(),
    )
    .map_err(|e| format!("{e:?}"))?;
    assert!(
        matches!(p.mode, RunMode::Batch),
        "--call-report must select batch; it is read nowhere else, so the TUI \
         silently discards it and emits terminal escapes to stdout"
    );

    // Still batch with the format flag the docs pair it with, and still batch
    // when -N is given explicitly (the two must not disagree).
    for args in [
        &["-I", FIXTURE, "--call-report", "abc123@host", "--markdown"][..],
        &["-I", FIXTURE, "--call-report", "abc123@host", "-N"][..],
    ] {
        let p = bootstrap::plan(&cli(args), &Config::default()).map_err(|e| format!("{e:?}"))?;
        assert!(matches!(p.mode, RunMode::Batch), "{args:?} must be batch");
    }

    // The TUI is still the default when --call-report is absent, so this does
    // not turn every offline run into batch.
    #[cfg(feature = "tui")]
    {
        let p = bootstrap::plan(&cli(&["-I", FIXTURE]), &Config::default())
            .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(p.mode, RunMode::Tui));
    }
    Ok(())
}

/// Autostop and split parsing feed the capture policy; errors are exit-2
/// plan errors carrying the flag name.
#[test]
fn policy_autostop_and_split() -> Result<(), TestError> {
    let p = bootstrap::plan(
        &cli(&["-N", "--autostop", "duration:30", "-I", FIXTURE]),
        &Config::default(),
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        p.policy.autostop_duration,
        Some(std::time::Duration::from_secs(30))
    );
    assert_eq!(p.policy.autostop_filesize_bytes, None);

    let err = match bootstrap::plan(
        &cli(&["-N", "--autostop", "bogus:1", "-I", FIXTURE]),
        &Config::default(),
    ) {
        Err(e) => e,
        Ok(_) => return Err("unknown autostop key must fail".into()),
    };
    assert_eq!(err.exit_code, 2);
    assert!(err.message.contains("--autostop"), "got: {}", err.message);
    Ok(())
}

/// `--split-keep` reaches the capture policy, and reaches it as `None` unless
/// the operator asked for it.
///
/// The bound DELETES capture files, so the absent case is the one worth
/// pinning: a plan that defaulted it to any number would silently turn every
/// split capture into a ring buffer. Zero arrives as `None` too — it names the
/// file being written among the things it would remove, so it turns the bound
/// off rather than emptying the directory.
#[test]
fn split_keep_reaches_the_capture_policy_only_when_asked_for() -> Result<(), TestError> {
    let p = bootstrap::plan(
        &cli(&[
            "-N",
            "--split",
            "filesize:1",
            "--split-keep",
            "3",
            "-I",
            FIXTURE,
        ]),
        &Config::default(),
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(p.policy.split_keep, Some(3));

    let p = bootstrap::plan(
        &cli(&["-N", "--split", "filesize:1", "-I", FIXTURE]),
        &Config::default(),
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        p.policy.split_keep, None,
        "no --split-keep must mean no deletion"
    );

    let p = bootstrap::plan(
        &cli(&[
            "-N",
            "--split",
            "filesize:1",
            "--split-keep",
            "0",
            "-I",
            FIXTURE,
        ]),
        &Config::default(),
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        p.policy.split_keep, None,
        "--split-keep 0 turns the bound off"
    );
    Ok(())
}

/// SPLIT-KEEP-WITHOUT-SPLIT: the plan for `args` (`-N -I FIXTURE` added) and
/// its refusal, failing when it was accepted.
fn split_keep_plan_refusal(args: &[&str]) -> Result<bootstrap::PlanError, TestError> {
    let mut all = vec!["-N", "-I", FIXTURE];
    all.extend_from_slice(args);
    match bootstrap::plan(&cli(&all), &Config::default()) {
        Err(e) => Ok(e),
        Ok(_) => Err(format!("{args:?} was accepted").into()),
    }
}

/// SPLIT-KEEP-WITHOUT-SPLIT: the `split_keep` the plan resolves for `args`.
fn split_keep_plan(args: &[&str]) -> Result<Option<u32>, TestError> {
    let mut all = vec!["-N", "-I", FIXTURE];
    all.extend_from_slice(args);
    let p = bootstrap::plan(&cli(&all), &Config::default()).map_err(|e| e.message)?;
    Ok(p.policy.split_keep)
}

#[test]
fn split_keep_plan_success_with_a_size_split() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["--split", "filesize:1", "--split-keep", "2"])?,
        Some(2),
        "the ring buffer it is for"
    );
    Ok(())
}

#[test]
fn split_keep_plan_success_with_a_time_split() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["--split", "duration:5", "--split-keep", "3"])?,
        Some(3),
        "a time split rotates too"
    );
    Ok(())
}

#[test]
fn split_keep_plan_success_zero_alone_is_off() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["--split-keep", "0"])?,
        None,
        "0 already means off, with or without --split"
    );
    Ok(())
}

#[test]
fn split_keep_plan_success_neither_flag() -> Result<(), TestError> {
    assert_eq!(split_keep_plan(&[])?, None, "no ring buffer asked for");
    Ok(())
}

#[test]
fn split_keep_plan_success_with_output_and_split() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("o.pcap");
    let out = out.to_str().ok_or("path is not UTF-8")?;
    assert_eq!(
        split_keep_plan(&["-O", out, "--split", "filesize:1", "--split-keep", "1"])?,
        Some(1),
        "the documented use"
    );
    Ok(())
}

#[test]
fn split_keep_plan_success_with_autostop_and_split() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&[
            "--split",
            "filesize:1",
            "--split-keep",
            "4",
            "--autostop",
            "filesize:10"
        ])?,
        Some(4),
        "the two flags together, as docs/cli-reference.md shows"
    );
    Ok(())
}

#[test]
fn split_keep_plan_failure_alone_is_refused() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--split-keep", "2"])?;
    assert_eq!(e.exit_code, 2, "a usage error: {}", e.message);
    Ok(())
}

#[test]
fn split_keep_plan_failure_names_split() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--split-keep", "2"])?;
    assert!(
        e.message.contains("--split"),
        "names --split: {}",
        e.message
    );
    assert!(
        e.message.contains("--split-keep 2"),
        "names what was given: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_failure_with_output_is_refused() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("o.pcap");
    let out = out.to_str().ok_or("path is not UTF-8")?;
    let e = split_keep_plan_refusal(&["-O", out, "--split-keep", "3"])?;
    assert_eq!(e.exit_code, 2, "-O alone does not rotate: {}", e.message);
    Ok(())
}

#[test]
fn split_keep_plan_failure_with_autostop_is_refused() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--autostop", "filesize:10", "--split-keep", "3"])?;
    assert!(
        e.message.starts_with("--split-keep 3 "),
        "autostop does not rotate: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_failure_with_count_is_refused() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["-n", "5", "--split-keep", "1"])?;
    assert_eq!(e.exit_code, 2, "--count does not rotate: {}", e.message);
    Ok(())
}

#[test]
fn split_keep_plan_failure_with_duration_is_refused() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--duration", "5s", "--split-keep", "1"])?;
    assert_eq!(e.exit_code, 2, "--duration does not rotate: {}", e.message);
    Ok(())
}

#[test]
fn split_keep_plan_edge_a_bad_split_is_reported_first() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--split", "bogus", "--split-keep", "2"])?;
    assert!(
        !e.message.starts_with("--split-keep"),
        "a malformed --split is the error to fix first: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_edge_the_largest_value_alone_is_refused() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--split-keep", "4294967295"])?;
    assert!(
        e.message.contains("4294967295"),
        "u32::MAX in full: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_edge_one_alone_is_refused() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--split-keep", "1"])?;
    assert_eq!(e.exit_code, 2, "the smallest bound: {}", e.message);
    Ok(())
}

#[test]
fn split_keep_plan_edge_the_flag_order_does_not_matter() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["--split-keep", "2", "--split", "filesize:1"])?,
        Some(2),
        "--split after --split-keep"
    );
    Ok(())
}

#[test]
fn split_keep_plan_success_with_pcapng_output_and_split() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("o.pcapng");
    let out = out.to_str().ok_or("path is not UTF-8")?;
    assert_eq!(
        split_keep_plan(&[
            "-O",
            out,
            "--pcapng",
            "--split",
            "filesize:50",
            "--split-keep",
            "4"
        ])?,
        Some(4),
        "the documented pcapng ring buffer"
    );
    Ok(())
}

#[test]
fn split_keep_plan_success_with_split_and_count() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["-n", "10", "--split", "filesize:1", "--split-keep", "1"])?,
        Some(1),
        "--count beside a ring buffer"
    );
    Ok(())
}

#[test]
fn split_keep_plan_success_the_largest_value_with_split() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["--split", "duration:1", "--split-keep", "4294967295"])?,
        Some(u32::MAX),
        "any N with --split"
    );
    Ok(())
}

#[test]
fn split_keep_plan_failure_with_pcapng_output_is_refused() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("o.pcapng");
    let out = out.to_str().ok_or("path is not UTF-8")?;
    let e = split_keep_plan_refusal(&["-O", out, "--pcapng", "--split-keep", "4"])?;
    assert_eq!(
        e.exit_code, 2,
        "pcapng does not rotate either: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_failure_with_min_free_disk_is_refused() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--min-free-disk", "1G", "--split-keep", "2"])?;
    assert!(
        e.message.starts_with("--split-keep 2 "),
        "a disk floor does not rotate: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_failure_says_how_to_turn_it_off() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--split-keep", "5"])?;
    assert!(
        e.message.contains("drop --split-keep"),
        "the other way out: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_failure_names_a_time_split() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--split-keep", "5"])?;
    assert!(
        e.message.contains("--split duration:N"),
        "both kinds of rotation are named: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_edge_a_padded_zero_alone_is_off() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["--split-keep", "00"])?,
        None,
        "00 is 0, which is off"
    );
    Ok(())
}

#[test]
fn split_keep_plan_edge_zero_with_split_is_off() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["--split", "filesize:1", "--split-keep", "0"])?,
        None,
        "0 is off with --split too"
    );
    Ok(())
}

#[test]
fn split_keep_plan_edge_a_bad_filter_is_reported_first() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--filter", "(((", "--split-keep", "2"])?;
    assert!(
        e.message.contains("--filter") && !e.message.starts_with("--split-keep"),
        "the capture filter is checked before the split flags: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_edge_a_bad_autostop_is_reported_first() -> Result<(), TestError> {
    let e = split_keep_plan_refusal(&["--autostop", "bogus:1", "--split-keep", "2"])?;
    assert!(
        e.message.contains("--autostop"),
        "a malformed --autostop is read first: {}",
        e.message
    );
    Ok(())
}

#[test]
fn split_keep_plan_edge_one_with_split_keeps_one() -> Result<(), TestError> {
    assert_eq!(
        split_keep_plan(&["--split", "filesize:1", "--split-keep", "1"])?,
        Some(1),
        "the smallest bound with --split"
    );
    Ok(())
}

/// The hook-command queue depth reaches the engine the plan builds, and
/// decides how many slow hooks may be in flight before events are dropped.
///
/// `--exec-rate-limit` is not the ceiling a slow hook meets. A hook taking
/// longer than a second still holds its slot when the next second's budget
/// arrives, so on a busy trunk the live-child cap is what events actually hit,
/// and that cap used to be a compiled-in 100 with no way to say otherwise.
/// Every run below leaves the rate limit at its default, so the only thing
/// separating an event that ran from one that was dropped is the depth.
#[test]
fn the_exec_queue_depth_reaches_the_engine_the_plan_builds() -> Result<(), TestError> {
    /// A minimal dialog to fire hooks with.
    fn dialog() -> Result<sipnab::sip::dialog::SipDialog, TestError> {
        use std::net::{IpAddr, Ipv4Addr};
        let localhost = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let ts = chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("timestamp")?;
        let raw: &[u8] = b"INVITE sip:bob@example.com SIP/2.0\r\n\
             From: <sip:alice@example.com>;tag=t1\r\n\
             To: <sip:bob@example.com>\r\n\
             Call-ID: queue-depth@example.com\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Length: 0\r\n\r\n";
        let msg = sipnab::sip::parse_sip(
            raw,
            ts,
            localhost,
            localhost,
            5060,
            5060,
            sipnab::capture::parse::TransportProto::Udp,
        )?;
        Ok(sipnab::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?)
    }

    /// Fire four slow hooks through a plan built from `args` plus `config`,
    /// and report `(spawned, dropped)`.
    fn fire_four(args: &[&str], config: &Config) -> Result<(u64, u64), TestError> {
        // Each hook only has to outlive the four fires. Dropping the plan
        // waits for running hooks (up to HOOK_TEARDOWN_GRACE, 30 s), so a
        // longer sleep would only lengthen the test.
        let mut full = vec!["-N", "-I", FIXTURE, "--on-dialog-exec", "sleep 1"];
        full.extend_from_slice(args);
        let mut plan = bootstrap::plan(&cli(&full), config).map_err(|e| format!("{e:?}"))?;
        let d = dialog()?;
        for _ in 0..4 {
            plan.event_exec.fire_dialog_event(&d);
        }
        let counts = plan.event_exec.outcomes();
        Ok((counts.spawned, counts.queue_full))
    }

    let mut narrowed = Config::default();
    narrowed.limits.exec_queue_depth = Some(2);
    assert_eq!(
        fire_four(&[], &narrowed)?,
        (2, 2),
        "[limits] exec_queue_depth = 2 must reach the engine the plan builds"
    );

    assert_eq!(
        fire_four(&["--exec-queue-depth", "8"], &narrowed)?,
        (4, 0),
        "--exec-queue-depth must beat the config key"
    );

    assert_eq!(
        fire_four(&[], &Config::default())?,
        (4, 0),
        "the shipped depth must still admit four hooks, or the runs above \
         prove nothing about the depth"
    );
    Ok(())
}

/// A dialog hook of the plan's engine starts without sipnab's environment,
/// and `--exec-pass-env` and `[security] exec_pass_env` each pass a variable
/// by name. `CARGO_MANIFEST_DIR` stands in for a secret: cargo and nextest set
/// it on every test process, and no hook keeps it unasked.
#[test]
fn exec_pass_env_reaches_the_hooks_the_plan_builds() -> Result<(), TestError> {
    const PASSED: &str = "CARGO_MANIFEST_DIR";
    std::env::var_os(PASSED).ok_or("the test runner sets CARGO_MANIFEST_DIR")?;

    /// The names of the variables a dialog hook of a plan built from `args`
    /// plus `config` saw.
    fn hook_sees(args: &[&str], config: &Config) -> Result<Vec<String>, TestError> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("env");
        let hook = format!("env > '{}'", out.display());
        let mut full = vec!["-N", "-I", FIXTURE, "--on-dialog-exec", hook.as_str()];
        full.extend_from_slice(args);
        let mut plan = bootstrap::plan(&cli(&full), config).map_err(|e| format!("{e:?}"))?;
        let raw: &[u8] = b"INVITE sip:bob@example.com SIP/2.0\r\n\
             From: <sip:alice@example.com>;tag=t1\r\n\
             To: <sip:bob@example.com>\r\n\
             Call-ID: pass-env@example.com\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Length: 0\r\n\r\n";
        let localhost = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let ts = chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("timestamp")?;
        let msg = sipnab::sip::parse_sip(
            raw,
            ts,
            localhost,
            localhost,
            5060,
            5060,
            sipnab::capture::parse::TransportProto::Udp,
        )?;
        let dialog = sipnab::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?;
        plan.event_exec.fire_dialog_event(&dialog);
        // Dropping the plan waits for the hook to finish.
        drop(plan);
        Ok(std::fs::read_to_string(&out)?
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k.to_string()))
            .collect())
    }

    let unasked = hook_sees(&[], &Config::default())?;
    assert!(
        unasked.iter().any(|k| k == "SIPNAB_CALL_ID"),
        "the hook must still get the event: {unasked:?}"
    );
    assert!(
        !unasked.iter().any(|k| k == PASSED),
        "a variable nobody named must not reach a hook: {unasked:?}"
    );

    let flagged = hook_sees(&["--exec-pass-env", PASSED], &Config::default())?;
    assert!(
        flagged.iter().any(|k| k == PASSED),
        "--exec-pass-env must pass the variable: {flagged:?}"
    );

    let mut config = Config::default();
    config.security.exec_pass_env = Some(vec![PASSED.to_string()]);
    let keyed = hook_sees(&[], &config)?;
    assert!(
        keyed.iter().any(|k| k == PASSED),
        "[security] exec_pass_env must pass the variable: {keyed:?}"
    );
    Ok(())
}

/// An engine map with no `--rtpengine-control` is refused before anything
/// runs, with the exit code of where the rows came from: 2 for a flag, 1 for
/// `[relay] engines`.
#[test]
fn plan_refuses_an_engine_rule_it_cannot_use() -> Result<(), TestError> {
    let err = bootstrap::plan(
        &cli(&[
            "-N",
            "--rtpengine-engine",
            "203.0.113.5 30000-39999 192.0.2.5:2223",
        ]),
        &Config::default(),
    )
    .err()
    .ok_or("an engine row without --rtpengine-control is refused")?;
    assert_eq!(
        err.exit_code, 2,
        "plan refuses an engine rule it cannot use"
    );
    assert!(
        err.message.contains("--rtpengine-control"),
        "{}",
        err.message
    );

    let mut config = Config::default();
    config.relay.engines = vec![
        "203.0.113.5 30000-40000 192.0.2.5:2223".to_string(),
        "203.0.113.5 40000-49999 192.0.2.6:2223".to_string(),
    ];
    let err = bootstrap::plan(
        &cli(&["-N", "--rtpengine-control", "192.0.2.1:2223"]),
        &config,
    )
    .err()
    .ok_or("overlapping [relay] engines rows are refused")?;
    assert_eq!(
        err.exit_code, 1,
        "plan refuses an engine rule it cannot use"
    );
    assert!(err.message.contains("overlap"), "{}", err.message);
    Ok(())
}
