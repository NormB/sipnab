// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Batch-mode paths no other suite drove, end to end through the built binary:
//! the relay asks a file run refuses, the end-of-run capture-quality, LLMNR and
//! ICMP summaries, the key files the decryptors load at startup, the vCon
//! redaction map, `--vcon-digest`, `--wireshark` with nothing to filter,
//! STIR/SHAKEN extraction, the `SIPNAB_PERF_STATS` probe, and the startup
//! refusals and notices around `--cores`, `--sandbox` and `--hep-send`, and
//! the end of a run: its exit status, whole outputs and signals.
//!
//! Every capture is built here, into a temporary directory, from the committed
//! frame builders -- or is one of the committed `tests/fixtures/` captures.
//! Every run gets its own `HOME` and `XDG_CONFIG_HOME`, so no user
//! configuration is read and nothing is written outside the tempdir.

#![cfg(feature = "full")]

#[path = "support/broken_pem.rs"]
mod broken_pem;

#[path = "support/secret_file.rs"]
mod secret_file;

#[path = "support/pcap_build.rs"]
mod pcap_build;

#[path = "support/markdown.rs"]
mod markdown;

use std::path::Path;
use std::process::Command;

use pcap_build::{udp_frame, write_pcap, write_pcapng_with_dsb};

type TestError = Box<dyn std::error::Error>;

/// The committed two-party call every flag-only case reads.
const SIP_CALL: &str = "tests/fixtures/sip_call.pcap";
/// The one dialog in [`SIP_CALL`]. The host part moved to RFC 5737
/// documentation addresses in September 2026, when the fixture was regenerated
/// so that no committed capture carries an address from a private network.
const SIP_CALL_ID: &str = "test-call-1@192.0.2.1";

/// What one finished run left behind.
struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Outcome {
    /// Both streams, for failure messages.
    fn dump(&self) -> String {
        format!("--- stdout\n{}\n--- stderr\n{}", self.stdout, self.stderr)
    }
}

/// Run the binary to completion with a private home and `SIPNAB_LOG=info`.
fn sipnab(args: &[&str]) -> Result<Outcome, TestError> {
    sipnab_env(args, &[])
}

/// As [`sipnab`], with extra environment variables.
fn sipnab_env(args: &[&str], env: &[(&str, &str)]) -> Result<Outcome, TestError> {
    let home = tempfile::tempdir()?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sipnab"));
    cmd.current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env_remove("SIPNAB_CONFIG")
        .env_remove("SIPNAB_PERF_STATS")
        .env("SIPNAB_LOG", "info")
        .env("NO_COLOR", "1");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output()?;
    Ok(Outcome {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// A path as the `&str` the argument list wants.
fn s(p: &Path) -> Result<&str, TestError> {
    Ok(p.to_str().ok_or("utf-8 path")?)
}

/// One SIP message as a wire payload: start line, headers, empty body.
fn sip(start: &str, headers: &[&str]) -> Vec<u8> {
    let mut m = format!("{start}\r\n");
    for h in headers {
        m.push_str(h);
        m.push_str("\r\n");
    }
    m.push_str("Content-Length: 0\r\n\r\n");
    m.into_bytes()
}

/// An INVITE for `call_id` from 192.0.2.10 to 192.0.2.20, with `extra`
/// headers appended.
fn invite(call_id: &str, extra: &[&str]) -> Vec<u8> {
    let call = format!("Call-ID: {call_id}");
    let mut headers = vec![
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-paths",
        "Max-Forwards: 70",
        "From: <sip:alice@example.com>;tag=a1",
        "To: <sip:bob@example.com>",
        call.as_str(),
        "CSeq: 1 INVITE",
        "Contact: <sip:alice@192.0.2.10>",
    ];
    headers.extend_from_slice(extra);
    sip("INVITE sip:bob@example.com SIP/2.0", &headers)
}

// ── Relay asks on a file run ──────────────────────────────────────────────

/// Each relay question a file run can be given, as the flags that ask it.
fn relay_questions() -> [(&'static str, Vec<&'static str>); 5] {
    [
        ("--relay-stats", vec!["--relay-stats"]),
        ("--relay-stats", vec!["--relay-stats-call", SIP_CALL_ID]),
        ("--relay-stats", vec!["--relay-stats-list"]),
        (
            "--relay-stats-interval",
            vec!["--relay-stats-interval", "5"],
        ),
        ("--relay-compare", vec!["--relay-compare", SIP_CALL_ID]),
    ]
}

/// A relay question on a run that names no relay is refused before the
/// capture opens: exit 2, and the reason on stderr with the log off.
///
/// RELAY-STATS-FILE-EXIT-0: the reason was a log line and the run exited 0, so
/// at `SIPNAB_LOG=off` a script got no answer, no reason and a success code.
#[test]
fn a_relay_question_naming_no_relay_exits_2_with_the_reason_on_stderr() -> Result<(), TestError> {
    for (flag, ask) in relay_questions() {
        let mut args = vec!["-N", "-I", SIP_CALL];
        args.extend(ask.iter().copied());
        let run = sipnab_env(&args, &[("SIPNAB_LOG", "off")])?;
        assert_eq!(run.code, Some(2), "{ask:?}: {}", run.dump());
        let verb = if flag == "--relay-stats-interval" {
            "poll"
        } else {
            "ask"
        };
        let needle = format!("{flag} needs a relay to {verb}");
        assert!(
            run.stderr.contains(&needle),
            "{ask:?}: {needle}\n{}",
            run.dump()
        );
        assert!(
            !run.stdout.contains(SIP_CALL_ID),
            "{ask:?}: a refused run analyzes nothing\n{}",
            run.dump()
        );
    }
    Ok(())
}

/// With a relay named, a relay question on a file run is refused before the
/// capture opens -- exit 2, the reason on stderr with the log off -- and
/// nothing reaches the address named, which this test owns and watches.
#[test]
fn a_relay_question_on_a_file_run_exits_2_and_nothing_is_sent() -> Result<(), TestError> {
    let watch = std::net::UdpSocket::bind("127.0.0.1:0")?;
    watch.set_nonblocking(true)?;
    let relay = watch.local_addr()?.to_string();
    for (flag, ask) in relay_questions() {
        let mut args = vec!["-N", "-I", SIP_CALL, "--rtpengine-control", relay.as_str()];
        args.extend(ask.iter().copied());
        let run = sipnab_env(&args, &[("SIPNAB_LOG", "off")])?;
        assert_eq!(run.code, Some(2), "{ask:?}: {}", run.dump());
        let verb = if flag == "--relay-stats-interval" {
            "poll"
        } else {
            "ask"
        };
        let needle = format!("{flag} will not {verb} a relay on a run that reads a file");
        assert!(
            run.stderr.contains(&needle),
            "{ask:?}: {needle}\n{}",
            run.dump()
        );
    }
    let mut buf = [0u8; 64];
    assert!(
        watch.recv_from(&mut buf).is_err(),
        "a file run must not transmit to the relay it names"
    );
    Ok(())
}

/// A relay named with no question asked is not a refusal: the file run
/// analyzes its capture and exits 0, with nothing on stderr at
/// `SIPNAB_LOG=off`.
#[test]
fn a_relay_named_with_no_question_still_reads_the_file() -> Result<(), TestError> {
    let run = sipnab_env(
        &[
            "-N",
            "-I",
            SIP_CALL,
            "--rtpengine-control",
            "127.0.0.1:9",
            "--json-dialogs",
        ],
        &[("SIPNAB_LOG", "off")],
    )?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stdout.contains(SIP_CALL_ID),
        "the run analyzed the file\n{}",
        run.dump()
    );
    assert_eq!(run.stderr, "", "nothing to say on stderr\n{}", run.dump());
    Ok(())
}

/// Several questions on one file run are refused once, for the first: one
/// reason, one exit 2, before anything is read.
#[test]
fn several_relay_questions_on_a_file_run_are_refused_once() -> Result<(), TestError> {
    let run = sipnab_env(
        &[
            "-N",
            "-I",
            SIP_CALL,
            "--rtpengine-control",
            "127.0.0.1:9",
            "--relay-stats",
            "--relay-compare",
            SIP_CALL_ID,
        ],
        &[("SIPNAB_LOG", "off")],
    )?;
    assert_eq!(run.code, Some(2), "{}", run.dump());
    assert_eq!(
        run.stderr.lines().count(),
        1,
        "one refusal line, for the first question\n{}",
        run.dump()
    );
    assert!(
        run.stderr.contains("--relay-stats will not ask"),
        "{}",
        run.dump()
    );
    Ok(())
}

/// The text of `sipnab --help` under `flag`, up to the empty line before the
/// next flag. clap indents the line between a flag's summary and its long
/// text, so only a line with nothing on it ends the text.
fn help_paragraph(help: &str, flag: &str) -> Option<String> {
    let mut lines = help.lines();
    lines.find(|line| {
        let head = line.trim_start();
        head == flag || head.starts_with(&format!("{flag} "))
    })?;
    let mut text = String::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        text.push_str(line.trim());
        text.push('\n');
    }
    Some(text)
}

/// The row of `flag` in a Markdown table whose first cell is `` `flag` ``.
fn reference_row<'a>(page: &'a str, flag: &str) -> Option<&'a str> {
    let head = format!("| `{flag}` |");
    page.lines().find(|line| line.starts_with(&head))
}

/// What `sipnab --help` and docs/cli-reference.md say a relay question on a
/// file run does is what the run does: `--relay-stats` names the exit code
/// the run returns and says the reason is on stderr, and every other relay
/// question says it passes the same gate.
///
/// Found by the documentation audit of #891: the help and the reference
/// still said a file-backed run "prints why it will not ask rather than
/// asking", the text from before RELAY-STATS-FILE-EXIT-0, which reads as a
/// run that goes on and exits 0. The exit code here comes from a run, so a
/// change of the code fails this test until both texts change with it.
#[test]
fn the_help_and_the_reference_say_how_a_relay_question_on_a_file_run_ends() -> Result<(), TestError>
{
    let run = sipnab_env(
        &[
            "-N",
            "-I",
            SIP_CALL,
            "--rtpengine-control",
            "127.0.0.1:9",
            "--relay-stats",
        ],
        &[("SIPNAB_LOG", "off")],
    )?;
    let code = run.code.ok_or("the refused run exits with a code")?;
    let help = sipnab(&["--help"])?;
    assert_eq!(help.code, Some(0), "--help succeeds\n{}", help.dump());
    let page = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/cli-reference.md"),
    )?;
    let exits = format!("exits {code}");
    let gate = "Same live-source gate as `--relay-stats`";
    let flags = [
        "--relay-stats",
        "--relay-stats-call",
        "--relay-stats-list",
        "--relay-stats-interval",
        "--relay-compare",
    ];
    for flag in flags {
        let said = help_paragraph(&help.stdout, flag)
            .ok_or_else(|| format!("sipnab --help has a paragraph for {flag}"))?
            .replace('\n', " ");
        let row = reference_row(&page, flag)
            .ok_or_else(|| format!("docs/cli-reference.md has a row for {flag}"))?;
        for (place, text) in [
            ("sipnab --help", said.as_str()),
            ("docs/cli-reference.md", row),
        ] {
            if flag == "--relay-stats" {
                assert!(
                    text.contains(&exits) && text.contains("stderr"),
                    "{place} for {flag} says a file-backed run {exits} with the reason on \
                     stderr, as the run does: {text}"
                );
                assert!(
                    !text.contains("rather than asking"),
                    "{place} for {flag} no longer says the run goes on: {text}"
                );
            } else {
                assert!(
                    text.contains(gate),
                    "{place} for {flag} says it passes the gate of --relay-stats: {text}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn the_help_and_reference_readers_find_the_text_of_one_flag() {
    let help = "      --a\n          One line.\n          \n          More text.\n\n      --a-b <X>\n          Other.\n\n      --c\n          Last.\n";
    assert_eq!(
        help_paragraph(help, "--a").as_deref(),
        Some("One line.\n\nMore text.\n"),
        "the text is the summary and the long text after it, not the next flag"
    );
    assert_eq!(
        help_paragraph(help, "--a-b").as_deref(),
        Some("Other.\n"),
        "a flag that is a prefix of another, and one with a value, are found by the whole name"
    );
    assert_eq!(
        help_paragraph(help, "--c").as_deref(),
        Some("Last.\n"),
        "a summary alone ends at the end of the help"
    );
    assert_eq!(
        help_paragraph(help, "--d"),
        None,
        "an absent flag has no text"
    );
    let page = "| `--a` | x |\n| `--a-b` | y |\n";
    assert_eq!(
        reference_row(page, "--a"),
        Some("| `--a` | x |"),
        "the row of --a"
    );
    assert_eq!(
        reference_row(page, "--b"),
        None,
        "an absent flag has no row"
    );
}

// ── Why a file run exits 1 ────────────────────────────────────────────────

/// A copy of `tests/fixtures/sip_call.pcap` cut `short` bytes before its end,
/// written into `dir` as `name`.
fn cut_copy(dir: &Path, name: &str, short: usize) -> Result<std::path::PathBuf, TestError> {
    let whole = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(SIP_CALL))?;
    let path = dir.join(name);
    std::fs::write(&path, &whole[..whole.len() - short])?;
    Ok(path)
}

/// EXIT-REASON-IN-LOG-ONLY: a capture file cut short exits 1, and with the log
/// off stderr still names the file, why it stopped, and the run's verdict.
#[test]
fn a_file_cut_short_exits_1_with_the_reason_on_stderr_with_the_log_off() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cut = cut_copy(dir.path(), "cut.pcap", 20)?;
    let run = sipnab_env(&["-N", "-I", s(&cut)?], &[("SIPNAB_LOG", "off")])?;
    assert_eq!(run.code, Some(1), "{}", run.dump());
    assert!(
        run.stderr
            .contains(&format!("Stopped reading '{}' early", cut.display())),
        "the file and that it stopped early\n{}",
        run.dump()
    );
    assert!(
        run.stderr
            .contains("1 of 1 capture file(s) was not read to the end"),
        "the run's verdict, in the words of the run record\n{}",
        run.dump()
    );
    Ok(())
}

/// A whole file says nothing on stderr at `SIPNAB_LOG=off` and exits 0: the
/// reason is printed for a run that failed, never for one that did not.
#[test]
fn a_whole_file_exits_0_with_nothing_on_stderr_with_the_log_off() -> Result<(), TestError> {
    let run = sipnab_env(&["-N", "-I", SIP_CALL], &[("SIPNAB_LOG", "off")])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert_eq!(run.stderr, "", "{}", run.dump());
    Ok(())
}

/// The `--cores` reader ends on the same rule: a set whose second file is cut
/// short exits 1 and names that file, and only that file, on stderr.
#[test]
fn a_cut_member_of_a_cores_set_is_named_on_stderr_with_the_log_off() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let whole = cut_copy(dir.path(), "a-whole.pcap", 0)?;
    let cut = cut_copy(dir.path(), "b-cut.pcap", 20)?;
    let run = sipnab_env(
        &[
            "-N",
            "--cores",
            "2",
            "--report",
            "-I",
            s(&whole)?,
            "-I",
            s(&cut)?,
        ],
        &[("SIPNAB_LOG", "off")],
    )?;
    assert_eq!(run.code, Some(1), "{}", run.dump());
    assert!(
        run.stderr
            .contains(&format!("Stopped reading '{}' early", cut.display())),
        "{}",
        run.dump()
    );
    assert!(
        !run.stderr.contains("a-whole.pcap"),
        "a whole file is not named\n{}",
        run.dump()
    );
    assert!(
        run.stderr
            .contains("1 of 2 capture file(s) was not read to the end"),
        "{}",
        run.dump()
    );
    Ok(())
}

// ── End-of-run summaries ──────────────────────────────────────────────────

/// Write a classic Ethernet pcap whose records carry explicit timestamps and
/// captured lengths: `(frame, ts_sec, ts_usec, captured)`.
fn write_raw_pcap(path: &Path, records: &[(Vec<u8>, u32, u32, usize)]) -> Result<(), TestError> {
    let mut b: Vec<u8> = Vec::new();
    b.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes());
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&0i32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&65535u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    for (frame, sec, usec, captured) in records {
        let incl = (*captured).min(frame.len());
        b.extend_from_slice(&sec.to_le_bytes());
        b.extend_from_slice(&usec.to_le_bytes());
        b.extend_from_slice(&(incl as u32).to_le_bytes());
        b.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        b.extend_from_slice(&frame[..incl]);
    }
    std::fs::write(path, b)?;
    Ok(())
}

/// A record whose microseconds field is out of range is stamped with the wall
/// clock, and the capture-quality summary says so: every timing figure drawn
/// from that capture is unreliable, even though every frame decoded. The same
/// on every reader: the default one, which maps the file, and `--cores`.
#[test]
fn a_misdated_record_is_named_in_the_capture_quality_summary() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("quality.pcap");
    let frame = udp_frame(
        [192, 0, 2, 10],
        [192, 0, 2, 20],
        5060,
        5060,
        &invite("quality@192.0.2.10", &[]),
    );
    write_raw_pcap(
        &pcap,
        &[
            (frame.clone(), 1_700_000_000, 0, usize::MAX),
            // 1.5 million microseconds is not a time of day.
            (frame, 1_700_000_001, 1_500_000, usize::MAX),
        ],
    )?;
    for extra in [&[][..], &["--cores", "2", "--report"][..]] {
        let mut args = vec!["-N", "-I", s(&pcap)?];
        args.extend_from_slice(extra);
        let run = sipnab(&args)?;
        assert_eq!(run.code, Some(0), "{extra:?}\n{}", run.dump());
        assert!(
            run.stderr.contains(
                "capture quality: 1 packet(s) had a corrupt capture timestamp and were stamped \
                 with the wall clock"
            ),
            "{extra:?}\n{}",
            run.dump()
        );
    }
    Ok(())
}

/// One LLMNR message: a query for `name` from its sender, or a response
/// claiming `name` for `owner`.
fn llmnr(id: u16, name: &str, answer: Option<[u8; 4]>) -> Result<Vec<u8>, TestError> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&(if answer.is_some() { 0x8000u16 } else { 0 }).to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes()); // one question
    m.extend_from_slice(&u16::from(answer.is_some()).to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.push(u8::try_from(name.len())?);
    m.extend_from_slice(name.as_bytes());
    m.push(0);
    m.extend_from_slice(&1u16.to_be_bytes()); // A
    m.extend_from_slice(&1u16.to_be_bytes()); // IN
    if let Some(addr) = answer {
        m.extend_from_slice(&[0xC0, 0x0C]); // the question's name
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&30u32.to_be_bytes());
        m.extend_from_slice(&4u16.to_be_bytes());
        m.extend_from_slice(&addr);
    }
    Ok(m)
}

/// LLMNR on the segment is summarized as a host roster: who answered for
/// which name, which lookups nothing answered, what each host looked up, and
/// -- past eight -- how many more there were rather than a silent cut.
#[test]
fn llmnr_on_the_segment_is_summarized_as_a_capped_host_roster() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("llmnr.pcap");
    let group = [224, 0, 0, 252];
    let mut frames = Vec::new();
    // One host looks up ten names, and one of them is answered below.
    for n in 0..10u16 {
        frames.push(udp_frame(
            [10, 9, 0, 99],
            group,
            51_000 + n,
            5355,
            &llmnr(100 + n, &format!("printer{n}"), None)?,
        ));
    }
    // Ten more hosts each look up a name nothing answers.
    for h in 0..10u8 {
        frames.push(udp_frame(
            [10, 9, 0, 10 + h],
            group,
            50_000 + u16::from(h),
            5355,
            &llmnr(u16::from(h), &format!("share{h}"), None)?,
        ));
    }
    frames.push(udp_frame(
        [10, 9, 0, 200],
        [10, 9, 0, 99],
        5355,
        51_000,
        &llmnr(100, "printer0", Some([10, 9, 0, 200]))?,
    ));
    write_pcap(&pcap, &frames)?;

    let run = sipnab(&["-N", "-I", s(&pcap)?])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    let err = &run.stderr;
    assert!(
        err.contains("LLMNR: 21 packet(s) from 12 host(s)"),
        "{}",
        run.dump()
    );
    assert!(
        err.contains("LLMNR: hostname(s) claimed on this segment: printer0."),
        "{}",
        run.dump()
    );
    assert!(
        err.contains("LLMNR: name(s) queried that nothing answered for:")
            && err.contains(", and 11 more."),
        "nineteen unanswered names, eight shown:\n{}",
        run.dump()
    );
    assert!(
        err.contains("LLMNR:   10.9.0.99 looked up printer0, printer1")
            && err.contains("printer7, and 2 more"),
        "{}",
        run.dump()
    );
    assert!(
        err.contains("LLMNR:   ... and 4 more host(s)."),
        "twelve hosts were seen, eight are listed:\n{}",
        run.dump()
    );
    Ok(())
}

/// An Ethernet/IPv4 ICMP port-unreachable from a router, quoting a UDP
/// datagram 192.0.2.10:5060 -> 192.0.2.20:5060 carrying `quoted_sip`.
fn icmp_quoting_sip(quoted_sip: &[u8]) -> Vec<u8> {
    let udp_len = (8 + quoted_sip.len()) as u16;
    let mut quoted = vec![0x45, 0x00];
    quoted.extend_from_slice(&(20 + udp_len).to_be_bytes());
    quoted.extend_from_slice(&[0x00, 0x07, 0x40, 0x00, 64, 17, 0x00, 0x00]);
    quoted.extend_from_slice(&[192, 0, 2, 10]);
    quoted.extend_from_slice(&[192, 0, 2, 20]);
    quoted.extend_from_slice(&5060u16.to_be_bytes());
    quoted.extend_from_slice(&5060u16.to_be_bytes());
    quoted.extend_from_slice(&udp_len.to_be_bytes());
    quoted.extend_from_slice(&[0x00, 0x00]);
    quoted.extend_from_slice(quoted_sip);

    let mut icmp = vec![3u8, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(&quoted);
    let total = (20 + icmp.len()) as u16;
    let mut pkt = vec![
        0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 3, 0x08, 0x00, 0x45, 0x00,
    ];
    pkt.extend_from_slice(&total.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x09, 0x00, 0x00, 64, 1, 0x00, 0x00]);
    pkt.extend_from_slice(&[198, 51, 100, 1]);
    pkt.extend_from_slice(&[192, 0, 2, 10]);
    pkt.extend_from_slice(&icmp);
    pkt
}

/// An ICMP error quoting a SIP request names the endpoint that did not answer,
/// and a quote cut before its Call-ID is counted as evidence against no call
/// rather than dropped.
#[test]
fn icmp_errors_quoting_sip_name_the_unreachable_endpoint() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("icmp.pcap");
    let full = invite("icmp@192.0.2.10", &[]);
    write_pcap(
        &pcap,
        &[
            udp_frame([192, 0, 2, 10], [192, 0, 2, 20], 5060, 5060, &full),
            icmp_quoting_sip(&full),
            // RFC 1812 lets a router quote only what fits; this one stopped
            // after the request line, before any Call-ID.
            icmp_quoting_sip(b"INVITE sip:bob@example.com SIP/2.0\r\n"),
        ],
    )?;
    let run = sipnab(&["-N", "-I", s(&pcap)?])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains(
            "ICMP: 2 error(s) quoting a SIP request, naming 1 unreachable endpoint(s). \
             Busiest: 192.0.2.20:5060 (2,"
        ),
        "{}",
        run.dump()
    );
    assert!(
        run.stderr
            .contains("ICMP: 1 error(s) quoted too little to name a Call-ID"),
        "{}",
        run.dump()
    );
    Ok(())
}

// ── Key files loaded at startup ───────────────────────────────────────────

/// An `--srtp-keys` file that cannot be read refuses the run with exit 1 and
/// names the file, rather than analyzing encrypted media as noise.
#[test]
fn an_unreadable_srtp_key_file_refuses_the_run() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("absent.keys");
    let run = sipnab(&["-N", "-I", SIP_CALL, "--srtp-keys", s(&missing)?])?;
    assert_eq!(run.code, Some(1), "{}", run.dump());
    assert!(
        run.stderr
            .contains(&format!("Failed to load --srtp-keys {}", missing.display())),
        "{}",
        run.dump()
    );
    Ok(())
}

/// Each key file a run decrypts with is refused when every user of the host
/// can read it, before a packet is read: exit 1, naming the flag, the
/// exposure and the mode, and never the key. The same file at 0640 loads.
#[cfg(unix)]
#[test]
fn a_key_file_every_user_can_read_refuses_the_run() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let srtp = format!("ssrc=4660 key={}\n", "A".repeat(40));
    let keylog = keylog_line('f');
    let rsa = std::fs::read_to_string("tests/fixtures/tls_rsa/key.pem")?;
    for (flag, body) in [
        ("--srtp-keys", srtp.as_str()),
        ("--dtls-keylog", keylog.as_str()),
        ("--keylog", keylog.as_str()),
        ("--tls-key", rsa.as_str()),
    ] {
        let path = dir.path().join(flag.trim_start_matches('-'));
        std::fs::write(&path, body)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let run = sipnab(&["-N", "-I", SIP_CALL, flag, s(&path)?])?;
        assert_eq!(run.code, Some(1), "{flag}: {}", run.dump());
        assert!(
            run.stderr.contains(flag)
                && run.stderr.contains("can be read by every user (mode 0644)"),
            "{flag}: the refusal names the flag and the mode: {}",
            run.dump()
        );
        assert!(
            !run.stderr.contains(&"A".repeat(40)) && !run.stderr.contains("ffffffff"),
            "{flag}: the refusal repeats no key: {}",
            run.dump()
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))?;
        let run = sipnab(&["-N", "-I", SIP_CALL, flag, s(&path)?])?;
        assert_eq!(run.code, Some(0), "{flag} at 0640 loads: {}", run.dump());
    }
    Ok(())
}

/// A config file every user can write is refused with exit 1 before the run
/// starts; group-writable loads, with a warning that names the mode.
#[cfg(unix)]
#[test]
fn a_config_file_every_user_can_write_refuses_the_run() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("sipnab.toml");
    std::fs::write(&config, "[display]\npayload_limit = 99\n")?;
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o666))?;
    let run = sipnab(&["-N", "-I", SIP_CALL, "--config", s(&config)?])?;
    assert_eq!(run.code, Some(1), "{}", run.dump());
    assert!(
        run.stderr.contains("world-writable (mode 0666)") && run.stderr.contains("chmod o-w"),
        "names the mode and the cure: {}",
        run.dump()
    );
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o664))?;
    let run = sipnab(&["-N", "-I", SIP_CALL, "--config", s(&config)?])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains("group-writable (mode 0664)"),
        "a group-writable config loads with a warning: {}",
        run.dump()
    );
    Ok(())
}

/// A readable `--srtp-keys` file is loaded and announced with its key count.
#[test]
fn a_readable_srtp_key_file_is_loaded_and_announced() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let keys = dir.path().join("media.keys");
    // 30 bytes of key||salt, base64: AES_CM_128_HMAC_SHA1_80's master length.
    secret_file::write(&keys, format!("ssrc=4660 key={}\n", "A".repeat(40)))?;
    let run = sipnab(&["-N", "-I", SIP_CALL, "--srtp-keys", s(&keys)?])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains(&format!(
            "SRTP decryption active: 1 key(s) from {}",
            keys.display()
        )),
        "{}",
        run.dump()
    );
    Ok(())
}

/// Loading a manual `--srtp-keys` file prints a WARNING, not only an info
/// line. The file is a testing and debugging aid, and an operator running at
/// the warn level (`-q`, or `SIPNAB_LOG=warn`) must still be told that
/// hand-supplied key material is in use.
#[test]
fn srtp_keys_prints_warning() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let keys = dir.path().join("media.keys");
    secret_file::write(&keys, format!("ssrc=4660 key={}\n", "A".repeat(40)))?;
    let run = sipnab_env(
        &["-N", "-I", SIP_CALL, "--srtp-keys", s(&keys)?],
        &[("SIPNAB_LOG", "warn")],
    )?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    let line = run
        .stderr
        .lines()
        .find(|l| l.contains("manual SRTP keys loaded"))
        .ok_or_else(|| format!("no manual-keys warning at the warn level:\n{}", run.dump()))?;
    assert!(
        line.contains("WARN") && line.contains("use only in test environments"),
        "the manual-keys line must be a WARNING that says where the keys belong: {line}"
    );
    Ok(())
}

/// The page that documents the `--srtp-keys` file format for operators.
const SRTP_KEYS_PAGE: &str = "docs/tls-capture.md";

/// The heading of the section that shows the `--srtp-keys` file.
const SRTP_KEYS_HEADING: &str = "### The `--srtp-keys` file";

/// The example `--srtp-keys` file the operator page shows: the body of the
/// first fenced block after [`SRTP_KEYS_HEADING`].
fn documented_srtp_key_file() -> Result<String, TestError> {
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(SRTP_KEYS_PAGE))?;
    let heading = text
        .lines()
        .position(|l| l.trim_end() == SRTP_KEYS_HEADING)
        .ok_or_else(|| format!("{SRTP_KEYS_PAGE} has no `{SRTP_KEYS_HEADING}` section"))?;
    let fence = markdown::fences(&text)
        .into_iter()
        .find(|f| f.line > heading + 1)
        .ok_or_else(|| format!("{SRTP_KEYS_PAGE}: no code block after `{SRTP_KEYS_HEADING}`"))?;
    Ok(fence.body)
}

/// The lines of a key file that carry a key: neither blank nor a comment,
/// the rule `parse_srtp_key_file` applies.
fn key_lines(file: &str) -> Vec<&str> {
    file.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The example key file on the operator page parses, line for line, with the
/// key and salt lengths each line's suite requires. A page that shows a format
/// the parser refuses sends the reader to a startup error they cannot explain.
#[test]
fn the_documented_srtp_key_file_parses() -> Result<(), TestError> {
    use sipnab::rtp::srtp::{SrtpSuite, parse_srtp_key_file};
    let body = documented_srtp_key_file()?;
    let lines = key_lines(&body);
    assert!(
        lines.len() >= 2,
        "the example should show more than one key line:\n{body}"
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("srtp.keys");
    secret_file::write(&path, &body)?;
    let keys = parse_srtp_key_file(&path)?;
    assert_eq!(
        keys.len(),
        lines.len(),
        "every key line of the example must yield one key:\n{body}"
    );
    for (key, line) in keys.iter().zip(&lines) {
        let want_key = match key.suite {
            SrtpSuite::AesCm256HmacSha1_80 => 32,
            SrtpSuite::AesCm128HmacSha1_80 | SrtpSuite::AesCm128HmacSha1_32 => 16,
            ref other => {
                return Err(format!("`{line}` names no suite sipnab knows: {other:?}").into());
            }
        };
        assert_eq!(
            key.master_key.len(),
            want_key,
            "master key length for `{line}`"
        );
        assert_eq!(key.master_salt.len(), 14, "master salt length for `{line}`");
        let ssrc = line
            .split_whitespace()
            .find_map(|t| t.strip_prefix("ssrc="))
            .map(str::parse::<u32>)
            .transpose()?;
        assert_eq!(key.ssrc, ssrc, "the SSRC `{line}` names");
    }
    Ok(())
}

/// The example key file on the operator page loads in a real run, and the run
/// announces the key count the page says to look for.
#[test]
fn the_documented_srtp_key_file_loads_in_a_run() -> Result<(), TestError> {
    let body = documented_srtp_key_file()?;
    let count = key_lines(&body).len();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("srtp.keys");
    secret_file::write(&path, &body)?;
    let run = sipnab(&["-N", "-I", SIP_CALL, "--srtp-keys", s(&path)?])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    let line = format!(
        "SRTP decryption active: {count} key(s) from {}",
        path.display()
    );
    assert!(
        run.stderr.contains(&line),
        "missing `{line}`\n{}",
        run.dump()
    );
    Ok(())
}

/// One NSS key-log line with a client random and a master secret.
fn keylog_line(fill: char) -> String {
    format!(
        "CLIENT_RANDOM {} {}\n",
        fill.to_string().repeat(64),
        fill.to_string().repeat(96)
    )
}

/// A key or certificate file that cannot be read as PEM stops the run with
/// the name of the file and the kind of fault, not its content.
#[test]
fn an_unreadable_pem_file_stops_the_run_without_its_content() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("broken.pem");
    let path = s(&file)?;
    let listener = [
        "--api",
        "127.0.0.1:0",
        "--api-tls-cert",
        path,
        "--api-tls-key",
        path,
    ];
    for (args, label) in [
        (&["--tls-key", path][..], "PRIVATE KEY"),
        (&["--tls-key", path], "RSA PRIVATE KEY"),
        (&listener, "CERTIFICATE"),
    ] {
        for (fault, text) in broken_pem::unreadable(label) {
            secret_file::write(&file, text)?;
            let run = sipnab(&[&["-N", "-I", SIP_CALL], args].concat())?;
            assert_ne!(run.code, Some(0), "{fault}: {}", run.dump());
            assert!(run.stderr.contains(path), "{fault}: {}", run.dump());
            broken_pem::assert_no_content(&run.stderr, fault);
            broken_pem::assert_no_content(&run.stdout, fault);
        }
    }
    Ok(())
}

/// A `--dtls-keylog` file is loaded and announced with its entry count.
#[test]
fn a_dtls_keylog_is_loaded_and_announced() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let keylog = dir.path().join("dtls.keylog");
    secret_file::write(&keylog, keylog_line('a') + &keylog_line('b'))?;
    let run = sipnab(&["-N", "-I", SIP_CALL, "--dtls-keylog", s(&keylog)?])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains(&format!(
            "DTLS-SRTP active: 2 keylog entr(ies) from {}",
            keylog.display()
        )),
        "{}",
        run.dump()
    );
    Ok(())
}

/// A capture carrying its own TLS secrets in a Decryption Secrets Block
/// decrypts with no `--keylog`: the secrets are found and announced.
#[test]
fn secrets_embedded_in_the_capture_arm_decryption_without_a_keylog() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("dsb.pcapng");
    let frame = udp_frame(
        [192, 0, 2, 10],
        [192, 0, 2, 20],
        5060,
        5060,
        &invite("dsb@192.0.2.10", &[]),
    );
    write_pcapng_with_dsb(&pcap, &keylog_line('c'), &frame)?;
    let run = sipnab(&["-N", "-I", s(&pcap)?])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains(&format!(
            "TLS decryption active: 1 secret(s) from embedded DSB in {}",
            pcap.display()
        )),
        "{}",
        run.dump()
    );
    Ok(())
}

/// With a `--keylog` already loaded, the embedded secrets are ADDED to it and
/// the addition is announced -- neither source replaces the other.
#[test]
fn embedded_secrets_are_added_to_a_keylog_already_loaded() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("dsb.pcapng");
    let keylog = dir.path().join("session.keylog");
    secret_file::write(&keylog, keylog_line('d'))?;
    let frame = udp_frame(
        [192, 0, 2, 10],
        [192, 0, 2, 20],
        5060,
        5060,
        &invite("dsb2@192.0.2.10", &[]),
    );
    write_pcapng_with_dsb(&pcap, &keylog_line('e'), &frame)?;
    let run = sipnab(&["-N", "-I", s(&pcap)?, "--keylog", s(&keylog)?])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains(&format!(
            "TLS decryption: +1 embedded DSB secret(s) from {}",
            pcap.display()
        )),
        "{}",
        run.dump()
    );
    Ok(())
}

// ── vCon export: redaction map and digests ────────────────────────────────

/// `--redact-map` writes the token table owner-readable only, and the run
/// reports the redaction it applied.
#[cfg(unix)]
#[test]
fn the_redaction_map_is_written_owner_readable_and_the_redaction_reported() -> Result<(), TestError>
{
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("call.vcon.json");
    let map = dir.path().join("tokens.map");
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--export-vcon",
        SIP_CALL_ID,
        "--vcon-out",
        s(&out)?,
        "--redact",
        "--redact-map",
        s(&map)?,
    ])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains("Redaction: ") && run.stderr.contains("classes, key "),
        "{}",
        run.dump()
    );
    assert!(
        run.stderr.contains(&format!(
            "token mapping(s) to '{}' (mode 0600)",
            map.display()
        )),
        "{}",
        run.dump()
    );
    let mode = std::fs::metadata(&map)?.permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "the map reverses every pseudonym");
    assert!(out.exists(), "the container is written too");
    Ok(())
}

/// An existing `--redact-map` is never overwritten: it may be the only way
/// back from tokens already sent somewhere. The run fails and writes nothing.
#[test]
fn an_existing_redaction_map_is_refused_and_nothing_is_exported() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("call.vcon.json");
    let map = dir.path().join("tokens.map");
    std::fs::write(&map, "earlier export's table\n")?;
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--export-vcon",
        SIP_CALL_ID,
        "--vcon-out",
        s(&out)?,
        "--redact",
        "--redact-map",
        s(&map)?,
    ])?;
    assert_eq!(run.code, Some(1), "{}", run.dump());
    assert!(
        run.stderr
            .contains("already exists and sipnab will not write over it"),
        "{}",
        run.dump()
    );
    assert_eq!(
        std::fs::read_to_string(&map)?,
        "earlier export's table\n",
        "the earlier table is untouched"
    );
    assert!(!out.exists(), "nothing is exported after the refusal");
    Ok(())
}

/// The same refusal on the `--export-vcon-dir` route, before the run: that
/// route used to write every container and only then refuse the map, leaving
/// containers whose tokens nothing can reverse.
#[test]
fn an_existing_redaction_map_stops_a_directory_export_before_it_writes() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let vcons = dir.path().join("vcons");
    let map = dir.path().join("tokens.map");
    std::fs::write(&map, "earlier export's table\n")?;
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--export-vcon-when",
        "duration >= 0",
        "--export-vcon-dir",
        s(&vcons)?,
        "--redact",
        "--redact-map",
        s(&map)?,
    ])?;
    assert_eq!(run.code, Some(1), "{}", run.dump());
    assert!(run.stderr.contains("already exists"), "{}", run.dump());
    assert_eq!(
        std::fs::read_to_string(&map)?,
        "earlier export's table\n",
        "the earlier table is untouched"
    );
    let written = std::fs::read_dir(&vcons).map_or(0, Iterator::count);
    assert_eq!(written, 0, "no container is written: {}", run.dump());
    Ok(())
}

/// A run refused at startup reports the refusal, not a read that stopped early.
///
/// The capture opens before the privilege drop, so the reader has started
/// when the post-drop checks refuse the run. It used to log "Read 0 packets:
/// 0 of 1 file(s) read in full, 1 stopped early" after the refusal, which
/// reads as a capture problem in a run that never read anything.
#[test]
fn a_run_refused_at_startup_prints_no_reading_summary() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let map = dir.path().join("tokens.map");
    std::fs::write(&map, "earlier export's table\n")?;
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--export-vcon-when",
        "duration >= 0",
        "--export-vcon-dir",
        s(&dir.path().join("vcons"))?,
        "--redact",
        "--redact-map",
        s(&map)?,
    ])?;
    assert_eq!(run.code, Some(1), "{}", run.dump());
    assert!(run.stderr.contains("already exists"), "{}", run.dump());
    // A small file can be read to its end before the refusal lands; that
    // summary is true and may print. A stop the run did not have must not.
    assert!(!run.stderr.contains("stopped early"), "{}", run.dump());
    Ok(())
}

/// Every refusal that lands after the capture opened stops the reader without
/// a "stopped early" summary, not only the `--redact-map` one above.
///
/// Measured on 0.5.224 with this 3.8 MB capture, which the reader cannot
/// finish before the refusal: `--evidence-out` naming a directory that does
/// not exist (refused while the batch runner is built) and `[action_limits]
/// per_minute = 0` (refused when the actions start) each logged "Read N
/// packets: 0 of 1 file(s) read in full, 1 stopped early" after the refusal.
/// The `[action_limits]` value is a config-file value, so it is refused with
/// exit 1 naming the key, before any capture opens.
#[test]
fn every_refusal_after_the_capture_opened_prints_no_stopped_early_summary() -> Result<(), TestError>
{
    const BIG: &str = "tests/pcap-samples/sipp-branch-scenario.pcapng";
    let dir = tempfile::tempdir()?;
    let evidence = dir.path().join("absent").join("evidence.jsonl");
    let run = sipnab(&[
        "-N",
        "-I",
        BIG,
        "--no-cli-print",
        "--evidence-out",
        s(&evidence)?,
    ])?;
    assert_eq!(run.code, Some(2), "{}", run.dump());
    assert!(run.stderr.contains("--evidence-out"), "{}", run.dump());
    assert!(!run.stderr.contains("stopped early"), "{}", run.dump());

    let config = dir.path().join("limits.toml");
    std::fs::write(
        &config,
        format!(
            "[actions]\ntfps = [\"rest\"]\n[journal]\ndir = \"{}\"\n\
             [action_limits]\nper_minute = 0\n",
            dir.path().join("journal").display()
        ),
    )?;
    let run = sipnab(&["--config", s(&config)?, "-N", "-I", BIG, "--no-cli-print"])?;
    assert_eq!(
        run.code,
        Some(1),
        "a config-file value exits 1: {}",
        run.dump()
    );
    assert!(
        run.stderr.contains("[action_limits] per_minute"),
        "the refusal names the key: {}",
        run.dump()
    );
    assert!(!run.stderr.contains("stopped early"), "{}", run.dump());
    Ok(())
}

/// A `--redact-key-file` of fewer than 16 bytes is refused, and the message
/// holds nothing of the key.
#[cfg(unix)]
#[test]
fn a_short_redaction_key_file_refuses_the_export() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir()?;
    for (secret, taken) in [
        ("", false),
        ("fifteen-bytes-x", false),
        ("sixteen-bytes-xy", true),
    ] {
        let out = dir.path().join(format!("{}.json", secret.len()));
        let key = dir.path().join(format!("{}.key", secret.len()));
        std::fs::write(&key, secret)?;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        let run = sipnab(&[
            "-N",
            "-I",
            SIP_CALL,
            "--export-vcon",
            SIP_CALL_ID,
            "--vcon-out",
            s(&out)?,
            "--redact",
            "--redact-key-file",
            s(&key)?,
        ])?;
        assert_eq!(run.code, Some(i32::from(!taken)), "{}", run.dump());
        assert_eq!(out.exists(), taken, "{}", run.dump());
        if !taken {
            let named = format!(
                "--redact-key-file '{}' holds {}",
                key.display(),
                secret.len()
            );
            assert!(run.stderr.contains(&named), "{}", run.dump());
            assert!(
                secret.is_empty() || !run.stderr.contains(secret),
                "{}",
                run.dump()
            );
        }
    }
    Ok(())
}

/// A `--redact-key-file` that cannot be read is fatal: a fresh key would make
/// tokens that join against nothing, silently.
#[test]
fn an_unreadable_redaction_key_file_refuses_the_export() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("call.vcon.json");
    let key = dir.path().join("absent.key");
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--export-vcon",
        SIP_CALL_ID,
        "--vcon-out",
        s(&out)?,
        "--redact",
        "--redact-key-file",
        s(&key)?,
    ])?;
    assert_eq!(run.code, Some(1), "{}", run.dump());
    assert!(
        run.stderr.contains(&format!(
            "cannot read --redact-key-file '{}'",
            key.display()
        )),
        "{}",
        run.dump()
    );
    assert!(!out.exists(), "nothing is exported after the refusal");
    Ok(())
}

/// `--vcon-digest` prints one `sha256sum`-format line per container on
/// stdout, and the digest is the digest of the bytes written.
#[test]
fn vcon_digest_prints_a_sha256sum_line_for_each_container_written() -> Result<(), TestError> {
    use sha2::Digest;
    let dir = tempfile::tempdir()?;
    let export = dir.path().join("vcons");
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--no-cli-print",
        "--export-vcon-when",
        "response_code >= 200",
        "--export-vcon-dir",
        s(&export)?,
        "--vcon-digest",
    ])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    let lines: Vec<&str> = run.stdout.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1, "one container, one line:\n{}", run.dump());
    let (digest, name) = lines[0].split_once("  ").ok_or("two-space separator")?;
    let bytes = std::fs::read(export.join(name))?;
    let expected: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, expected, "the digest is of the bytes on disk");
    Ok(())
}

/// `--vcon-digest` owns stdout: the docs promise `sipnab ... --vcon-digest >
/// SHA256SUMS` and a later `sha256sum -c SHA256SUMS` work with no glue. Without
/// `--no-cli-print`, `-N` also printed every SIP message there, and
/// `sha256sum -c` reported the extra lines as improperly formatted.
#[test]
fn vcon_digest_alone_on_stdout_without_no_cli_print() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let export = dir.path().join("vcons");
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--export-vcon-when",
        "response_code >= 200",
        "--export-vcon-dir",
        s(&export)?,
        "--vcon-digest",
    ])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    let line = regex::Regex::new(r"^[0-9a-f]{64}  \S")?;
    let lines: Vec<&str> = run.stdout.lines().filter(|l| !l.is_empty()).collect();
    assert!(!lines.is_empty(), "no digest printed:\n{}", run.dump());
    for l in &lines {
        assert!(
            line.is_match(l),
            "a non-digest line on stdout: {l:?}\n{}",
            run.dump()
        );
    }
    Ok(())
}

/// `--export-vcon-when` puts the call's audio in each container, as
/// `--export-vcon` does for one call, when the run retained it.
///
/// Up to 0.5.190 the spool writer built every container with the
/// signaling-only exporter: `--retain-audio` held the payload and no
/// `--export-vcon-when` container ever carried it, so a call with media
/// read as a call without. Found running the sipnab-to-vCon guide on a VM.
/// The body is compared with the single-call export's, so the two paths
/// cannot drift apart again.
#[test]
fn export_vcon_when_carries_the_calls_audio_like_export_vcon() -> Result<(), TestError> {
    const G711: &str = "tests/pcap-samples/sip-rtp-g711.pcap";
    const CALL: &str = "1-1966@10.0.2.20";
    let dir = tempfile::tempdir()?;
    let spool = dir.path().join("vcons");
    let one = dir.path().join("one.json");

    let run = sipnab(&[
        "-N",
        "-I",
        G711,
        "--no-cli-print",
        "--retain-audio",
        "--export-vcon-when",
        "state == 'Completed'",
        "--export-vcon-dir",
        s(&spool)?,
    ])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    let single = sipnab(&[
        "-N",
        "-I",
        G711,
        "--no-cli-print",
        "--retain-audio",
        "--export-vcon",
        CALL,
        "--vcon-out",
        s(&one)?,
    ])?;
    assert_eq!(single.code, Some(0), "{}", single.dump());

    let recording = |v: &serde_json::Value| -> Option<serde_json::Value> {
        v["dialog"]
            .as_array()?
            .iter()
            .find(|d| d["type"] == "recording")
            .cloned()
    };
    let read = |p: &Path| -> Result<serde_json::Value, TestError> {
        Ok(serde_json::from_slice(&std::fs::read(p)?)?)
    };
    let spooled = std::fs::read_dir(&spool)?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("1-1966"))
        })
        .ok_or("a container for the call")?;
    let from_spool = recording(&read(&spooled)?)
        .ok_or("the --export-vcon-when container carries no recording")?;
    let from_single =
        recording(&read(&one)?).ok_or("the --export-vcon container carries a recording")?;
    assert_eq!(from_spool["mediatype"], "audio/x-wav");
    assert_eq!(
        from_spool["body"], from_single["body"],
        "the two export paths inline different audio for the same call"
    );
    Ok(())
}

// ── Output switches ───────────────────────────────────────────────────────

/// `--wireshark` on a capture holding no SIP says so, rather than printing an
/// empty display filter that matches nothing.
#[test]
fn wireshark_with_no_dialogs_says_there_is_nothing_to_filter() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("rtp-only.pcap");
    write_pcap(
        &pcap,
        &[udp_frame(
            [192, 0, 2, 10],
            [192, 0, 2, 20],
            40_000,
            40_002,
            &[0u8; 32],
        )],
    )?;
    let run = sipnab(&["-N", "-I", s(&pcap)?, "--wireshark"])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr
            .contains("No SIP dialogs to generate Wireshark filter for."),
        "{}",
        run.dump()
    );
    assert!(
        run.stdout.trim().is_empty(),
        "no filter is printed:\n{}",
        run.dump()
    );
    Ok(())
}

/// Base64url without padding, as a JWT segment.
fn b64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// `--stir-shaken` reports each Identity header's attestation and numbers,
/// and warns about one that does not parse instead of treating it as absent.
#[test]
fn stir_shaken_reports_each_identity_and_warns_on_a_corrupt_one() -> Result<(), TestError> {
    let header = b64url(
        br#"{"alg":"ES256","ppt":"shaken","typ":"passport","x5u":"https://cert.example.com/sp.pem"}"#,
    );
    let claims = b64url(
        br#"{"attest":"A","dest":{"tn":["12025551212"]},"iat":1700000000,"orig":{"tn":"12025550100"},"origid":"0b4f3a52-1c7e-4d3b-9b1d-2d6a0f7e8c11"}"#,
    );
    let identity = format!(
        "Identity: {header}.{claims}.{};info=<https://cert.example.com/sp.pem>;alg=ES256;ppt=shaken",
        b64url(b"not-a-real-signature")
    );
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("shaken.pcap");
    write_pcap(
        &pcap,
        &[
            udp_frame(
                [192, 0, 2, 10],
                [192, 0, 2, 20],
                5060,
                5060,
                &invite("shaken@192.0.2.10", &[identity.as_str()]),
            ),
            udp_frame(
                [192, 0, 2, 10],
                [192, 0, 2, 20],
                5060,
                5060,
                &invite(
                    "forged@192.0.2.10",
                    &["Identity: not.a.passport;ppt=shaken"],
                ),
            ),
        ],
    )?;
    let run = sipnab(&["-N", "-I", s(&pcap)?, "--stir-shaken"])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains("STIR/SHAKEN: attest=")
            && run.stderr.contains("orig=12025550100")
            && run.stderr.contains("12025551212"),
        "{}",
        run.dump()
    );
    assert!(
        run.stderr
            .contains("STIR/SHAKEN: unparseable Identity header"),
        "{}",
        run.dump()
    );
    Ok(())
}

/// `SIPNAB_PERF_STATS` prints the per-run work counters that scale with call
/// count, and the dialog and stream counts are this capture's.
#[test]
fn the_perf_stats_probe_prints_this_runs_work_counters() -> Result<(), TestError> {
    let run = sipnab_env(
        &["-N", "-I", SIP_CALL, "--no-cli-print"],
        &[("SIPNAB_PERF_STATS", "1")],
    )?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains("[perf-stats] dialogs=1 streams="),
        "{}",
        run.dump()
    );
    Ok(())
}

/// The probe is off unless asked for: an ordinary run prints no counters.
#[test]
fn the_perf_stats_probe_is_silent_unless_asked() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--no-cli-print"])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(!run.stderr.contains("[perf-stats]"), "{}", run.dump());
    Ok(())
}

// ── Startup refusals and notices ──────────────────────────────────────────

/// `--cores N` cannot write `-O`: the parallel reader has no capture writer,
/// so the run is refused with exit 2 and the flag named, instead of writing an
/// empty file and exiting 0.
#[test]
fn cores_with_an_output_file_is_refused_and_names_the_flag() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("out.pcap");
    let run = sipnab(&["-N", "-I", SIP_CALL, "--cores", "2", "-O", s(&out)?])?;
    assert_eq!(run.code, Some(2), "{}", run.dump());
    assert!(
        run.stderr
            .contains("--cores 2 does not do what -O/--output asks for"),
        "{}",
        run.dump()
    );
    assert!(!out.exists(), "nothing is written after the refusal");
    Ok(())
}

/// `--metrics` on the `--cores` path is said out loud as not served, rather
/// than left to be discovered by an empty dashboard.
#[test]
fn metrics_on_the_parallel_reader_is_reported_as_not_served() -> Result<(), TestError> {
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--cores",
        "2",
        "--report",
        "--no-cli-print",
        "--metrics",
        "127.0.0.1:0",
        "--metrics-plain-http",
    ])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr
            .contains("--metrics is ignored with --cores 2: the parallel offline reader"),
        "{}",
        run.dump()
    );
    assert!(
        run.stderr.contains("(2 cores)"),
        "the parallel reader ran and reported its core count:\n{}",
        run.dump()
    );
    Ok(())
}

/// Several inputs are read in capture-time order, and the run says how many
/// files it is about to read and which comes first.
#[test]
fn several_inputs_are_announced_with_their_count_and_the_first_file() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let early = dir.path().join("early.pcap");
    let late = dir.path().join("late.pcap");
    std::fs::copy(SIP_CALL, &early)?;
    std::fs::copy(SIP_CALL, &late)?;
    let run = sipnab(&["-N", "-I", s(&late)?, "-I", s(&early)?, "--no-cli-print"])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr
            .contains("Reading 2 capture files in timestamp order"),
        "{}",
        run.dump()
    );
    Ok(())
}

/// `--sandbox best-effort` reports what it installed either way: enforced
/// where the kernel has Landlock, not active (and why) where it does not --
/// and the file run completes under it.
#[test]
fn a_best_effort_sandbox_reports_its_state_and_the_run_completes() -> Result<(), TestError> {
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--no-cli-print",
        "--sandbox",
        "best-effort",
    ])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains("path sandbox ENFORCED")
            || run.stderr.contains("path sandbox NOT active"),
        "{}",
        run.dump()
    );
    Ok(())
}

/// `--hep-send` with an inline secret forwards the capture's SIP to the
/// collector named -- a loopback socket this test owns -- and says the stream
/// is authenticated.
#[test]
fn hep_send_with_a_secret_forwards_authenticated_hep_to_the_collector() -> Result<(), TestError> {
    let collector = std::net::UdpSocket::bind("127.0.0.1:0")?;
    collector.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let addr = collector.local_addr()?.to_string();
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--no-cli-print",
        "--hep-send",
        &addr,
        "--hep-auth",
        "collector-secret",
    ])?;
    assert_eq!(run.code, Some(0), "{}", run.dump());
    assert!(
        run.stderr.contains(&format!(
            "HEP sender targeting {addr} over udp (capture id 1, authenticated)"
        )),
        "{}",
        run.dump()
    );
    let mut buf = [0u8; 65536];
    let (n, _) = collector.recv_from(&mut buf)?;
    assert_eq!(&buf[..4], b"HEP3", "HEP v3 framing");
    assert!(
        buf[..n].windows(16).any(|w| w == b"collector-secret"),
        "the auth chunk carries the configured secret"
    );
    Ok(())
}

/// An unreadable `--hep-auth-file` refuses the run instead of forwarding the
/// capture's signaling unauthenticated -- nothing reaches the collector.
///
/// The resolver refuses an unreadable file "so a mis-set secret fails loudly
/// instead of silently disabling authentication", and `-L` already turns the
/// same refusal into exit 2. `--hep-send` does the same.
#[test]
fn an_unreadable_hep_auth_file_refuses_the_run_and_sends_nothing() -> Result<(), TestError> {
    let collector = std::net::UdpSocket::bind("127.0.0.1:0")?;
    collector.set_nonblocking(true)?;
    let addr = collector.local_addr()?.to_string();
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("hep.secret");
    let run = sipnab(&[
        "-N",
        "-I",
        SIP_CALL,
        "--no-cli-print",
        "--hep-send",
        &addr,
        "--hep-auth-file",
        s(&missing)?,
    ])?;
    assert_eq!(run.code, Some(2), "{}", run.dump());
    assert!(
        run.stderr.contains("HEP auth: --hep-auth-file"),
        "{}",
        run.dump()
    );
    let mut buf = [0u8; 64];
    assert!(
        collector.recv_from(&mut buf).is_err(),
        "no unauthenticated HEP may reach the collector"
    );
    Ok(())
}

// ── Snapped frames and the packet count ───────────────────────────────────

/// Three INVITEs on UDP 5060 with the middle one recorded `cut` bytes short of
/// its wire length -- `incl_len` below `orig_len`, which is what a snaplen
/// does -- or all three whole when `cut` is zero.
fn three_invites_one_cut(path: &Path, cut: usize) -> Result<(), TestError> {
    let frames: Vec<Vec<u8>> = (0..3)
        .map(|i| {
            udp_frame(
                [192, 0, 2, 10],
                [192, 0, 2, 20],
                5060,
                5060,
                &invite(&format!("snap-{i}@192.0.2.10"), &[]),
            )
        })
        .collect();
    let kept = frames[1].len() - cut;
    write_raw_pcap(
        path,
        &[
            (frames[0].clone(), 1_700_000_000, 0, usize::MAX),
            (frames[1].clone(), 1_700_000_001, 0, kept),
            (frames[2].clone(), 1_700_000_002, 0, usize::MAX),
        ],
    )?;
    Ok(())
}

/// The default reader, then `--cores 2`, over the same capture.
fn on_both_readers(pcap: &Path) -> Result<[(&'static str, Outcome); 2], TestError> {
    Ok([
        ("default reader", sipnab(&["-N", "-I", s(pcap)?])?),
        (
            "--cores 2",
            sipnab(&["-N", "-I", s(pcap)?, "--cores", "2", "--report"])?,
        ),
    ])
}

/// A frame the capture cut short is reported as cut short on the default
/// reader AND on `--cores`, and is never described as a frame that "reached
/// sipnab intact".
///
/// Before, the counter lived in the one packet constructor only the `--cores`
/// reader called, so the default reader never counted a snapped frame at all
/// -- and both readers filed the frame, which the decoder rejects because the
/// bytes its IP header promises were never captured, as a "decode error" that
/// had "reached sipnab intact".
#[test]
fn a_snapped_frame_is_reported_as_snapped_on_every_reader() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("snapped.pcap");
    three_invites_one_cut(&pcap, 20)?;
    for (reader, run) in on_both_readers(&pcap)? {
        assert_eq!(run.code, Some(0), "{reader}\n{}", run.dump());
        assert!(
            run.stderr
                .contains("1 frame(s) arrived truncated by the capture's snaplen"),
            "{reader}: the snapped frame must be counted exactly once\n{}",
            run.dump()
        );
        assert!(
            !run.stderr.contains("reached sipnab intact"),
            "{reader}: a frame the capture cut short did not arrive intact\n{}",
            run.dump()
        );
        assert!(
            run.stderr.contains("Reasons: truncated frame (1)."),
            "{reader}: the frame produced nothing because it was cut short, \
             not because its format is unreadable\n{}",
            run.dump()
        );
    }
    Ok(())
}

/// The negative control: a capture with nothing cut short reports no truncated
/// frame on either reader.
#[test]
fn an_intact_capture_reports_no_truncated_frame_on_either_reader() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("intact.pcap");
    three_invites_one_cut(&pcap, 0)?;
    for (reader, run) in on_both_readers(&pcap)? {
        assert_eq!(run.code, Some(0), "{reader}\n{}", run.dump());
        assert!(
            !run.stderr.contains("arrived truncated"),
            "{reader}: nothing was cut short\n{}",
            run.dump()
        );
        assert!(
            run.stderr.contains("sipnab: 3 packets"),
            "{reader}\n{}",
            run.dump()
        );
    }
    Ok(())
}

/// An Ethernet ARP who-has, captured whole: a frame no decoder here turns into
/// a parsed packet, with nothing about the capture to blame.
fn arp_frame() -> Vec<u8> {
    let mut f = vec![0xff; 6];
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1, 0x08, 0x06]);
    f.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1, 192, 0, 2, 10]);
    f.extend_from_slice(&[0, 0, 0, 0, 0, 0, 192, 0, 2, 20]);
    f
}

/// Every record a `--cores` run reads is in its packet count, exactly as on
/// the default reader -- including a frame that produced nothing.
///
/// The `--cores` summary printed the count of PARSED packets, so a 3-record
/// capture holding one undecodable frame said "2 packets" there and "3 packets"
/// on the default reader, and put the undecodable frame at "1 of 2" -- 50%,
/// which is the share at which the notice declares the run mostly blind.
#[test]
fn a_cores_run_counts_every_record_it_read_as_the_default_reader_does() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("with-arp.pcap");
    let sip = |i: u32| {
        udp_frame(
            [192, 0, 2, 10],
            [192, 0, 2, 20],
            5060,
            5060,
            &invite(&format!("count-{i}@192.0.2.10"), &[]),
        )
    };
    write_raw_pcap(
        &pcap,
        &[
            (sip(0), 1_700_000_000, 0, usize::MAX),
            (arp_frame(), 1_700_000_001, 0, usize::MAX),
            (sip(1), 1_700_000_002, 0, usize::MAX),
        ],
    )?;
    for (reader, run) in on_both_readers(&pcap)? {
        assert_eq!(run.code, Some(0), "{reader}\n{}", run.dump());
        assert!(
            run.stderr.contains("sipnab: 3 packets"),
            "{reader}: three records were read\n{}",
            run.dump()
        );
        assert!(
            run.stderr.contains("NOT DECODED: 1 of 3 frame(s) (33.3%)"),
            "{reader}: the share is of frames READ\n{}",
            run.dump()
        );
    }
    Ok(())
}

// ── The end of a batch run ────────────────────────────────────────────────
//
// A finished batch run hands its dialog and stream stores back to `main`,
// which keeps them alive until the process exits instead of freeing them
// first (`batch::RunStores`; freeing them was 1.89% of a SIP-only run's
// instructions). Everything else the run owns is still dropped at the same
// point as before. These cases pin what a user sees at the end of a run on
// each way it can end: the exit status, that every output is whole, that a
// temporary extraction is removed, and that a signal or the end of an MCP
// client's input still ends the run with the status it always had. Each
// expected status was read from the main-branch build before the change.

#[cfg(target_os = "linux")]
include!("support/timeout.rs");

#[cfg(target_os = "linux")]
#[path = "support/held_stdin.rs"]
mod held_stdin;

/// The seven message lines the default run prints for [`SIP_CALL`].
const SIP_CALL_LINES: usize = 7;

/// As [`sipnab`], with `TMPDIR` pointed at `tmpdir`.
fn sipnab_tmp(args: &[&str], tmpdir: &Path) -> Result<Outcome, TestError> {
    sipnab_env(args, &[("TMPDIR", s(tmpdir)?)])
}

/// Write a capture of `n` one-INVITE dialogs (`end-<i>@192.0.2.10`).
fn many_dialogs(dir: &Path, n: usize) -> Result<std::path::PathBuf, TestError> {
    let pcap = dir.join(format!("dialogs-{n}.pcap"));
    let frames: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            udp_frame(
                [192, 0, 2, 10],
                [192, 0, 2, 20],
                5060,
                5060,
                &invite(&format!("end-{i}@192.0.2.10"), &[]),
            )
        })
        .collect();
    write_pcap(&pcap, &frames)?;
    Ok(pcap)
}

/// The `call_id` of every dialog `--json-dialogs` printed, one object a line.
fn dialog_ids(stdout: &str) -> Result<Vec<String>, TestError> {
    stdout
        .lines()
        .map(|line| {
            let row: serde_json::Value = serde_json::from_str(line)?;
            row.get("call_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| "a dialog row without call_id".into())
        })
        .collect()
}

// ── success ──

#[test]
fn run_end_plain_run_exits_0_with_every_message() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL])?;
    assert_eq!(run.code, Some(0), "a whole capture exits 0\n{}", run.dump());
    let lines: Vec<&str> = run.stdout.lines().collect();
    assert_eq!(
        lines.len(),
        SIP_CALL_LINES,
        "every message is printed\n{}",
        run.dump()
    );
    assert!(
        lines[0].contains("INVITE"),
        "the first line is the INVITE\n{}",
        run.dump()
    );
    assert!(
        lines[6].contains("200 OK"),
        "the last line is the BYE's 200\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_report_lists_the_call_after_the_messages() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--report"])?;
    assert_eq!(run.code, Some(0), "--report exits 0\n{}", run.dump());
    let last = run.stdout.lines().last().ok_or("a report row")?;
    assert!(
        last.starts_with(SIP_CALL_ID) && last.contains("Completed"),
        "the report's last row is the completed call\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_json_lines_are_each_a_whole_object() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--json"])?;
    assert_eq!(run.code, Some(0), "--json exits 0\n{}", run.dump());
    let lines: Vec<&str> = run.stdout.lines().collect();
    assert_eq!(
        lines.len(),
        SIP_CALL_LINES,
        "one object per message\n{}",
        run.dump()
    );
    for line in lines {
        let v: serde_json::Value = serde_json::from_str(line)?;
        assert_eq!(
            v.get("call_id").and_then(serde_json::Value::as_str),
            Some(SIP_CALL_ID),
            "every object is whole and names the call: {line}"
        );
    }
    Ok(())
}

#[test]
fn run_end_json_dialogs_prints_one_whole_row_naming_the_call() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--json-dialogs"])?;
    assert_eq!(run.code, Some(0), "--json-dialogs exits 0\n{}", run.dump());
    assert_eq!(
        dialog_ids(&run.stdout)?,
        vec![SIP_CALL_ID.to_owned()],
        "one whole row, for the one call\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_analyze_ends_with_the_verdict() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--analyze"])?;
    assert_eq!(run.code, Some(0), "--analyze exits 0\n{}", run.dump());
    let last = run.stdout.lines().last().ok_or("a verdict line")?;
    assert!(
        last.starts_with("No problems found in 1 dialog(s)"),
        "the analysis verdict is the last line\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_analyze_on_and_off_print_the_same_messages() -> Result<(), TestError> {
    let off = sipnab(&["-N", "-I", SIP_CALL])?;
    let on = sipnab(&["-N", "-I", SIP_CALL, "--analyze"])?;
    assert_eq!(
        (off.code, on.code),
        (Some(0), Some(0)),
        "both exit 0\n{}\n{}",
        off.dump(),
        on.dump()
    );
    let on_messages: Vec<&str> = on.stdout.lines().take(SIP_CALL_LINES).collect();
    let off_messages: Vec<&str> = off.stdout.lines().collect();
    assert_eq!(
        on_messages, off_messages,
        "--analyze adds a verdict, not other messages"
    );
    Ok(())
}

#[test]
fn run_end_summary_is_logged_once() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL])?;
    assert_eq!(run.code, Some(0), "exit 0\n{}", run.dump());
    assert_eq!(
        run.stderr
            .matches("sipnab: 7 packets captured, 7 SIP messages")
            .count(),
        1,
        "the end-of-run summary is logged exactly once\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_quiet_run_exits_0_without_the_summary() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-q", "-I", SIP_CALL])?;
    assert_eq!(run.code, Some(0), "-q exits 0\n{}", run.dump());
    assert!(
        !run.stderr.contains("packets captured"),
        "-q prints no summary\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_pcap_output_holds_every_frame() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("out.pcap");
    let run = sipnab(&["-N", "-I", SIP_CALL, "-O", s(&out)?])?;
    assert_eq!(run.code, Some(0), "-O exits 0\n{}", run.dump());
    let again = sipnab(&["-N", "-I", s(&out)?])?;
    assert_eq!(
        again.code,
        Some(0),
        "the written file reads back\n{}",
        again.dump()
    );
    assert_eq!(
        again.stdout, run.stdout,
        "the written file holds every frame of the run"
    );
    Ok(())
}

#[test]
fn run_end_pcapng_output_holds_every_frame() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("out.pcapng");
    let run = sipnab(&["-N", "-I", SIP_CALL, "-O", s(&out)?, "--pcapng"])?;
    assert_eq!(run.code, Some(0), "-O --pcapng exits 0\n{}", run.dump());
    let head = std::fs::read(&out)?;
    assert_eq!(
        head.get(..4),
        Some(&[0x0a, 0x0d, 0x0d, 0x0a][..]),
        "a pcapng section header"
    );
    let again = sipnab(&["-N", "-I", s(&out)?])?;
    assert_eq!(
        again.stdout, run.stdout,
        "the written file holds every frame of the run"
    );
    Ok(())
}

#[test]
fn run_end_vcon_export_writes_one_whole_container() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let run = sipnab(&[
        "-N",
        "-I",
        "tests/pcap-samples/sip-rtp-g711.pcap",
        "--export-vcon-when",
        "state == 'Completed'",
        "--export-vcon-dir",
        s(dir.path())?,
    ])?;
    assert_eq!(run.code, Some(0), "the export run exits 0\n{}", run.dump());
    let files: Vec<_> = std::fs::read_dir(dir.path())?.collect::<Result<_, _>>()?;
    assert_eq!(
        files.len(),
        1,
        "one completed call, one container\n{}",
        run.dump()
    );
    let text = std::fs::read_to_string(files[0].path())?;
    let _: serde_json::Value = serde_json::from_str(&text)?;
    Ok(())
}

#[test]
fn run_end_two_runs_print_identical_bytes() -> Result<(), TestError> {
    let first = sipnab(&["-N", "-I", SIP_CALL, "--json"])?;
    let second = sipnab(&["-N", "-I", SIP_CALL, "--json"])?;
    assert_eq!(first.code, Some(0), "exit 0\n{}", first.dump());
    assert_eq!(
        first.stdout, second.stdout,
        "the same capture prints the same bytes"
    );
    Ok(())
}

#[test]
fn run_end_lint_run_exits_0_with_its_findings() -> Result<(), TestError> {
    let run = sipnab(&[
        "-N",
        "-I",
        "tests/pcap-samples/sip-lint-findings.pcap",
        "--lint",
    ])?;
    assert_eq!(
        run.code,
        Some(0),
        "--lint without a gate exits 0\n{}",
        run.dump()
    );
    assert!(
        run.stdout.lines().count() > SIP_CALL_LINES,
        "the findings follow the messages\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_zip_input_leaves_no_extraction_behind() -> Result<(), TestError> {
    use std::io::Write as _;
    let dir = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let zip_path = dir.path().join("call.zip");
    let mut w = zip::ZipWriter::new(std::fs::File::create(&zip_path)?);
    w.start_file("sip_call.pcap", zip::write::SimpleFileOptions::default())?;
    w.write_all(&std::fs::read(SIP_CALL)?)?;
    w.finish()?;
    let run = sipnab_tmp(&["-N", "-I", s(&zip_path)?], tmp.path())?;
    assert_eq!(run.code, Some(0), "the archive run exits 0\n{}", run.dump());
    assert_eq!(
        run.stdout.lines().count(),
        SIP_CALL_LINES,
        "every message\n{}",
        run.dump()
    );
    let left: Vec<_> = std::fs::read_dir(tmp.path())?.collect::<Result<_, _>>()?;
    assert!(
        left.is_empty(),
        "the extraction is removed at exit: {left:?}"
    );
    Ok(())
}

// ── failure: each error path keeps its status ──

#[test]
fn run_end_missing_input_exits_1() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", "tests/fixtures/no-such-capture.pcap"])?;
    assert_eq!(run.code, Some(1), "a missing input exits 1\n{}", run.dump());
    assert!(
        run.stderr.contains("does not exist"),
        "the reason\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_non_capture_input_exits_1() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", "README.md"])?;
    assert_eq!(
        run.code,
        Some(1),
        "a file that is no capture exits 1\n{}",
        run.dump()
    );
    assert!(
        run.stderr.contains("cannot read capture"),
        "the reason\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_unopenable_output_exits_1() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("no-such-dir").join("out.pcap");
    let run = sipnab(&["-N", "-I", SIP_CALL, "-O", s(&out)?])?;
    assert_eq!(
        run.code,
        Some(1),
        "an -O that cannot be opened exits 1\n{}",
        run.dump()
    );
    Ok(())
}

/// Linux-gated, not `cfg(unix)`: `/dev/full` is a Linux device and macOS is
/// also unix. On a host without it, `-O /dev/full` never reaches a failed
/// write, so the test would not test the path its name gives.
/// macOS has no `/dev/full`; this exit path is still covered on Linux.
#[cfg(target_os = "linux")]
#[test]
fn run_end_output_write_failure_exits_1() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "-O", "/dev/full"])?;
    assert_eq!(
        run.code,
        Some(1),
        "an -O write that fails exits 1\n{}",
        run.dump()
    );
    Ok(())
}

/// Linux-gated for `/dev/full`, as above: on macOS opening it fails with
/// `NotFound` before sipnab starts (CI run 45520999488, macOS shard 2).
/// macOS has no `/dev/full`; this exit path is still covered on Linux.
#[cfg(target_os = "linux")]
#[test]
fn run_end_stdout_write_failure_exits_1() -> Result<(), TestError> {
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full")?;
    let home = tempfile::tempdir()?;
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-N", "-I", SIP_CALL, "--json"])
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env_remove("SIPNAB_CONFIG")
        .env("NO_COLOR", "1")
        .stdout(full)
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "a stdout that cannot be written exits 1"
    );
    Ok(())
}

#[test]
fn run_end_invalid_filter_exits_2() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--filter", "((("])?;
    assert_eq!(run.code, Some(2), "a bad --filter exits 2\n{}", run.dump());
    assert!(run.stdout.is_empty(), "nothing is read\n{}", run.dump());
    Ok(())
}

#[test]
fn run_end_unknown_call_report_id_exits_1_and_says_so_alone() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--call-report", "nosuch@example.com"])?;
    assert_eq!(
        run.code,
        Some(1),
        "an unknown --call-report id exits 1\n{}",
        run.dump()
    );
    assert!(
        run.stdout.is_empty(),
        "a report on one call prints no message of the capture\n{}",
        run.dump()
    );
    assert!(
        run.stderr.contains("'nosuch@example.com' not found"),
        "stderr names the id\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_unwritable_vcon_dir_exits_1() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    // A regular file where the directory should be: no directory can be made.
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, b"")?;
    let target = blocked.join("vcon");
    let run = sipnab(&[
        "-N",
        "-I",
        "tests/pcap-samples/sip-rtp-g711.pcap",
        "--export-vcon-when",
        "state == 'Completed'",
        "--export-vcon-dir",
        s(&target)?,
    ])?;
    assert_eq!(
        run.code,
        Some(1),
        "a vCon directory that cannot be made exits 1\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_empty_input_directory_exits_1() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let run = sipnab(&["-N", "-I", s(dir.path())?])?;
    assert_eq!(
        run.code,
        Some(1),
        "a directory with no files exits 1\n{}",
        run.dump()
    );
    assert!(
        run.stderr.contains("no files in"),
        "the reason\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_garbage_header_exits_1() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let bad = dir.path().join("bad.pcap");
    std::fs::write(&bad, [0x55_u8; 64])?;
    let run = sipnab(&["-N", "-I", s(&bad)?])?;
    assert_eq!(
        run.code,
        Some(1),
        "a file with no capture header exits 1\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_zero_count_is_refused_with_2() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--count", "0"])?;
    assert_eq!(run.code, Some(2), "--count 0 is refused\n{}", run.dump());
    Ok(())
}

#[test]
fn run_end_zero_limit_is_refused_with_2() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--limit", "0"])?;
    assert_eq!(run.code, Some(2), "--limit 0 is refused\n{}", run.dump());
    Ok(())
}

#[test]
fn run_end_unknown_flag_is_refused_with_2() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--no-such-flag"])?;
    assert_eq!(
        run.code,
        Some(2),
        "an unknown flag is refused\n{}",
        run.dump()
    );
    Ok(())
}

// ── edge ──

#[test]
fn run_end_empty_capture_exits_0_with_no_messages() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("empty.pcap");
    write_pcap(&pcap, &[])?;
    let run = sipnab(&["-N", "-I", s(&pcap)?])?;
    assert_eq!(
        run.code,
        Some(0),
        "a header-only capture exits 0\n{}",
        run.dump()
    );
    assert!(run.stdout.is_empty(), "no message lines\n{}", run.dump());
    Ok(())
}

#[test]
fn run_end_one_packet_capture_prints_one_message() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = many_dialogs(dir.path(), 1)?;
    let run = sipnab(&["-N", "-I", s(&pcap)?])?;
    assert_eq!(run.code, Some(0), "one packet exits 0\n{}", run.dump());
    assert_eq!(
        run.stdout.lines().count(),
        1,
        "one message line\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_capture_without_sip_exits_0() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", "tests/fixtures/stun_nat_probe.pcap"])?;
    assert_eq!(
        run.code,
        Some(0),
        "a STUN-only capture exits 0\n{}",
        run.dump()
    );
    assert!(
        run.stderr.contains(" 0 SIP messages"),
        "no dialog was stored\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_count_stops_after_one_packet() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--count", "1"])?;
    assert_eq!(run.code, Some(0), "--count 1 exits 0\n{}", run.dump());
    assert_eq!(
        run.stdout.lines().count(),
        1,
        "one message line\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_dialog_limit_below_the_call_count_exits_0() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = many_dialogs(dir.path(), 5)?;
    let run = sipnab(&["-N", "-I", s(&pcap)?, "--limit", "1"])?;
    assert_eq!(
        run.code,
        Some(0),
        "a full store still exits 0\n{}",
        run.dump()
    );
    assert_eq!(
        run.stdout.lines().count(),
        5,
        "every message still prints\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_five_hundred_dialogs_are_all_reported() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = many_dialogs(dir.path(), 500)?;
    let run = sipnab(&["-N", "-I", s(&pcap)?, "--json-dialogs"])?;
    assert_eq!(run.code, Some(0), "500 dialogs exit 0\n{}", run.dump());
    let ids = dialog_ids(&run.stdout)?;
    assert_eq!(ids.len(), 500, "every dialog has its row");
    Ok(())
}

#[test]
fn run_end_gzip_input_prints_the_same_messages() -> Result<(), TestError> {
    use std::io::Write as _;
    let dir = tempfile::tempdir()?;
    let gz = dir.path().join("call.pcap.gz");
    let mut enc =
        flate2::write::GzEncoder::new(std::fs::File::create(&gz)?, flate2::Compression::fast());
    enc.write_all(&std::fs::read(SIP_CALL)?)?;
    enc.finish()?;
    let plain = sipnab(&["-N", "-I", SIP_CALL])?;
    let zipped = sipnab(&["-N", "-I", s(&gz)?])?;
    assert_eq!(
        zipped.code,
        Some(0),
        "a gzip capture exits 0\n{}",
        zipped.dump()
    );
    assert_eq!(
        zipped.stdout, plain.stdout,
        "the same messages as the plain file"
    );
    Ok(())
}

#[test]
fn run_end_directory_of_two_copies_reads_both() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    std::fs::copy(SIP_CALL, dir.path().join("a.pcap"))?;
    std::fs::copy(SIP_CALL, dir.path().join("b.pcap"))?;
    let run = sipnab(&["-N", "-I", s(dir.path())?])?;
    assert_eq!(run.code, Some(0), "a directory run exits 0\n{}", run.dump());
    assert_eq!(
        run.stdout.lines().count(),
        2 * SIP_CALL_LINES,
        "both files' messages print\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_cores_run_exits_0_with_the_report() -> Result<(), TestError> {
    let run = sipnab(&["-N", "-I", SIP_CALL, "--cores", "2", "--report"])?;
    assert_eq!(run.code, Some(0), "--cores 2 exits 0\n{}", run.dump());
    assert!(
        run.stdout.contains(SIP_CALL_ID),
        "the report names the call\n{}",
        run.dump()
    );
    Ok(())
}

#[test]
fn run_end_mcp_client_closing_its_input_exits_0() -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["--mcp", "-N", "-I", SIP_CALL])
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env_remove("SIPNAB_CONFIG")
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "an MCP run whose client input ends exits 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

/// Start an MCP stdio run over [`SIP_CALL`] whose client input stays open,
/// send it `signal` once its handlers are in place, and return its status.
#[cfg(target_os = "linux")]
fn mcp_run_stopped_by(signal: libc::c_int) -> Result<std::process::ExitStatus, TestError> {
    let args = ["--no-config", "--mcp", "-N", "-I", SIP_CALL].map(String::from);
    let mut run = held_stdin::HeldStdin::spawn(&args)?;
    run.wait_for_handlers(test_timeout(10))?;
    run.signal(signal)?;
    let (status, _) = run.wait_for_exit(test_timeout(10), "the signal")?;
    Ok(status)
}

#[cfg(target_os = "linux")]
#[test]
fn run_end_sigterm_ends_a_serving_run_with_0() -> Result<(), TestError> {
    let status = mcp_run_stopped_by(libc::SIGTERM)?;
    assert_eq!(
        status.code(),
        Some(0),
        "SIGTERM ends the run cleanly: {status}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_end_sigint_ends_a_serving_run_with_0() -> Result<(), TestError> {
    let status = mcp_run_stopped_by(libc::SIGINT)?;
    assert_eq!(
        status.code(),
        Some(0),
        "SIGINT ends the run cleanly: {status}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_end_sighup_ends_a_serving_run_with_129() -> Result<(), TestError> {
    let status = mcp_run_stopped_by(libc::SIGHUP)?;
    assert_eq!(
        status.code(),
        Some(129),
        "SIGHUP exits 129 (OPS-5): {status}"
    );
    Ok(())
}

// ── Captured text on the terminal ──────────────────────────────────────────

/// Escape sequences, C1 controls, lone CRs and bidi overrides that a sender
/// put in a header, a reason phrase or a body reach no text output as they
/// are: each would drive the terminal the output is read on.
#[test]
fn no_text_output_passes_a_senders_control_characters_on() -> Result<(), TestError> {
    const CALLER: [u8; 4] = [192, 0, 2, 1];
    const CALLEE: [u8; 4] = [192, 0, 2, 2];
    /// Each character that acts on a terminal, among text that must survive.
    const HOSTILE: &str = "p\u{1b}]0;q\u{7}r\u{9b}2Js\u{202e}t\ru\u{8}v";
    let headers = |cseq: &str| {
        format!(
            "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
             From: \"{HOSTILE}\" <sip:{HOSTILE}@example.com>;tag=1\r\n\
             To: <sip:bob@example.com>;tag=2\r\nCall-ID: id-{HOSTILE}\r\n\
             CSeq: 1 {cseq}\r\nUser-Agent: {HOSTILE}\r\n"
        )
    };
    let body = format!("one {HOSTILE}\r\ntwo\r\n");
    let invite = format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n{}Content-Type: text/plain\r\n\
         Content-Length: {}\r\n\r\n{body}",
        headers("INVITE"),
        body.len()
    );
    let refusal = format!(
        "SIP/2.0 486 {HOSTILE}\r\n{}Content-Length: 0\r\n\r\n",
        headers("INVITE")
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hostile.pcap");
    write_pcap(
        &path,
        &[
            udp_frame(CALLER, CALLEE, 5060, 5060, invite.as_bytes()),
            udp_frame(CALLEE, CALLER, 5060, 5060, refusal.as_bytes()),
        ],
    )?;
    let path = path.to_str().ok_or("a UTF-8 path")?;
    let call_id = format!("id-{HOSTILE}");
    for args in [
        &[][..],
        &["--show-empty"],
        &["--text-dump"],
        &["--group-by", "call-id"],
        &["--no-cli-print", "--report"],
        &["--no-cli-print", "--report", "--markdown"],
        &["--no-cli-print", "--analyze"],
        &["--no-cli-print", "--lint"],
        &["--call-report", &call_id],
        &["--call-report", &call_id, "--markdown"],
    ] {
        let run = sipnab(&[&["-N", "-I", path], args].concat())?;
        assert!(!run.stdout.is_empty(), "{args:?}: {}", run.dump());
        for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
            let shown = text.replace("\r\n", "\n");
            let bad = shown
                .chars()
                .find(|c| (c.is_control() && !matches!(c, '\n' | '\t')) || *c == '\u{202e}');
            assert_eq!(bad, None, "{args:?} on {stream}: {shown:?}");
        }
    }
    // The text around them is kept, line ends of the message included.
    let run = sipnab(&["-N", "-I", path])?;
    assert!(
        run.stdout.contains(
            "one p\u{fffd}]0;q\u{fffd}r\u{fffd}2Js\u{fffd}t\u{fffd}u\u{fffd}v\r\ntwo\r\n"
        ),
        "{:?}",
        run.stdout
    );
    Ok(())
}
