// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `--problems --report` says why each call is listed.
//!
//! The sentences themselves are tested in `src/sip/problems.rs`; these drive
//! the binary for what the run adds: who called whom and when, where the list
//! stands, and which choices of calls print it.
#![cfg(feature = "native")]

use std::process::Command;

type TestError = Box<dyn std::error::Error>;

/// The heading of the list.
const HEADING: &str = "Why these calls are listed:";

/// Standard output of a report on `capture` with `args`.
fn report(capture: &str, args: &[&str]) -> Result<String, TestError> {
    let output = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pcap-samples"))
        .args(["--no-config", "-N", "-I", capture, "--report"])
        .arg("--no-cli-print")
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// What stands from the heading of the list on.
fn list(report: &str) -> Option<&str> {
    report.find(HEADING).map(|at| &report[at..])
}

/// Each failed call of the sample, with its people, its time, its whole
/// Call-ID and the answer that ended it.
#[test]
fn each_listed_call_has_its_people_its_time_and_its_reason() -> Result<(), TestError> {
    let text = report("sip-problem-call.pcap", &["--problems"])?;
    assert_eq!(
        list(&text),
        Some(
            "Why these calls are listed:\n\
             carol -> dave, 22:13:23, busy-3a2b1c@192.0.2.30\n  \
             - The call failed: 486 Busy Here (packet sip-problem-call.pcap#7)\n\
             erin -> frank, 22:13:26, decline-7c6d5e@198.51.100.30\n  \
             - The call failed: 603 Decline (packet sip-problem-call.pcap#11)\n\
             grace -> heidi, 22:13:29, notfound-1b2c3d@203.0.113.30\n  \
             - The call failed: 404 Not Found (packet sip-problem-call.pcap#15)\n\
             ivan -> judy, 22:13:32, unavail-4e5f60@192.0.2.50\n  \
             - The call failed: 503 Service Unavailable (packet sip-problem-call.pcap#19)\n"
        ),
        "{text}"
    );
    Ok(())
}

/// A completed call that is listed for its audio says so. The table shows
/// `Completed 200` and no reason.
#[test]
fn a_completed_call_is_explained_by_its_loss() -> Result<(), TestError> {
    let text = report("Asterisk_ZFONE_XLITE.pcap", &["--problems"])?;
    let list = list(&text).ok_or("a list")?;
    assert!(
        list.contains(
            "  - Loss 64.3 %, bad from 5 %: RTP 192.168.10.41:64508 -> 192.168.10.40:49848, \
             369 of 574 packets missing"
        ),
        "{list}"
    );
    Ok(())
}

/// The name of the filter prints the list as the flag does; another choice of
/// calls is its own reason, and a run without a choice has none to give.
#[test]
fn only_the_problems_filter_prints_the_list() -> Result<(), TestError> {
    let capture = "sip-problem-call.pcap";
    let by_flag = report(capture, &["--problems"])?;
    assert_eq!(
        report(capture, &["--filter", "problems"])?,
        by_flag,
        "the filter's name chooses and explains as the flag does"
    );
    for args in [&[][..], &["--filter", "state == 'Failed'"], &["--one-way"]] {
        let text = report(capture, args)?;
        assert!(list(&text).is_none(), "{args:?}: {text}");
    }
    Ok(())
}

/// The tables are the ones another choice of the same calls prints: the list
/// comes after them and changes nothing in them.
#[test]
fn the_tables_stay_as_they_are() -> Result<(), TestError> {
    let capture = "sip-problem-call.pcap";
    let text = report(capture, &["--problems"])?;
    let tables = report(capture, &["--filter", "state == 'Failed'"])?;
    let before = text.split(HEADING).next().ok_or("the tables")?;
    assert_eq!(
        before.trim_end(),
        tables.trim_end(),
        "the list changes nothing in the tables above it"
    );
    Ok(())
}

/// `--markdown` writes the list as a list.
#[test]
fn markdown_gets_a_nested_list() -> Result<(), TestError> {
    let text = report("sip-problem-call.pcap", &["--problems", "--markdown"])?;
    assert!(
        text.contains(
            "\n\nWhy these calls are listed:\n\n\
             - carol -> dave, 22:13:23, busy-3a2b1c@192.0.2.30\n  \
             - The call failed: 486 Busy Here"
        ),
        "{text}"
    );
    Ok(())
}
