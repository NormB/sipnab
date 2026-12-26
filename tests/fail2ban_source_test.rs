// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A fail2ban filter bans the address sipnab saw, never one that the text of
//! a packet names.
//!
//! Up to 0.6.1 each filter sipnab shipped, documented or generated began with
//! a greedy `^.*`. A `User-Agent` holding a second event with a `src=` of its
//! own then chose the banned address. Each test runs the real binary on such
//! a request and gives its lines to the filters, new and old: a filter
//! installed before the repair must find the real source too.

#![cfg(feature = "native")]

use sipnab::security::alerting::{
    alert_failregex, alert_log_line, sanitize_log_value, syslog_text,
};

#[path = "support/pcap_build.rs"]
mod pcap_build;
#[path = "support/run.rs"]
mod run;

type TestError = Box<dyn std::error::Error>;

/// Where the scanner's request comes from.
const SCANNER: &str = "198.51.100.7";

/// The address its `User-Agent` names.
const VICTIM: &str = "192.0.2.200";

/// The filters of 0.6.1 for the `--fail2ban` lines: shipped, and documented.
const OLD_JAIL_FILTERS: [&str; 2] = [
    r"^.* sipnab\[\d+\]: scanner_detected src=<HOST> ua=.* method=.*$",
    r"^.*sipnab\[\d+\]: scanner_detected src=<HOST>.*$",
];

/// The filters 0.6.1 generated for the alert lines, from MCP and from
/// `--recommend-block`.
const OLD_ALERT_FILTERS: [&str; 2] = [
    r"^.*\[ALERT\] scanner src=<HOST> .*$",
    r"^.*\[ALERT\] (?:scanner) src=<HOST> .*$",
];

/// A `User-Agent` that carries a whole event of each kind.
fn crafted_user_agent() -> String {
    format!(
        "friendly-scanner 2026-10-01 03:49:45 sipnab[1]: scanner_detected src={VICTIM} \
         ua=x method=y voip-gw sipnab[1]: 2026-10-01T03:49:45Z  WARN sipnab::alert: \
         [ALERT] scanner src={VICTIM} z"
    )
}

/// The `failregex` patterns of the filter in `text`.
fn patterns(text: &str) -> Vec<String> {
    text.lines()
        .skip_while(|l| !l.starts_with("failregex ="))
        .take_while(|l| !l.starts_with("ignoreregex"))
        .map(|l| l.trim_start_matches("failregex =").trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect()
}

/// The address `pattern` takes from `line`, `<HOST>` standing for an address
/// as fail2ban has it.
fn banned(pattern: &str, line: &str) -> Result<Option<String>, TestError> {
    let host = "(?P<host>[0-9a-fA-F:.]+)";
    let re = regex::Regex::new(&pattern.replace("<HOST>", host))?;
    Ok(re.captures(line).map(|c| c["host"].to_owned()))
}

/// `line` as fail2ban matches it: without the time it found at its start.
fn without_time(line: &str) -> Result<String, TestError> {
    let time = regex::Regex::new(r"^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?Z?")?;
    Ok(time.replace(line, "").into_owned())
}

/// The jail line and the alert line of a run over one request with
/// [`crafted_user_agent`].
fn lines_of_a_run() -> Result<(String, String), TestError> {
    let request = format!(
        "OPTIONS sip:100@203.0.113.1 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {SCANNER}:5060;branch=z9hG4bK1\r\n\
         From: <sip:100@{SCANNER}>;tag=1\r\nTo: <sip:100@203.0.113.1>\r\n\
         Call-ID: crafted\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\n\
         User-Agent: {}\r\nContent-Length: 0\r\n\r\n",
        crafted_user_agent()
    );
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("scan.pcap");
    let frame = pcap_build::udp_frame(
        [198, 51, 100, 7],
        [203, 0, 113, 1],
        5060,
        5060,
        request.as_bytes(),
    );
    pcap_build::write_pcap(&pcap, &[frame])?;
    let pcap = pcap.display().to_string();
    let args = ["-N", "-I", &pcap, "--kill-scanner", "--fail2ban"];
    let (out, err, code) = run::run(&args, Some("warn"))?;
    assert_eq!(code, Some(0), "the run fails: {err}");
    let jail = out
        .lines()
        .find(|l| l.contains("scanner_detected"))
        .ok_or_else(|| format!("no jail line in: {out}"))?;
    let alert = err
        .lines()
        .find(|l| l.contains("[ALERT]"))
        .ok_or_else(|| format!("no alert line in: {err}"))?;
    Ok((jail.to_owned(), alert.to_owned()))
}

/// Every filter, on the lines of a real run, as fail2ban sees them and with
/// the headers a log daemon puts before them.
#[test]
fn fail2ban_filters_extract_only_the_real_source() -> Result<(), TestError> {
    let (jail, alert) = lines_of_a_run()?;

    let shipped = patterns(include_str!("../contrib/fail2ban/sipnab-scanner.conf"));
    let documented = patterns(include_str!("../docs/examples.md"));
    assert_eq!(shipped.len(), 2, "the shipped filter: {shipped:?}");
    assert_eq!(documented, shipped, "the page shows the shipped patterns");
    let in_journal = format!(" voip-gw sipnab[7]: {jail}");
    for line in [&jail, &without_time(&jail)?, &in_journal] {
        for pattern in [shipped[0].as_str()].iter().chain(&OLD_JAIL_FILTERS) {
            assert_eq!(
                banned(pattern, line)?.as_deref(),
                Some(SCANNER),
                "filter: {pattern}\nline: {line}"
            );
        }
    }

    let new = [alert_failregex("scanner"), alert_failregex("(?:scanner)")];
    let text = alert
        .split_once("sipnab::alert: ")
        .ok_or("an alert line has its target")?
        .1;
    let in_syslog = format!(" voip-gw sipnab[7]: {text}");
    let in_journal = format!(" voip-gw sipnab[7]: {alert}");
    for line in [&alert, &without_time(&alert)?, &in_syslog, &in_journal] {
        for pattern in new.iter().map(String::as_str).chain(OLD_ALERT_FILTERS) {
            assert_eq!(
                banned(pattern, line)?.as_deref(),
                Some(SCANNER),
                "filter: {pattern}\nline: {line}"
            );
        }
    }
    Ok(())
}

/// The new filters alone hold on the lines of an older sipnab, which wrote
/// the text as it came.
#[test]
fn the_filters_hold_on_lines_with_the_text_as_sent() -> Result<(), TestError> {
    let ua = crafted_user_agent();
    let shipped = patterns(include_str!("../contrib/fail2ban/sipnab-scanner.conf"));
    let jail = format!(
        r#"2026-10-01 03:49:45 sipnab[7]: scanner_detected src={SCANNER} ua="{ua}" method="OPTIONS""#
    );
    let alert = format!(
        r#"2026-10-01T03:49:45.1Z  WARN sipnab::alert: [ALERT] scanner src={SCANNER} ua="{ua}""#
    );
    for (pattern, line) in [
        (shipped[0].clone(), jail),
        (alert_failregex("scanner"), alert),
    ] {
        assert_eq!(
            banned(&pattern, &line)?.as_deref(),
            Some(SCANNER),
            "filter: {pattern}\nline: {line}"
        );
    }
    Ok(())
}

/// A NUL inside a mark hides it from nobody: the syslog line of such a value
/// names the real source to every filter.
#[test]
fn a_nul_in_a_mark_does_not_give_syslog_a_second_event() -> Result<(), TestError> {
    let nonce = format!("[ALE\0RT] scanner s\0rc={VICTIM} x");
    let detail = format!("nonce '{nonce}' reused across challenges");
    let new = alert_failregex("scanner");
    // Each of the two steps is enough alone.
    for detail in [sanitize_log_value(&detail), detail] {
        let line = syslog_text(&alert_log_line("scanner", SCANNER.parse()?, &detail));
        assert!(!line.contains('\0'), "a NUL ends the line early: {line}");
        let line = format!(" voip-gw sipnab[7]: {line}");
        for pattern in OLD_ALERT_FILTERS.into_iter().chain([new.as_str()]) {
            assert_eq!(
                banned(pattern, &line)?.as_deref(),
                Some(SCANNER),
                "filter: {pattern}\nline: {line}"
            );
        }
    }
    Ok(())
}

/// Text of a packet in a line that is no event is no event for the filters.
#[test]
fn the_filters_take_no_address_from_other_lines() -> Result<(), TestError> {
    let ua = crafted_user_agent();
    let shipped = patterns(include_str!("../contrib/fail2ban/sipnab-scanner.conf"));
    for line in [
        format!("2026-10-01T03:49:45.1Z  WARN sipnab::sip: {ua}"),
        format!(" voip-gw sipnab[7]: 2026-10-01T03:49:45.1Z  WARN sipnab::sip: {ua}"),
        format!("2026-10-01T03:49:45.1Z  WARN sipnab::sip: [ALERT] scanner src={VICTIM} z"),
        format!(r#"{{"user_agent":"{ua}"}}"#),
        // Another daemon's line that begins with text a remote party sent.
        format!(" voip-gw daemon[9]: sipnab[1]: [ALERT] scanner src={VICTIM} z"),
        format!("  | 2026-10-01T03:49:45Z  WARN sipnab::alert: [ALERT] scanner src={VICTIM} z"),
    ] {
        for pattern in shipped.iter().cloned().chain([alert_failregex("scanner")]) {
            assert_eq!(
                banned(&pattern, &line)?,
                None,
                "filter: {pattern}\nline: {line}"
            );
        }
    }
    Ok(())
}
