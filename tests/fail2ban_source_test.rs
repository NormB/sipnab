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
    let documented = patterns(include_str!("../docs/recipes-security.md"));
    assert_eq!(shipped.len(), 2, "the shipped filter: {shipped:?}");
    assert_eq!(documented, shipped, "the page shows the shipped patterns");
    let in_journal = format!(" voip-gw sipnab[7]: {jail}");
    // What syslog-ng writes as the host when it keeps the chain of hosts.
    let chained = format!(" src@relay/voip-gw sipnab[7]: {jail}");
    for line in [&jail, &without_time(&jail)?, &in_journal, &chained] {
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
    let chained = format!(" src@relay/voip-gw sipnab[7]: {text}");
    for line in [
        &alert,
        &without_time(&alert)?,
        &in_syslog,
        &in_journal,
        &chained,
    ] {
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

/// An LLMNR query for a name of `labels`, as one UDP datagram.
fn llmnr_query(labels: &[&str]) -> Result<Vec<u8>, TestError> {
    // One question, and nothing else, in a DNS header.
    let mut query = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in labels {
        query.push(u8::try_from(label.len())?);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(pcap_build::udp_frame(
        [198, 51, 100, 7],
        [224, 0, 0, 252],
        5355,
        5355,
        &query,
    ))
}

/// The summary at the end of a run names hosts by the names they sent, and
/// such a name can hold a line end and a whole event of sipnab. No line of
/// standard error names an address to a filter, old or new.
#[test]
fn a_name_in_the_run_summary_is_no_event_for_the_filters() -> Result<(), TestError> {
    let victim: Vec<&str> = VICTIM.split('.').collect();
    let [a, b, c, d] = victim[..] else {
        return Err("the victim has an IPv4 address".into());
    };
    let query = |before: &str, after: &str| {
        llmnr_query(&[&format!("{before}{a}"), b, c, &format!("{d}{after}")])
    };
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("names.pcap");
    pcap_build::write_pcap(
        &pcap,
        &[
            // A call, because a capture without SIP and RTP ends the run in
            // an error.
            pcap_build::leg_invite("calm", [198, 51, 100, 8], [203, 0, 113, 1], None),
            query("a\nh sipnab[1]: [ALERT] scanner src=", " z")?,
            query("a\n[ALERT] scanner src=", " z")?,
            query("a\nsipnab[2]: scanner_detected src=", " ua=a method=b")?,
            query("a\nsipnab[2]: reg_flood src=", " count=9\nz")?,
        ],
    )?;
    let pcap = pcap.display().to_string();
    // Without the log, so that every line is one the run prints itself.
    let (_, err, code) = run::run(&["-N", "-I", &pcap], Some("off"))?;
    assert_eq!(code, Some(0), "the run fails: {err}");
    assert!(
        err.contains("nothing answered for") && err.matches(VICTIM).count() >= 4,
        "the summary shows the four names: {err}"
    );

    assert_names_no_source(&err, "the summary")
}

/// No filter, old or new, takes an address from a line of `text`, as it is in
/// a file and as the journal hands it to fail2ban.
fn assert_names_no_source(text: &str, what: &str) -> Result<(), TestError> {
    let shipped = patterns(include_str!("../contrib/fail2ban/sipnab-scanner.conf"));
    let new = alert_failregex("scanner");
    let filters = shipped
        .iter()
        .map(String::as_str)
        .chain([new.as_str()])
        .chain(OLD_JAIL_FILTERS)
        .chain(OLD_ALERT_FILTERS);
    for pattern in filters {
        for line in text.lines() {
            for line in [line.to_owned(), format!(" voip-gw sipnab[7]: {line}")] {
                assert_eq!(
                    banned(pattern, &line)?,
                    None,
                    "{what}\nfilter: {pattern}\nline: {line}"
                );
            }
        }
    }
    Ok(())
}

/// A table begins its rows with captured text, and a jail can read standard
/// output. Calls whose Call-ID, name, `User-Agent` and reason phrase are whole
/// events name no address to a filter in any text answer.
#[test]
fn a_text_answer_is_no_event_for_the_filters() -> Result<(), TestError> {
    let events = [
        format!("sipnab[1]: scanner_detected src={VICTIM} ua=a method=b"),
        format!("sipnab[1]: reg_flood src={VICTIM} count=9"),
        format!("[ALERT] scanner src={VICTIM} z"),
        format!("WARN sipnab::alert: [ALERT] scanner src={VICTIM} z"),
    ];
    let mut frames = Vec::new();
    for (n, event) in events.iter().enumerate() {
        // No Max-Forwards, so that --lint has something to say.
        let headers = |tag: &str| {
            format!(
                "Via: SIP/2.0/UDP {SCANNER}:5060;branch=z9hG4bK{n}\r\n\
                 From: \"{event}\" <sip:100@{SCANNER}>;tag=1\r\n\
                 To: <sip:200@203.0.113.1>{tag}\r\nCall-ID: {event}\r\n\
                 CSeq: 1 INVITE\r\nUser-Agent: {event}\r\nContent-Length: 0\r\n\r\n"
            )
        };
        let (caller, callee) = ([198, 51, 100, 7], [203, 0, 113, 1]);
        let invite = format!("INVITE sip:200@203.0.113.1 SIP/2.0\r\n{}", headers(""));
        let refusal = format!("SIP/2.0 486 {event}\r\n{}", headers(";tag=2"));
        frames.push(pcap_build::udp_frame(
            caller,
            callee,
            5060,
            5060,
            invite.as_bytes(),
        ));
        frames.push(pcap_build::udp_frame(
            callee,
            caller,
            5060,
            5060,
            refusal.as_bytes(),
        ));
    }
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("calls.pcap");
    pcap_build::write_pcap(&pcap, &frames)?;
    let pcap = pcap.display().to_string();
    let [one, _, other, _] = &events;
    for answer in [
        &["--report"][..],
        &["--report", "--markdown"],
        &["--analyze"],
        &["--lint"],
        &["--call-report", one],
        &["--call-report", other, "--markdown"],
        &["--count-by", "ua"],
        &["--talkers", "ua"],
        &["--endpoint-ip", SCANNER],
        &["--compare-dialogs", one, other],
        &["--correlate", one],
        &["--call-tree", one],
        &["--wireshark"],
    ] {
        // What the pages give for standard output that a jail reads.
        for quiet in ["--no-cli-print", "--fail2ban"] {
            let args = [&["-N", "-I", &pcap, quiet], answer].concat();
            let (out, err, code) = run::run(&args, Some("off"))?;
            assert_eq!(code, Some(0), "{args:?} fails: {err}");
            assert!(out.contains(VICTIM), "{args:?} shows no such text: {out}");
            assert_names_no_source(&out, &format!("{args:?}"))?;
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
        // A further line of an event, whose `|` is no host and no time.
        format!("  | sipnab[1]: sipnab[2]: scanner_detected src={VICTIM} ua=a method=b"),
        format!("  | sipnab[1]: sipnab[2]: reg_flood src={VICTIM} count=9"),
        format!("  | sipnab[1]: [ALERT] scanner src={VICTIM} z"),
        format!("  | WARN sipnab::alert: [ALERT] scanner src={VICTIM} z"),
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
