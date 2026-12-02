// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The real binary on command lines whose words are in the wrong place:
//! a subcommand after a global option, and an option after the capture
//! (BPF) filter (backlog CLI-SUBCOMMAND-ONLY-FIRST and
//! CLI-OPTIONS-AFTER-BPF-FILTER).
//!
//! A refusal must come before any capture opens. Every run here reads a
//! fixture file or nothing, as an ordinary user, and each refusal case
//! asserts that stderr names no device, no permission and no BPF compile:
//! before the fix these command lines reached "Failed to activate capture
//! on 'any'" or "Failed to compile BPF filter". No case runs as root, so no
//! case can open a live device even if the refusal regressed.
#![cfg(feature = "native")]

#[path = "support/run.rs"]
mod run_support;

type TestError = Box<dyn std::error::Error>;

/// A 7-message SIP call, every address an RFC 5737 one.
const FIXTURE: &str = "tests/fixtures/sip_call.pcap";

/// What a run printed and how it ended.
struct Ran {
    /// Standard output.
    stdout: String,
    /// Standard error.
    stderr: String,
    /// The exit code; `None` when a signal ended it.
    code: Option<i32>,
}

/// Run the binary with `args` under the shared test baseline, logs off.
fn sipnab(args: &[&str]) -> Result<Ran, TestError> {
    let (stdout, stderr, code) = run_support::run(args, Some("off"))?;
    Ok(Ran {
        stdout,
        stderr,
        code,
    })
}

/// Assert that `ran` is a usage refusal made before any capture opened,
/// and return its stderr.
fn refused_before_capture(args: &[&str]) -> Result<String, TestError> {
    let ran = sipnab(args)?;
    assert_eq!(
        ran.code,
        Some(2),
        "{args:?}: a usage error; stderr: {}",
        ran.stderr
    );
    for capture_text in [
        "activate capture",
        "Permission denied",
        "BPF filter",
        "Failed to open",
    ] {
        assert!(
            !ran.stderr.contains(capture_text),
            "{args:?} reached the capture path ({capture_text}): {}",
            ran.stderr
        );
    }
    assert!(
        ran.stdout.is_empty(),
        "{args:?} wrote stdout: {}",
        ran.stdout
    );
    Ok(ran.stderr)
}

/// Assert that `args` reads [`FIXTURE`] and exits 0.
fn reads_the_fixture(args: &[&str]) -> Result<(), TestError> {
    let ran = sipnab(args)?;
    assert_eq!(ran.code, Some(0), "{args:?}; stderr: {}", ran.stderr);
    Ok(())
}

// ── Subcommands after global options ───────────────────────────────────

/// `sipnab g729 status`'s report in `ran`, with the table file's directory
/// cut from its `Table file:` line: each run has a home directory of its
/// own, so only the file's name can match between two runs.
#[cfg(feature = "g729")]
fn g729_report(ran: &Ran) -> Vec<String> {
    assert!(
        ran.stdout.contains("G.729 tables:"),
        "a g729 report: {}",
        ran.stdout
    );
    ran.stdout
        .lines()
        .map(|l| match l.strip_prefix("Table file: ") {
            Some(path) => format!(
                "Table file: {}",
                path.rsplit('/').next().unwrap_or_default()
            ),
            None => l.to_string(),
        })
        .collect()
}

#[cfg(feature = "g729")]
#[test]
fn g729_status_after_no_config_runs_g729_status() -> Result<(), TestError> {
    let first = sipnab(&["g729", "-F", "status"])?;
    let after = sipnab(&["-F", "g729", "status"])?;
    assert_eq!(after.code, first.code, "same exit: {}", after.stderr);
    assert_eq!(g729_report(&after), g729_report(&first), "same report");
    assert!(!after.stderr.contains("BPF"), "{}", after.stderr);
    Ok(())
}

#[cfg(feature = "g729")]
#[test]
fn g729_status_after_a_config_file_runs_g729_status() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("sipnab.toml");
    std::fs::write(&cfg, "")?;
    let cfg = cfg.to_str().ok_or("path")?;
    let first = sipnab(&["g729", "-f", cfg, "status"])?;
    let after = sipnab(&["-f", cfg, "g729", "status"])?;
    assert_eq!(after.code, first.code, "same exit: {}", after.stderr);
    assert_eq!(g729_report(&after), g729_report(&first), "same report");
    Ok(())
}

#[cfg(feature = "g729")]
#[test]
fn g729_help_after_no_config_prints_the_g729_help() -> Result<(), TestError> {
    let ran = sipnab(&["-F", "g729", "--help"])?;
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(ran.stdout.contains("sipnab g729"), "{}", ran.stdout);
    Ok(())
}

#[cfg(feature = "api")]
#[test]
fn fleet_keygen_help_after_no_config_is_refused_with_the_command() -> Result<(), TestError> {
    let err = refused_before_capture(&["-F", "fleet", "keygen", "--help"])?;
    assert!(err.contains("`fleet` is a subcommand"), "{err}");
    assert!(err.contains("run `sipnab fleet keygen --help`"), "{err}");
    Ok(())
}

#[test]
fn g729_after_no_tui_is_refused_before_capture() -> Result<(), TestError> {
    let err = refused_before_capture(&["-F", "-N", "g729", "status"])?;
    assert!(err.contains("`-N`"), "{err}");
    assert!(err.contains("run `sipnab g729 -F status`"), "{err}");
    Ok(())
}

#[test]
fn fleet_after_an_input_file_is_refused_before_capture() -> Result<(), TestError> {
    // The repro filed as CLI-SUBCOMMAND-ONLY-FIRST; `-F` is the first
    // option fleet does not take.
    let err = refused_before_capture(&["-F", "-I", FIXTURE, "fleet", "inventory", "--hosts", "x"])?;
    assert!(err.contains("`fleet` is a subcommand"), "{err}");
    assert!(
        err.contains("run `sipnab fleet inventory --hosts x`"),
        "{err}"
    );
    Ok(())
}

#[test]
fn a_subcommand_after_double_dash_is_refused_before_capture() -> Result<(), TestError> {
    let err = refused_before_capture(&["-F", "-N", "-I", FIXTURE, "--", "g729", "status"])?;
    assert!(err.contains("run `sipnab g729 status`"), "{err}");
    Ok(())
}

#[test]
fn help_before_a_subcommand_prints_the_capture_help() -> Result<(), TestError> {
    let ran = sipnab(&["--help", "g729"])?;
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(ran.stdout.contains("BPF_FILTER"), "the capture help");
    Ok(())
}

// ── Options after the capture filter ───────────────────────────────────

#[test]
fn an_input_file_after_the_filter_is_refused_before_capture() -> Result<(), TestError> {
    let err = refused_before_capture(&["-F", "-N", "udp", "-I", FIXTURE])?;
    assert!(err.contains("`-I`"), "{err}");
    assert!(err.contains("put options before the filter"), "{err}");
    Ok(())
}

#[test]
fn quiet_after_the_filter_is_refused_before_capture() -> Result<(), TestError> {
    let err = refused_before_capture(&["-F", "-I", FIXTURE, "-N", "udp", "-q"])?;
    assert!(err.contains("`-q`"), "{err}");
    Ok(())
}

#[test]
fn a_long_option_after_the_filter_is_refused_before_capture() -> Result<(), TestError> {
    let err =
        refused_before_capture(&["-F", "-I", FIXTURE, "-N", "udp", "port", "5060", "--quiet"])?;
    assert!(err.contains("`--quiet`"), "{err}");
    assert!(err.contains("`udp port 5060`"), "{err}");
    Ok(())
}

#[test]
fn an_unknown_flag_gets_no_tip_to_put_it_in_the_filter() -> Result<(), TestError> {
    let ran = sipnab(&["-F", "--check-config"])?;
    assert_eq!(ran.code, Some(2), "{}", ran.stderr);
    assert!(ran.stderr.contains("--check-config"), "{}", ran.stderr);
    assert!(!ran.stderr.contains("as a value"), "{}", ran.stderr);
    Ok(())
}

// ── Filters that keep working ──────────────────────────────────────────

#[test]
fn an_unquoted_filter_reads_the_file() -> Result<(), TestError> {
    reads_the_fixture(&["-F", "-I", FIXTURE, "-N", "-q", "udp", "port", "5060"])
}

#[test]
fn a_quoted_filter_reads_the_file() -> Result<(), TestError> {
    reads_the_fixture(&["-F", "-I", FIXTURE, "-N", "-q", "udp port 5060"])
}

#[test]
fn a_port_range_filter_reads_the_file() -> Result<(), TestError> {
    reads_the_fixture(&[
        "-F",
        "-I",
        FIXTURE,
        "-N",
        "-q",
        "udp",
        "portrange",
        "5060-5080",
    ])
}

#[test]
fn a_negated_network_filter_reads_the_file() -> Result<(), TestError> {
    reads_the_fixture(&[
        "-F",
        "-I",
        FIXTURE,
        "-N",
        "-q",
        "not",
        "(",
        "src",
        "net",
        "198.51.100.0/24",
        ")",
    ])
}

#[test]
fn a_filter_after_double_dash_reads_the_file() -> Result<(), TestError> {
    reads_the_fixture(&["-F", "-I", FIXTURE, "-N", "-q", "--", "udp"])
}

#[test]
fn an_arithmetic_filter_with_a_lone_minus_reads_the_file() -> Result<(), TestError> {
    reads_the_fixture(&["-F", "-I", FIXTURE, "-N", "-q", "len - 20 > 0"])
}
