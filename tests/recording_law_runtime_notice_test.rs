// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The notice a run prints when it keeps, writes, decrypts or forwards call
//! audio or call content (`src/app/recording_law.rs`).
//!
//! - It is on stderr and never on stdout.
//! - It is printed once for each user: the first run records it under the XDG
//!   state directory, and the next run prints nothing.
//! - The environment variable and the config key each stop it, and leave no
//!   record.
//! - A run that handles signaling alone prints nothing and records nothing.
//! - `--help`, the man page and the CLI reference say what it says.
//!
//! `.cargo/config.toml` acknowledges the notice for every test process, so
//! each run here removes that variable and names a state directory of its
//! own.

use std::path::Path;
use std::process::{Command, Output};

type TestError = Box<dyn std::error::Error>;

/// A capture with one call and its audio.
const CAPTURE: &str = "tests/pcap-samples/sip-rtp-g711.pcap";
/// The Call-ID of that call.
const CALL_ID: &str = "1-1966@10.0.2.20";
/// The variable that acknowledges the notice.
const ACK_ENV: &str = "SIPNAB_RECORDING_LAW_ACKNOWLEDGED";
/// The first line of the notice.
const HEADING: &str = "sipnab: Check the law before you capture calls.";
/// The record of a printed notice, under the state directory.
const RECORD: &str = "sipnab/recording-law-notice-shown";

/// Run sipnab in `dir` with `args`, with `dir/state` as the state directory,
/// `dir` as the home directory and no acknowledgment but what `env` gives.
fn run(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Result<Output, TestError> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sipnab"));
    cmd.current_dir(dir)
        .args(args)
        .env_remove(ACK_ENV)
        .env_remove("SIPNAB_LOG")
        .env_remove("SIPNAB_CONFIG")
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("NO_COLOR", "1")
        .envs(env.iter().copied());
    Ok(cmd.output()?)
}

/// The capture's path, absolute, as a string.
fn capture() -> Result<String, TestError> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(CAPTURE)
        .to_str()
        .ok_or("the capture path is not UTF-8")?
        .to_owned())
}

/// A run that writes one call's audio to a WAV file named `wav`.
fn export_audio<'a>(capture: &'a str, wav: &'a str) -> [&'a str; 10] {
    [
        "-N",
        "-F",
        "-I",
        capture,
        "--export-audio",
        CALL_ID,
        "--export-audio-out",
        wav,
        "--no-cli-print",
        "--quiet",
    ]
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The first run that writes call audio prints the notice on stderr alone and
/// records it; the second prints nothing.
#[test]
fn the_notice_is_printed_once_on_stderr_and_recorded() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let capture = capture()?;

    let first = run(dir.path(), &export_audio(&capture, "a.wav"), &[])?;
    assert!(first.status.success(), "{}", text(&first.stderr));
    let stderr = text(&first.stderr);
    for part in [
        HEADING,
        "This run writes call audio to a file (--export-audio).",
        "Capturing or recording calls is regulated.",
        "You are responsible for determining",
        "https://sipnab.com/docs/recording-law/",
        "not legal advice",
        "SIPNAB_RECORDING_LAW_ACKNOWLEDGED=1",
        "recording_law_acknowledged = true under [capture]",
        "It does not make a capture or a recording",
    ] {
        assert!(stderr.contains(part), "stderr lacks {part:?}:\n{stderr}");
    }
    let stdout = text(&first.stdout);
    assert!(
        stdout.starts_with("Exported ") && !stdout.contains("Check the law"),
        "stdout carries the export summary and no word of the notice:\n{stdout}"
    );
    assert!(
        dir.path().join("state").join(RECORD).is_file(),
        "the first run left no record under the state directory"
    );

    let second = run(dir.path(), &export_audio(&capture, "b.wav"), &[])?;
    assert!(second.status.success(), "{}", text(&second.stderr));
    assert!(
        !text(&second.stderr).contains(HEADING),
        "the second run printed the notice again:\n{}",
        text(&second.stderr)
    );
    assert_eq!(
        text(&second.stdout).replace("b.wav", "a.wav"),
        stdout,
        "the notice changed what the run writes to stdout"
    );
    Ok(())
}

/// Without `XDG_STATE_HOME` the record goes under `~/.local/state`.
#[test]
fn the_record_falls_back_to_the_home_directory() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let capture = capture()?;
    let out = run(
        dir.path(),
        &export_audio(&capture, "a.wav"),
        &[("XDG_STATE_HOME", "")],
    )?;
    assert!(text(&out.stderr).contains(HEADING), "{}", text(&out.stderr));
    assert!(
        dir.path().join(".local/state").join(RECORD).is_file(),
        "no record under ~/.local/state"
    );
    Ok(())
}

/// A JSON run that keeps audio writes JSON alone to stdout: the notice does
/// not reach a machine-readable output.
#[test]
fn machine_readable_output_does_not_carry_the_notice() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let capture = capture()?;
    let out = run(
        dir.path(),
        &[
            "-N",
            "-F",
            "-I",
            &capture,
            "--retain-audio",
            "--json-dialogs",
        ],
        &[],
    )?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains(HEADING) && stderr.contains("This run keeps call audio (--retain-audio)."),
        "{stderr}"
    );
    let stdout = text(&out.stdout);
    let mut lines = 0;
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        serde_json::from_str::<serde_json::Value>(line)
            .map_err(|e| format!("a stdout line is not JSON ({e}): {line}"))?;
        lines += 1;
    }
    assert!(lines > 0, "the run wrote no JSON");
    Ok(())
}

/// The environment variable stops the notice, and leaves no record: an
/// acknowledgment is not a notice that was printed.
#[test]
fn the_environment_variable_acknowledges_the_notice() -> Result<(), TestError> {
    let capture = capture()?;
    for value in ["1", "true"] {
        let dir = tempfile::tempdir()?;
        let out = run(
            dir.path(),
            &export_audio(&capture, "a.wav"),
            &[(ACK_ENV, value)],
        )?;
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(
            !text(&out.stderr).contains(HEADING),
            "{ACK_ENV}={value} did not stop the notice"
        );
        assert!(
            !dir.path().join("state").exists(),
            "an acknowledged run wrote under the state directory"
        );
    }
    // `0` is not an acknowledgment.
    let dir = tempfile::tempdir()?;
    let out = run(
        dir.path(),
        &export_audio(&capture, "a.wav"),
        &[(ACK_ENV, "0")],
    )?;
    assert!(
        text(&out.stderr).contains(HEADING),
        "{ACK_ENV}=0 stopped the notice"
    );
    Ok(())
}

/// The config key stops the notice as the variable does, and `false` does
/// not.
#[test]
fn the_config_key_acknowledges_the_notice() -> Result<(), TestError> {
    let capture = capture()?;
    for (value, printed) in [("true", false), ("false", true)] {
        let dir = tempfile::tempdir()?;
        let config = dir.path().join("sipnab.toml");
        std::fs::write(
            &config,
            format!("[capture]\nrecording_law_acknowledged = {value}\n"),
        )?;
        let config = config.to_str().ok_or("the config path is not UTF-8")?;
        let out = run(
            dir.path(),
            &[
                "-N",
                "-f",
                config,
                "-I",
                &capture,
                "--retain-audio",
                "--report",
            ],
            &[],
        )?;
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert_eq!(
            text(&out.stderr).contains(HEADING),
            printed,
            "recording_law_acknowledged = {value}:\n{}",
            text(&out.stderr)
        );
        assert_eq!(
            dir.path().join("state").join(RECORD).exists(),
            printed,
            "recording_law_acknowledged = {value}: the record follows the notice"
        );
    }
    Ok(())
}

/// A run that reads signaling and measures RTP, and keeps no audio, prints no
/// notice and writes no record. `--no-rtp` takes the audio out of a `-O` run.
#[test]
fn a_run_that_keeps_no_call_audio_prints_nothing() -> Result<(), TestError> {
    let capture = capture()?;
    for args in [
        vec!["-N", "-F", "-I", &capture, "--report"],
        vec!["-N", "-F", "-I", &capture, "--json"],
        vec![
            "-N",
            "-F",
            "-I",
            &capture,
            "--no-rtp",
            "-O",
            "signaling.pcap",
        ],
    ] {
        let dir = tempfile::tempdir()?;
        let out = run(dir.path(), &args, &[])?;
        assert!(out.status.success(), "{args:?}: {}", text(&out.stderr));
        assert!(
            !text(&out.stderr).contains("Check the law"),
            "{args:?} printed the notice:\n{}",
            text(&out.stderr)
        );
        assert!(
            !dir.path().join("state").exists() && !dir.path().join(".local").exists(),
            "{args:?} wrote a record"
        );
    }
    Ok(())
}

/// Each kind of run the notice is for says which it is.
#[test]
fn the_notice_names_what_the_run_does() -> Result<(), TestError> {
    let capture = capture()?;
    let keys = tempfile::NamedTempFile::new()?;
    let keys = keys.path().to_str().ok_or("the key path is not UTF-8")?;
    let mut runs = vec![(
        vec!["-N", "-F", "-I", &capture, "-O", "copy.pcap", "--quiet"],
        "This run writes the packets it captures, call audio included, to a file (-O).",
    )];
    // A build without `tls` refuses the flag before any run starts.
    if cfg!(feature = "tls") {
        runs.push((
            vec!["-N", "-F", "-I", &capture, "--srtp-keys", keys, "--quiet"],
            "This run decrypts calls (--srtp-keys).",
        ));
    }
    for (args, does) in runs {
        let dir = tempfile::tempdir()?;
        let out = run(dir.path(), &args, &[])?;
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains(HEADING) && stderr.contains(does),
            "{args:?} did not say {does:?}:\n{stderr}"
        );
    }
    Ok(())
}

/// `-h` and `--help` end with LEGAL, and each flag the notice answers to
/// points there.
#[test]
fn help_says_what_the_notice_says() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let short = text(&run(dir.path(), &["-h"], &[])?.stdout);
    let long = text(&run(dir.path(), &["--help"], &[])?.stdout);
    for (name, help) in [("-h", &short), ("--help", &long)] {
        let legal = help
            .split_once("\nLEGAL:\n")
            .map(|(_, rest)| rest)
            .ok_or_else(|| format!("{name} has no LEGAL section"))?;
        for part in [
            "Capturing or recording calls is regulated.",
            "You are responsible for",
            "https://sipnab.com/docs/recording-law/",
            "not legal advice",
        ] {
            assert!(legal.contains(part), "{name}: LEGAL lacks {part:?}");
        }
    }
    let legal = long.split_once("\nLEGAL:\n").map_or("", |(_, rest)| rest);
    for part in [
        "on stderr, once for each user",
        "SIPNAB_RECORDING_LAW_ACKNOWLEDGED=1",
        "recording_law_acknowledged = true",
        "does not make a capture or a recording lawful",
    ] {
        assert!(legal.contains(part), "--help: LEGAL lacks {part:?}");
    }
    // Each flag's own help, from its header to the next flag's.
    for flag in [
        "-O, --output <FILE>",
        "--export-audio <CALL-ID>",
        "--retain-audio",
        "-k, --tls-key <FILE>",
        "--keylog <FILE>",
        "--keylog-fd <N>",
        "--dtls-keylog <FILE>",
        "--srtp-keys <FILE>",
        "--uprobe-tls",
        "--mcp-allow-tls-capture",
        "--vcon-forward <SPOOL_DIR>",
        "--vcon-fetch <UUID>...",
        "--vcon-audio-fetch <FILE>",
    ] {
        let header = format!("  {flag}\n");
        let at = long
            .find(&header)
            .ok_or_else(|| format!("--help has no entry {flag:?}"))?;
        // An empty line ends an entry; its paragraphs are parted by a line
        // of spaces.
        let entry = &long[at + header.len()..];
        let entry = &entry[..entry.find("\n\n").unwrap_or(entry.len())];
        assert!(
            entry.contains("The law regulates capturing or recording calls: see LEGAL"),
            "the help of {flag} does not point at LEGAL:\n{entry}"
        );
    }
    Ok(())
}

/// The man page has a LEGAL section that names the page, the record and both
/// acknowledgments, and the CLI reference shows the notice as the binary
/// prints it.
#[test]
fn the_man_page_and_the_reference_document_the_notice() -> Result<(), TestError> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let man = std::fs::read_to_string(root.join("man/sipnab.1"))?.replace("\\-", "-");
    let legal = man
        .split_once("\n.SH LEGAL\n")
        .and_then(|(_, rest)| rest.split_once("\n.SH "))
        .map(|(section, _)| section.replace('\n', " "))
        .ok_or("man/sipnab.1 has no LEGAL section")?;
    for part in [
        "Capturing or recording calls is regulated.",
        "You are responsible for determining that yours is lawful before you start.",
        "https://sipnab.com/docs/recording-law/",
        "It is not legal advice.",
        "on standard error, never on standard output, once for each user",
        "recording-law-notice-shown",
        "SIPNAB_RECORDING_LAW_ACKNOWLEDGED",
        "recording_law_acknowledged = true",
        "It does not make a capture or a recording lawful.",
    ] {
        assert!(legal.contains(part), "LEGAL in man/sipnab.1 lacks {part:?}");
    }

    // The reference quotes the notice: the same lines a run prints.
    let dir = tempfile::tempdir()?;
    let capture = capture()?;
    let out = run(
        dir.path(),
        &[
            "-N",
            "-F",
            "-I",
            &capture,
            "--retain-audio",
            "--report",
            "--quiet",
        ],
        &[],
    )?;
    let stderr = text(&out.stderr);
    let printed: Vec<&str> = stderr
        .lines()
        .skip_while(|l| *l != HEADING)
        .take_while(|l| *l == HEADING || l.starts_with("  "))
        .collect();
    assert!(printed.len() > 5, "the run printed no notice:\n{stderr}");
    let reference = std::fs::read_to_string(root.join("docs/cli-reference.md"))?;
    assert!(
        reference.contains(&format!("```text\n{}\n```", printed.join("\n"))),
        "docs/cli-reference.md does not show the notice as a run prints it:\n{}",
        printed.join("\n")
    );
    for part in [
        "## The recording-law notice",
        "recording-law-notice-shown",
        "`SIPNAB_RECORDING_LAW_ACKNOWLEDGED`",
        "does not make a capture or a recording lawful",
    ] {
        assert!(
            reference.contains(part),
            "docs/cli-reference.md lacks {part:?}"
        );
    }
    Ok(())
}
