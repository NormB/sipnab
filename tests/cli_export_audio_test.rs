// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `--export-audio`: one call's decoded RTP as a WAV file, on the CLI, held
//! to MCP and REST.
//!
//! The same decode `GET /v1/dialogs/{call_id}/audio` serves and the MCP
//! `export_audio` tool writes: `rtp::audio_export::decode_dialog_audio`, so
//! the file `--export-audio` writes is byte for byte the one the tool
//! writes. Asking for the export is the operator's consent to hold the
//! call's audio payload, which sipnab otherwise does not keep.
//!
//! `tests/pcap-samples/sip-rtp-g711.pcap` holds two calls; the first,
//! `1-1966@10.0.2.20`, carries 425 RTP packets of PCMU in one direction only,
//! so its export is 8.5 s of mono audio marked partial.

#![cfg(all(unix, feature = "full"))]

#[path = "support/surface_parity.rs"]
mod surface_parity;

#[path = "support/pcap_build.rs"]
mod pcap_build;

use surface_parity::mcp::McpSession;
use surface_parity::run_cli;

type TestError = Box<dyn std::error::Error>;

const PCAP: &str = "tests/pcap-samples/sip-rtp-g711.pcap";
const CALL: &str = "1-1966@10.0.2.20";

/// The SSRC of `CALL`'s one stream, 10.0.2.15:27942 to 10.0.2.20:6000.
const SSRC: &str = "0x343DA99B";

/// `tests/pcap-samples/h263-over-rtp.pcap`: a call whose one RTP stream is
/// H.263 video, SSRC 0x5482ECE0, a codec no WAV decode exists for.
const H263_PCAP: &str = "tests/pcap-samples/h263-over-rtp.pcap";
/// The H.263 capture's Call-ID.
const H263_CALL: &str = "NmNhYWNhMjY0Y2M0OTc4YTI2MzgzZTNlYTRhZTMxNTE.";

/// Run `--export-audio CALL` into a fresh directory with `extra` flags;
/// the file is `out.wav` there.
fn export_one(
    pcap: &str,
    call: &str,
    extra: &[&str],
) -> Result<(surface_parity::CliRun, tempfile::TempDir), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("out.wav");
    let mut args = vec![
        "--export-audio",
        call,
        "--export-audio-out",
        out.to_str().ok_or("a UTF-8 temp path")?,
        "--no-cli-print",
        "--quiet",
    ];
    args.extend_from_slice(extra);
    let run = run_cli(pcap, &args)?;
    Ok((run, dir))
}

/// The WAV `--export-audio` writes is the one MCP `export_audio` writes,
/// byte for byte, and the JSON answer names it and the facts REST sends as
/// headers.
#[test]
fn the_file_is_the_mcp_file_and_the_answer_describes_it() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cli_wav = dir.path().join("cli.wav");
    let cli_path = cli_wav.to_str().ok_or("a UTF-8 temp path")?;

    let run = run_cli(
        PCAP,
        &[
            "--export-audio",
            CALL,
            "--export-audio-out",
            cli_path,
            "--json",
            "--no-cli-print",
            "--quiet",
        ],
    )?;
    assert_eq!(run.code, Some(0), "stderr:\n{}", run.stderr);
    let v = run.last_json()?;
    assert_eq!(v["path"], cli_path, "{v}");
    assert_eq!(v["dialog_seen"], true, "{v}");
    // The capture holds one direction of this call, which the summary says,
    // and which makes the file partial.
    assert_eq!(v["partial"], true, "{v}");
    assert!(
        v["summary"]
            .as_str()
            .is_some_and(|s| s.contains("media in only ONE direction")),
        "{v}"
    );
    assert_eq!(v["sample_rate"], 8000, "{v}");
    assert!(
        v["summary"].as_str().is_some_and(|s| s.contains(cli_path)),
        "{v}"
    );
    let bytes = std::fs::read(&cli_wav)?;
    assert_eq!(v["bytes"], bytes.len(), "{v}");
    assert_eq!(&bytes[..4], b"RIFF", "a WAV file");

    let root = tempfile::tempdir()?;
    let root_str = root.path().to_str().ok_or("a UTF-8 temp path")?;
    let mut mcp = McpSession::start(
        PCAP,
        &[
            "--retain-audio",
            "--mcp-file-root",
            root_str,
            "--mcp-allow-export",
        ],
    )?;
    let msg = mcp.call(
        "export_audio",
        serde_json::json!({"call_id": CALL, "filename": "mcp.wav"}),
    )?;
    surface_parity::mcp::ok_payload(&msg)?;
    let mcp_bytes = std::fs::read(root.path().join("mcp.wav"))?;
    assert!(bytes == mcp_bytes, "CLI and MCP wrote different WAVs");
    Ok(())
}

/// Without `--export-audio-out` the file takes the name REST offers in its
/// `Content-Disposition`, in the current directory, and the text names it.
#[test]
fn the_default_file_is_the_rest_download_name() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(PCAP);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(dir.path())
        .arg("-I")
        .arg(&pcap)
        .args(["--export-audio", CALL, "--no-cli-print", "--quiet"])
        .env("NO_COLOR", "1")
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wav = dir.path().join("1-1966_10.0.2.20.wav");
    assert!(wav.is_file(), "no {}: {stdout}", wav.display());
    assert!(stdout.contains("1-1966_10.0.2.20.wav"), "{stdout}");
    Ok(())
}

/// An existing file is never replaced: the run exits 1 and the file is as it
/// was.
#[test]
fn an_existing_file_is_not_overwritten() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let wav = dir.path().join("taken.wav");
    std::fs::write(&wav, b"keep me")?;
    let run = run_cli(
        PCAP,
        &[
            "--export-audio",
            CALL,
            "--export-audio-out",
            wav.to_str().ok_or("a UTF-8 temp path")?,
            "--no-cli-print",
            "--quiet",
        ],
    )?;
    assert_eq!(run.code, Some(1), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr.contains("--export-audio:"),
        "stderr:\n{}",
        run.stderr
    );
    assert_eq!(std::fs::read(&wav)?, b"keep me");
    Ok(())
}

/// A Call-ID neither store holds exits 1 with the message REST's 404 carries,
/// and writes nothing.
#[test]
fn an_unknown_call_id_exits_1_and_writes_nothing() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let wav = dir.path().join("none.wav");
    let run = run_cli(
        PCAP,
        &[
            "--export-audio",
            "nope@example.com",
            "--export-audio-out",
            wav.to_str().ok_or("a UTF-8 temp path")?,
            "--no-cli-print",
            "--quiet",
        ],
    )?;
    assert_eq!(run.code, Some(1), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr
            .contains("no SIP dialog and no RTP stream associated with call_id 'nope@example.com'"),
        "stderr:\n{}",
        run.stderr
    );
    assert!(!wav.exists());
    Ok(())
}

/// `--export-audio-out` without `--export-audio` is refused.
#[test]
fn the_out_flag_alone_exits_2() -> Result<(), TestError> {
    let run = run_cli(PCAP, &["--export-audio-out", "/tmp/x.wav", "--report"])?;
    assert_eq!(run.code, Some(2), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr.contains("--export-audio"),
        "stderr:\n{}",
        run.stderr
    );
    Ok(())
}

/// The flag makes the run headless by itself, and `--cores` writes the same
/// file the single reader writes.
#[test]
fn the_flag_implies_no_tui_and_holds_under_cores() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(PCAP);
    let mut files = Vec::new();
    for (name, cores) in [("one.wav", None), ("two.wav", Some("2"))] {
        let wav = dir.path().join(name);
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"));
        cmd.arg("-I")
            .arg(&pcap)
            .args(["--export-audio", CALL, "--no-cli-print", "--quiet"])
            .arg("--export-audio-out")
            .arg(&wav)
            .env("NO_COLOR", "1");
        if let Some(n) = cores {
            cmd.args(["--cores", n]);
        }
        let out = cmd.output()?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        files.push(std::fs::read(&wav)?);
    }
    assert!(files[0] == files[1], "--cores wrote a different WAV");
    Ok(())
}

// ── One stream: --export-audio-ssrc ───────────────────────────────────
//
// The rule that picks the stream is `rtp::stream_select::select`, shared
// with REST's `?ssrc=` and MCP's `ssrc`; its every branch is driven in
// `src/rtp/stream_select_tests.rs`. These run the shipped binary.

/// With `--export-audio-ssrc` the file is the one MCP writes for the same
/// `ssrc`, byte for byte.
#[test]
fn one_stream_is_the_mcp_file() -> Result<(), TestError> {
    let (run, dir) = export_one(PCAP, CALL, &["--export-audio-ssrc", SSRC])?;
    assert_eq!(run.code, Some(0), "stderr:\n{}", run.stderr);
    let bytes = std::fs::read(dir.path().join("out.wav"))?;

    let root = tempfile::tempdir()?;
    let root_str = root.path().to_str().ok_or("a UTF-8 temp path")?;
    let mut mcp = McpSession::start(
        PCAP,
        &[
            "--retain-audio",
            "--mcp-file-root",
            root_str,
            "--mcp-allow-export",
        ],
    )?;
    let msg = mcp.call(
        "export_audio",
        serde_json::json!({"call_id": CALL, "filename": "mcp.wav", "ssrc": SSRC}),
    )?;
    surface_parity::mcp::ok_payload(&msg)?;
    let mcp_bytes = std::fs::read(root.path().join("mcp.wav"))?;
    assert!(
        bytes == mcp_bytes,
        "CLI and MCP wrote different one-stream WAVs"
    );
    Ok(())
}

/// Without `--export-audio-out` the file name ends in `_0x` and the SSRC.
#[test]
fn the_default_one_stream_file_names_the_ssrc() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(PCAP);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(dir.path())
        .arg("-I")
        .arg(&pcap)
        .args(["--export-audio", CALL, "--export-audio-ssrc", "343da99b"])
        .args(["--no-cli-print", "--quiet"])
        .env("NO_COLOR", "1")
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wav = dir.path().join("1-1966_10.0.2.20_0x343DA99B.wav");
    assert!(wav.is_file(), "no {}", wav.display());
    Ok(())
}

/// Every part of the key together picks the stream.
#[test]
fn ssrc_src_dst_and_session_together_pick_the_stream() -> Result<(), TestError> {
    let (run, dir) = export_one(
        PCAP,
        CALL,
        &[
            "--export-audio-ssrc",
            SSRC,
            "--export-audio-src",
            "10.0.2.15:27942",
            "--export-audio-dst",
            "10.0.2.20:6000",
            "--export-audio-session",
            "0",
            "--json",
        ],
    )?;
    assert_eq!(run.code, Some(0), "stderr:\n{}", run.stderr);
    assert_eq!(run.last_json()?["channels"], 1, "one stream is mono");
    assert!(dir.path().join("out.wav").is_file(), "the file is written");
    Ok(())
}

/// An SSRC no stream of the call has exits 1, lists the call's streams and
/// writes nothing.
#[test]
fn an_unknown_ssrc_exits_1_listing_the_streams() -> Result<(), TestError> {
    let (run, dir) = export_one(PCAP, CALL, &["--export-audio-ssrc", "0xD004"])?;
    assert_eq!(run.code, Some(1), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr
            .contains("0x343DA99B 10.0.2.15:27942 -> 10.0.2.20:6000 session 0"),
        "stderr:\n{}",
        run.stderr
    );
    assert!(!dir.path().join("out.wav").exists(), "no file");
    Ok(())
}

/// An SSRC that is not hex exits 1, naming the flag.
#[test]
fn a_non_hex_ssrc_exits_1_naming_the_flag() -> Result<(), TestError> {
    let (run, dir) = export_one(PCAP, CALL, &["--export-audio-ssrc", "zz"])?;
    assert_eq!(run.code, Some(1), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr.contains("--export-audio-ssrc: ") && run.stderr.contains("'zz'"),
        "stderr:\n{}",
        run.stderr
    );
    assert!(!dir.path().join("out.wav").exists(), "no file");
    Ok(())
}

/// `--export-audio-src` without `--export-audio-ssrc` exits 1, naming the
/// flag that is missing.
#[test]
fn src_without_ssrc_exits_1() -> Result<(), TestError> {
    let (run, dir) = export_one(PCAP, CALL, &["--export-audio-src", "10.0.2.15:27942"])?;
    assert_eq!(run.code, Some(1), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr.contains("--export-audio-ssrc: "),
        "stderr:\n{}",
        run.stderr
    );
    assert!(!dir.path().join("out.wav").exists(), "no file");
    Ok(())
}

/// A stream of a codec with no WAV decode exits 1 with the decoder's reason.
#[test]
fn an_undecodable_stream_exits_1() -> Result<(), TestError> {
    let (run, dir) = export_one(H263_PCAP, H263_CALL, &["--export-audio-ssrc", "5482ece0"])?;
    assert_eq!(run.code, Some(1), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr.contains("decodes to WAV") && run.stderr.contains("H263"),
        "stderr:\n{}",
        run.stderr
    );
    assert!(!dir.path().join("out.wav").exists(), "no file");
    Ok(())
}

/// A PCMU stream whose packets carry no payload: nothing was held to
/// decode, and the run says so and exits 1.
#[test]
fn a_stream_with_no_audio_exits_1() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("empty-payload.pcap");
    let mut frames = pcap_build::sdp_call_with_lossy_rtp("empty@example.com", 10, 0);
    let media = 3..frames.len() - 2;
    for (seq, frame) in frames[media].iter_mut().enumerate() {
        let seq = u16::try_from(seq)?;
        let mut rtp = vec![0x80, 0x00];
        rtp.extend_from_slice(&seq.to_be_bytes());
        rtp.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
        rtp.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        *frame = pcap_build::udp_frame([10, 0, 0, 1], [10, 0, 0, 2], 20000, 30000, &rtp);
    }
    pcap_build::write_pcap(&pcap, &frames)?;
    let (run, out) = export_one(
        pcap.to_str().ok_or("a UTF-8 temp path")?,
        "empty@example.com",
        &["--export-audio-ssrc", "11223344"],
    )?;
    assert_eq!(run.code, Some(1), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr.contains("No audio payload"),
        "stderr:\n{}",
        run.stderr
    );
    assert!(!out.path().join("out.wav").exists(), "no file");
    Ok(())
}

/// `--export-audio-ssrc` without `--export-audio` is refused by the parser.
#[test]
fn the_ssrc_flag_alone_exits_2() -> Result<(), TestError> {
    let run = run_cli(PCAP, &["--export-audio-ssrc", SSRC, "--report"])?;
    assert_eq!(run.code, Some(2), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr.contains("--export-audio"),
        "stderr:\n{}",
        run.stderr
    );
    Ok(())
}
