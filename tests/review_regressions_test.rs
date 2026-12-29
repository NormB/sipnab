// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Regression corpus for the September 18 operator-contract review.
//! Each scenario checks an exported artifact, selected traffic, authentication
//! configuration, or startup verdict rather than a private implementation detail.
#![cfg(feature = "native")]

#[path = "support/secret_file.rs"]
mod secret_file;

use clap::Parser;
use sipnab::capture::{PcapExportMode, PcapWriter};
use sipnab::cli::Cli;
use sipnab::security::{AlertEngine, AlertRule};

type TestError = Box<dyn std::error::Error>;

#[path = "support/run.rs"]
mod run_support;

const FIXTURE: &str = "tests/fixtures/sip_call.pcap";

/// Given key material, only the explicit secret-bearing mode exports a DSB.
#[test]
fn exported_secrets_require_an_explicit_mode() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let keylog = dir.path().join("keys.log");
    let secret = b"CLIENT_RANDOM 00112233 aabbccdd\n";
    secret_file::write(&keylog, secret)?;
    let cli = Cli::try_parse_from(["sipnab"])?;
    let default = cli.tls_args.pcap_export_mode;
    for (name, mode, expected) in [
        ("default", default, 0),
        ("raw", PcapExportMode::Raw, 0),
        ("explicit", PcapExportMode::EncryptedWithDsb, 1),
    ] {
        let path = dir.path().join(format!("{name}.pcapng"));
        let mut writer = PcapWriter::with_format(&path, 1, None, None, true, mode)?;
        writer.maybe_write_keylog_dsb(&keylog)?;
        writer.finish()?;
        let bytes = std::fs::read(path)?;
        let mut reader = pcap_file::pcapng::PcapNgReader::new(&bytes[..])?;
        let mut secrets = 0;
        while let Some(block) = reader.next_block() {
            if let (pcap_file::pcapng::Block::Unknown(block), _) = block?
                && block.type_ == 0x0000000a
            {
                secrets += 1;
                assert!(block.value.windows(secret.len()).any(|w| w == secret));
            }
        }
        assert_eq!(secrets, expected, "{name} export's DSB count");
    }
    Ok(())
}

/// Without the `tls` feature there is no decryption to write out, so the mode
/// is refused before anything is created, and the refusal names the feature.
#[cfg(not(feature = "tls"))]
#[test]
fn plaintext_export_without_tls_is_refused_and_names_the_feature() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let output = dir.path().join("plaintext.pcapng");
    let (_, stderr, code) = run_support::run(
        &[
            "--no-config",
            "-N",
            "-I",
            FIXTURE,
            "--pcapng",
            "-O",
            output.to_str().ok_or("output is not UTF-8")?,
            "--pcap-export-mode",
            "decrypted",
        ],
        Some("warn"),
    )?;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("'tls' feature"), "{stderr}");
    assert!(!output.exists(), "refused before creating the output");
    Ok(())
}

/// RVW1's guard, now that `decrypted` works (PCAPX-DEC, 2026-09-29): the mode
/// used to embed TLS keys while the docs promised plaintext, then refused to
/// run. It runs now, and what RVW1 was about still holds: the file carries no
/// Decryption Secrets Block, and a library caller's writer never embeds one.
#[cfg(feature = "tls")]
#[test]
fn plaintext_export_runs_and_embeds_no_keys() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let output = dir.path().join("plaintext.pcapng");
    let (_, stderr, code) = run_support::run(
        &[
            "--no-config",
            "-N",
            "-I",
            FIXTURE,
            "--pcapng",
            "-O",
            output.to_str().ok_or("output is not UTF-8")?,
            "--pcap-export-mode",
            "decrypted",
        ],
        Some("warn"),
    )?;
    assert_eq!(code, Some(0), "{stderr}");
    let raw = std::fs::read(&output)?;
    let mut reader = pcap_file::pcapng::PcapNgReader::new(&raw[..])?;
    while let Some(block) = reader.next_block() {
        if let (pcap_file::pcapng::Block::Unknown(block), _) = block? {
            assert_ne!(block.type_, 0x0000_000a, "a decrypted export holds a DSB");
        }
    }
    let library = dir.path().join("library.pcapng");
    assert!(
        PcapWriter::with_format(&library, 1, None, None, true, PcapExportMode::Decrypted).is_ok(),
        "library callers can open a decrypted export"
    );
    assert!(
        !PcapExportMode::Decrypted.include_dsb(),
        "and it never embeds keys"
    );
    Ok(())
}

/// A registration-flood rule controls the actual detector's emitted kind.
#[test]
fn hyphenated_registration_rule_gates_real_detector_events() -> Result<(), TestError> {
    let rule = AlertRule::parse("reg-flood:2/1m:0s")?;
    let mut engine = AlertEngine::new(vec![rule], None);
    let ip = "192.0.2.1".parse()?;
    let at = chrono::Utc::now();
    assert!(!engine.fire("reg_flood", ip, "first", at));
    assert!(engine.fire("reg_flood", ip, "second", at));
    Ok(())
}

/// A rule naming no detector must fail startup instead of silently doing nothing.
#[test]
fn unknown_alert_rule_is_refused() -> Result<(), TestError> {
    let (_, stderr, code) = run_support::run(
        &[
            "--no-config",
            "-N",
            "-I",
            FIXTURE,
            "--alert",
            "5xx-rate:10/1m",
        ],
        Some("warn"),
    )?;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains("5xx-rate") && stderr.contains("Unknown alert"),
        "{stderr}"
    );
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("sipnab.toml");
    std::fs::write(&config, "[security]\nalert = [\"5xx-rate:10/1m\"]\n")?;
    let (_, stderr, code) = run_support::run(
        &[
            "--config",
            config.to_str().ok_or("config is not UTF-8")?,
            "-N",
            "-I",
            FIXTURE,
        ],
        Some("warn"),
    )?;
    // A refused config value exits 1, naming the key; the flag above exits 2.
    assert_eq!(code, Some(1), "config rule: {stderr}");
    assert!(
        stderr.contains("Unknown alert") && stderr.contains("[security] alert"),
        "{stderr}"
    );
    for name in ["scanner", "fraud", "digest", "reg-flood", "reg_flood"] {
        let rule = format!("{name}:2/1m");
        let (_, stderr, code) = run_support::run(
            &["--no-config", "-N", "-I", FIXTURE, "--alert", &rule],
            Some("warn"),
        )?;
        assert_eq!(code, Some(0), "valid rule {name}: {stderr}");
    }
    Ok(())
}

/// Explicit filters narrow diagnostic selection instead of replacing it.
#[test]
fn explicit_filter_preserves_diagnostic_selection() -> Result<(), TestError> {
    let run = |extra: &[&str]| -> Result<_, TestError> {
        let mut args = vec!["--no-config", "-N", "-I", FIXTURE, "--json-dialogs"];
        args.extend_from_slice(extra);
        let (out, err, code) = run_support::run(&args, Some("warn"))?;
        assert_eq!(code, Some(0), "{err}");
        Ok(out
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .collect::<Vec<_>>())
    };
    let all = run(&["--filter", "retransmits >= 0"])?;
    assert!(!all.is_empty(), "fixture must contain a selectable dialog");
    let selected = run(&["--problems"])?;
    assert_ne!(all, selected, "fixture must distinguish healthy traffic");
    assert_eq!(
        run(&["--problems", "--filter", "retransmits >= 0"])?,
        selected
    );
    Ok(())
}

/// The published flag description agrees with the existing cross-line behavior.
#[test]
fn single_line_help_describes_restricting_dot_matching() -> Result<(), TestError> {
    let (help, _, code) = run_support::run(&["--help"], Some("warn"))?;
    assert_eq!(code, Some(0));
    assert!(help.contains("Prevent '.' from matching newlines"));
    Ok(())
}

/// Operator instructions must not promise actions and fields absent from the product.
#[test]
fn operator_docs_do_not_promise_missing_behavior() -> Result<(), TestError> {
    for (path, false_claims) in [
        (
            "docs/cli-reference.md",
            vec![
                "Launch Wireshark",
                "Hand the capture to Wireshark",
                "hand the capture to Wireshark",
            ],
        ),
        (
            "docs/tui-walkthrough.md",
            vec!["accepts the full", "jitter, loss, and MOS"],
        ),
        (
            "docs/keybindings.md",
            vec!["<span class=\"t-header\">Filter:</span>"],
        ),
        ("docs/recipes-security.md", vec!["isolated kill-child"]),
        (
            "docs/recipes-share.md",
            vec![
                "which does include them",
                "hands it to Wireshark",
                "`--wireshark` needs Wireshark installed",
            ],
        ),
        ("docs/mcp-deploy.md", vec!["a packaged variant ships in"]),
        (
            "src/mcp/tools/await_condition.rs",
            vec!["backlog.md` DECLINES"],
        ),
    ] {
        let content = std::fs::read_to_string(path)?;
        for claim in false_claims {
            assert!(!content.contains(claim), "{path} still promises {claim}");
        }
    }
    Ok(())
}

/// A successful diagnostic selection can still be narrowed to no dialogs.
#[test]
fn explicit_filter_narrows_a_matching_diagnostic_alias() -> Result<(), TestError> {
    let run = |filter: &str| -> Result<_, TestError> {
        Ok(run_support::run(
            &[
                "--no-config",
                "-N",
                "-I",
                FIXTURE,
                "--json-dialogs",
                "--short-calls",
                "--fraud-short-call",
                "120",
                "--filter",
                filter,
            ],
            Some("warn"),
        )?)
    };
    let (selected, err, code) = run("retransmits >= 0")?;
    assert_eq!(code, Some(0), "{err}");
    assert!(
        selected.lines().any(|l| l.starts_with('{')),
        "fixture must match the alias"
    );
    let (excluded, err, code) = run("retransmits > 100")?;
    assert_eq!(code, Some(0), "{err}");
    assert!(!excluded.lines().any(|l| l.starts_with('{')));
    Ok(())
}

/// Resolve secrets in child processes so parallel tests never mutate the environment.
#[cfg(feature = "mcp-http")]
#[test]
fn token_file_beats_environment_but_explicit_token_beats_file() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("token");
    secret_file::write(&file, " file-token\n")?;
    for scenario in ["file", "explicit", "environment"] {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "token_precedence_child",
                "--ignored",
                "--nocapture",
            ])
            .env("SIPNAB_REVIEW_TOKEN_CASE", scenario)
            .env("SIPNAB_REVIEW_TOKEN_FILE", &file)
            .env("SIPNAB_MCP_TOKEN", "environment-token")
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{scenario}: {stdout}");
        // libtest exits 0 when `--exact` matches no test, so the exit status
        // alone cannot tell a passing child from one that never ran.
        assert!(
            stdout.contains("test result: ok. 1 passed"),
            "{scenario}: the child role ran no test: {stdout}"
        );
    }
    Ok(())
}

/// Child entry point for the isolated token-precedence scenarios above.
///
/// `#[ignore]`d: run on its own, with no case set, it would have nothing to
/// do and report a pass; only the parent runs it, with `--ignored`.
#[cfg(feature = "mcp-http")]
#[test]
#[ignore = "child role: run by token_file_beats_environment_but_explicit_token_beats_file"]
fn token_precedence_child() -> Result<(), TestError> {
    let Ok(case) = std::env::var("SIPNAB_REVIEW_TOKEN_CASE") else {
        return Ok(());
    };
    let file = std::env::var("SIPNAB_REVIEW_TOKEN_FILE")?;
    let mut args = vec!["sipnab"];
    if case != "environment" {
        args.extend(["--mcp-token-file", &file]);
    }
    if case == "explicit" {
        args.extend(["--mcp-token", "explicit-token"]);
    }
    let cli = Cli::parse_from_args(args);
    let config = sipnab::app::servers::resolve_mcp_verifier_config(&cli);
    let expected = format!("{case}-token");
    assert_eq!(config.static_keys.len(), 1);
    assert!(
        config.static_keys[0] == expected,
        "wrong token source for {case}"
    );
    Ok(())
}
