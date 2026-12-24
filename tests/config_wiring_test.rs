// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Integration tests for config-wiring and schema-drift bugs.
//!
//! Verifies that config file values are properly used as fallbacks for CLI flags,
//! that JSON output schema is complete, and that DialogState Display/Debug stay
//! consistent (which CSV export relies on).
//!
//! The `[limits]` section carries its own gate at the bottom of this file:
//! every documented key must move an observation the binary produces, so a
//! key cannot be parsed, validated and documented while doing nothing.

use std::io::Write;
use std::path::PathBuf;

/// The error a fallible test or helper here returns: any error, boxed, so `?`
/// works on I/O, parse and JSON errors alike.
type TestError = Box<dyn std::error::Error>;

#[path = "support/pcap_build.rs"]
mod pcap_build;
#[path = "support/run.rs"]
mod run_support;

#[cfg(feature = "metrics")]
#[path = "support/headless_metrics.rs"]
mod headless_metrics;
/// The `api_max_rows` and `api_rate_limit_per_peer` probes drive a real
/// `--api` listener, which is what this harness spawns and reaps.
#[cfg(feature = "api")]
#[path = "support/server.rs"]
mod server;

// The probes that spawn a server stop it with `terminate`: SIGTERM, so the
// child exits normally and its coverage profile is written.
include!("support/timeout.rs");
include!("support/teardown.rs");

// ── Helpers ──────────────────────────────────────────────────────────────

/// Absolute path to `tests/fixtures/sip_call.pcap` (7-message complete call).
fn sip_call_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("sip_call.pcap")
}

/// Run sipnab under the shared test baseline (see [`run_support::run`]) with
/// `SIPNAB_LOG=warn`, mapping the exit code to `i32` (`-1` on signal death).
///
/// # Side effects
/// Spawns the compiled `sipnab` binary as a subprocess.
fn run(args: &[&str]) -> Result<(String, String, i32), TestError> {
    let (stdout, stderr, code) = run_support::run(args, Some("warn"))?;
    Ok((stdout, stderr, code.unwrap_or(-1)))
}

/// Write a temporary config file and return its path (kept alive by the tempdir).
///
/// # Arguments
/// * `dir` — tempdir that owns the file's lifetime.
/// * `content` — TOML text to write.
///
/// # Returns
/// Path to the written `sipnab.toml`.
///
/// # Side effects
/// Creates `sipnab.toml` inside `dir`.
fn write_config(dir: &tempfile::TempDir, content: &str) -> Result<PathBuf, TestError> {
    let path = dir.path().join("sipnab.toml");
    let mut f = std::fs::File::create(&path)?;
    write!(f, "{}", content)?;
    Ok(path)
}

// ═══════════════════════════════════════════════════════════════════════════
//  Test 1: json_output_schema_is_complete
// ═══════════════════════════════════════════════════════════════════════════

/// The first JSON output line carries every required field (src/dst/ports/
/// transport/is_request/call_id/schema_version) with the correct JSON types.
#[test]
fn json_output_schema_is_complete() -> Result<(), TestError> {
    let fixture = sip_call_fixture();
    let (stdout, _stderr, code) = run(&[
        "-N",
        "-I",
        fixture.to_str().ok_or("non-UTF-8 path")?,
        "--json",
        "--no-config",
    ])?;
    assert_eq!(code, 0, "sipnab should exit cleanly");

    // Parse the first JSON line
    let first_line = stdout
        .lines()
        .find(|l| l.starts_with('{'))
        .ok_or("should have at least one JSON line")?;
    let parsed: serde_json::Value = serde_json::from_str(first_line)?;

    // Verify all required fields are present
    let required_fields = [
        "src",
        "dst",
        "src_port",
        "dst_port",
        "transport",
        "is_request",
        "call_id",
        "schema_version",
    ];
    for field in &required_fields {
        assert!(
            parsed.get(field).is_some(),
            "JSON output missing required field '{}'. Got: {}",
            field,
            first_line
        );
    }

    // Verify schema_version is 1
    assert_eq!(parsed["schema_version"], 1, "schema_version should be 1");

    // Verify types
    assert!(parsed["src"].is_string(), "src should be a string");
    assert!(parsed["dst"].is_string(), "dst should be a string");
    assert!(
        parsed["src_port"].is_number(),
        "src_port should be a number"
    );
    assert!(
        parsed["dst_port"].is_number(),
        "dst_port should be a number"
    );
    assert!(
        parsed["transport"].is_string(),
        "transport should be a string"
    );
    assert!(
        parsed["is_request"].is_boolean(),
        "is_request should be a boolean"
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
//  Test 2: dialog_state_display_matches_debug
// ═══════════════════════════════════════════════════════════════════════════

/// For all 13 `DialogState` variants, `Display` output equals `Debug` output —
/// CSV export depends on this equivalence.
#[test]
fn dialog_state_display_matches_debug() -> Result<(), TestError> {
    use sipnab::sip::dialog::DialogState;

    let all_states = [
        DialogState::Trying,
        DialogState::Ringing,
        DialogState::InCall,
        DialogState::Completed,
        DialogState::Canceled,
        DialogState::Failed,
        DialogState::Redirected,
        DialogState::Registered,
        DialogState::Expired,
        DialogState::Pending,
        DialogState::Active,
        DialogState::Terminated,
        DialogState::Transferring,
    ];

    for state in &all_states {
        let display = format!("{}", state);
        let debug = format!("{:?}", state);
        assert_eq!(
            display, debug,
            "DialogState::{display} has divergent Display ({display:?}) and Debug ({debug:?}). \
             CSV export depends on these being identical."
        );
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
//  Test 3: config_filter_expression_applied
// ═══════════════════════════════════════════════════════════════════════════

/// A `[filter] expression` from the config file is applied: a REGISTER-only
/// filter drops all 7 INVITE-flow messages, while `--no-config` emits them.
#[test]
fn config_filter_expression_applied() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let config_path = write_config(
        &dir,
        r#"
[filter]
expression = "method == 'REGISTER'"
"#,
    )?;
    let fixture = sip_call_fixture();

    // Run with the config that filters to REGISTER only.
    // sip_call.pcap has INVITE/100/180/200/ACK/BYE/200 — no REGISTER.
    // With method == 'REGISTER' filter, output should be empty.
    let (stdout, _stderr, code) = run(&[
        "-N",
        "-I",
        fixture.to_str().ok_or("non-UTF-8 path")?,
        "--json",
        "-f",
        config_path.to_str().ok_or("non-UTF-8 path")?,
    ])?;
    assert_eq!(code, 0, "sipnab should exit cleanly");

    let json_lines: Vec<&str> = stdout.lines().filter(|l| l.starts_with('{')).collect();
    assert_eq!(
        json_lines.len(),
        0,
        "Config filter 'method == REGISTER' should exclude all messages from sip_call.pcap \
         (which contains INVITE flow). Got {} JSON lines.",
        json_lines.len()
    );

    // Now verify that without the filter config, we get messages
    let (stdout_unfiltered, _stderr, code) = run(&[
        "-N",
        "-I",
        fixture.to_str().ok_or("non-UTF-8 path")?,
        "--json",
        "--no-config",
    ])?;
    assert_eq!(code, 0);
    let unfiltered_count = stdout_unfiltered
        .lines()
        .filter(|l| l.starts_with('{'))
        .count();
    assert!(
        unfiltered_count > 0,
        "Without filter, sip_call.pcap should produce JSON output"
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
//  Test 4: stir_shaken_without_tls_is_gated
// ═══════════════════════════════════════════════════════════════════════════

/// When the `tls` feature is NOT active (which is the default build),
/// --stir-shaken should be accepted but produce no STIR/SHAKEN output.
/// The flag must not cause a crash or error.
#[cfg(not(feature = "tls"))]
#[test]
fn stir_shaken_without_tls_is_gated() -> Result<(), TestError> {
    let fixture = sip_call_fixture();
    let (stdout, stderr, code) = run(&[
        "-N",
        "-I",
        fixture.to_str().ok_or("non-UTF-8 path")?,
        "--json",
        "--stir-shaken",
        "--no-config",
    ])?;

    // Should exit cleanly — the flag is accepted but silently ignored
    assert_eq!(
        code, 0,
        "--stir-shaken without tls feature should not error. stderr: {stderr}"
    );

    // Verify we still get normal SIP output
    let json_lines = stdout.lines().filter(|l| l.starts_with('{')).count();
    assert!(
        json_lines > 0,
        "--stir-shaken should not suppress normal SIP output"
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
//  Test 5: config_visible_columns_round_trip
// ═══════════════════════════════════════════════════════════════════════════

/// A `[display] visible_columns` list in the config survives a load +
/// `--dump-config` round trip: the key and every column name appear in the dump.
#[test]
fn config_visible_columns_round_trip() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let columns = ["#", "Method", "From", "To", "State"];
    let config_content = format!("[display]\nvisible_columns = {:?}\n", columns.as_slice());
    let config_path = write_config(&dir, &config_content)?;

    // Load and dump the config
    let (stdout, _stderr, code) = run(&[
        "-f",
        config_path.to_str().ok_or("non-UTF-8 path")?,
        "--dump-config",
    ])?;
    assert_eq!(code, 0, "dump-config should succeed");

    // Verify every column name appears in the dumped output
    for col in &columns {
        assert!(
            stdout.contains(col),
            "Dumped config should contain column '{}'. Got:\n{}",
            col,
            stdout
        );
    }

    // Verify the visible_columns key itself is present
    assert!(
        stdout.contains("visible_columns"),
        "Dumped config should contain 'visible_columns' key. Got:\n{}",
        stdout
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
//  Test 6: wasm_export_csv_state_format
// ═══════════════════════════════════════════════════════════════════════════

/// Verify that DialogState Display output matches what the CSV export should
/// produce. Since the WASM export_csv uses `{}` (Display), and we want human-
/// readable state names (not Debug-wrapped quotes), this test ensures all
/// variants produce clean, unquoted names suitable for CSV.
#[test]
fn wasm_export_csv_state_format() -> Result<(), TestError> {
    use sipnab::sip::dialog::DialogState;

    let expected: &[(DialogState, &str)] = &[
        (DialogState::Trying, "Trying"),
        (DialogState::Ringing, "Ringing"),
        (DialogState::InCall, "InCall"),
        (DialogState::Completed, "Completed"),
        (DialogState::Canceled, "Canceled"),
        (DialogState::Failed, "Failed"),
        (DialogState::Registered, "Registered"),
        (DialogState::Expired, "Expired"),
        (DialogState::Pending, "Pending"),
        (DialogState::Active, "Active"),
        (DialogState::Terminated, "Terminated"),
        (DialogState::Transferring, "Transferring"),
    ];

    for (state, name) in expected {
        let display = format!("{}", state);
        assert_eq!(
            display, *name,
            "DialogState Display for {:?} should be '{}', got '{}'",
            state, name, display
        );

        // CSV format check: no quotes, no commas, no newlines
        assert!(
            !display.contains('"') && !display.contains(',') && !display.contains('\n'),
            "DialogState Display '{}' contains CSV-unsafe characters",
            display
        );
    }
    Ok(())
}

// ── Non-exhaustive enum compliance tests ────────────────────────────

/// Verify DialogState has Display (not just Debug) for stable serialization
#[test]
fn dialog_state_all_variants_have_display() -> Result<(), TestError> {
    use sipnab::sip::dialog::DialogState;
    let states = [
        DialogState::Trying,
        DialogState::Ringing,
        DialogState::InCall,
        DialogState::Completed,
        DialogState::Canceled,
        DialogState::Failed,
        DialogState::Registered,
        DialogState::Expired,
        DialogState::Pending,
        DialogState::Active,
        DialogState::Terminated,
        DialogState::Transferring,
    ];
    for state in &states {
        let display = state.to_string();
        assert!(
            !display.is_empty(),
            "Display for {:?} should not be empty",
            state
        );
        assert!(
            !display.contains("::"),
            "Display should not contain :: (Debug format), got: {display}"
        );
    }
    Ok(())
}

/// Verify SipMethod has Display for all standard variants
#[test]
fn sip_method_all_variants_have_display() -> Result<(), TestError> {
    use sipnab::sip::SipMethod;
    let methods = [
        SipMethod::Invite,
        SipMethod::Ack,
        SipMethod::Bye,
        SipMethod::Cancel,
        SipMethod::Register,
        SipMethod::Options,
        SipMethod::Subscribe,
        SipMethod::Notify,
        SipMethod::Publish,
        SipMethod::Info,
        SipMethod::Refer,
        SipMethod::Message,
        SipMethod::Update,
        SipMethod::Prack,
    ];
    for method in &methods {
        let display = method.to_string();
        assert!(!display.is_empty());
        assert_eq!(
            display,
            display.to_uppercase(),
            "SIP methods should be uppercase: {display}"
        );
    }
    // Custom variant
    let custom = SipMethod::Custom("XMETHOD".into());
    assert_eq!(custom.to_string(), "XMETHOD");
    Ok(())
}

/// Verify PcapExportMode parse round-trips all variants
#[cfg(feature = "native")]
#[test]
fn pcap_export_mode_all_variants_round_trip() -> Result<(), TestError> {
    use sipnab::capture::PcapExportMode;
    let modes = ["decrypted", "raw", "encrypted+dsb"];
    for mode_str in &modes {
        let parsed = PcapExportMode::parse_mode(mode_str);
        assert!(
            parsed.is_some(),
            "parse_mode({mode_str}) should return Some"
        );
    }
    Ok(())
}

/// Verify debug and test builds compile `sha2` optimized.
///
/// `/v1/inventory` and the MCP `fleet_inventory` tool hash the running binary
/// on first use. A debug sipnab is about 200 MB, and unoptimized SHA-256 took
/// 1.97 s over it on the aarch64 build host (a release build hashes its own
/// image in milliseconds). On CI's ubuntu runner, under eight test binaries
/// at once, the first request outlasted the 10 s read timeout of
/// tests/support/server.rs, and four tests in tests/fleet_inventory_test.rs
/// failed with `WouldBlock`. Read from the `[profile.dev.package.sha2]`
/// section itself.
#[test]
fn cargo_toml_dev_profile_optimizes_sha2() -> Result<(), TestError> {
    let cargo = std::fs::read_to_string("Cargo.toml")?;
    let section = cargo
        .split("\n[profile.dev.package.sha2]\n")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .ok_or("Cargo.toml has a [profile.dev.package.sha2] section")?;
    assert!(
        section.lines().any(|l| l.trim() == "opt-level = 3"),
        "debug builds must compile sha2 at opt-level 3 so the inventory's \
         binary digest answers within a test's read timeout: {section}"
    );
    Ok(())
}

/// Verify `parquet` links zstd and no other codec.
///
/// The fleet center writes every history file with zstd
/// (`fleet_history::codec`). The writer of the pinned `parquet` panics, not
/// errs, when it is asked for a codec whose cargo feature is off
/// (`Disabled feature at compile time`), so a `parquet` line without `zstd`
/// would end the center's filing task on its first filing. A second codec
/// would add code no file is written with: `snap`, `lz4`, `flate2` and
/// `brotli` stay off. Read from the dependency line itself.
#[test]
fn cargo_toml_parquet_links_zstd_and_no_other_codec() -> Result<(), TestError> {
    let cargo = std::fs::read_to_string("Cargo.toml")?;
    let line = cargo
        .lines()
        .find(|l| l.starts_with("parquet = "))
        .ok_or("Cargo.toml has a parquet dependency line")?;
    assert!(
        line.contains("version = \"=60.2.0\"")
            && line.contains("default-features = false")
            && line.contains("features = [\"zstd\"]"),
        "parquet must be the pinned release with its default features off and zstd alone on: \
         {line}"
    );
    Ok(())
}

/// Verify no build can turn on Parquet modular encryption.
///
/// The fleet history writer turns on a Bloom filter for its filter column
/// (`fleet_history::encode_with`). parquet before 60.2.0 wrote a Bloom
/// filter in plaintext inside a modular-encrypted file (RUSTSEC-2026-0595),
/// and 60.2.0 refuses that write with a runtime error. Both cases need
/// parquet's `encryption` feature: the history files are sealed as whole
/// objects instead (`--store-encryption sealed`). So no feature of sipnab
/// may enable `parquet/encryption`, and no other crate of the lockfile may
/// depend on parquet and enable it through feature unification.
#[test]
fn no_build_enables_parquet_modular_encryption() -> Result<(), TestError> {
    let cargo = std::fs::read_to_string("Cargo.toml")?;
    let enabling: Vec<&str> = cargo
        .lines()
        .filter(|l| l.contains("parquet/encryption") || l.contains("parquet?/encryption"))
        .collect();
    assert!(
        enabling.is_empty(),
        "a feature of sipnab enables parquet's modular encryption: {enabling:?}"
    );
    let lock = std::fs::read_to_string("Cargo.lock")?;
    let dependents: Vec<&str> = lock
        .split("\n[[package]]\n")
        .filter(|package| {
            package.lines().any(|l| {
                l.trim().trim_end_matches(',') == "\"parquet\""
                    || l.trim().starts_with("\"parquet ")
            })
        })
        .filter_map(|package| package.lines().find(|l| l.starts_with("name = ")))
        .collect();
    assert_eq!(
        dependents,
        vec!["name = \"sipnab\""],
        "sipnab must be the one package of Cargo.lock that depends on parquet"
    );
    Ok(())
}

/// Verify the release profile unwinds on panic, and is optimized and stripped.
///
/// `unwind`, not `abort`: `crash::contain` catches a panic in a parser of
/// untrusted input only when the panic unwinds back to it
/// (PANIC-ABORT-HOSTILE-INPUT). Under `abort` the shipped binary would end on
/// the first hostile capture, archive, HEP packet or SIP message that makes a
/// dependency panic. Read from the `[profile.release]` section itself, since
/// other profiles set `panic` too.
#[test]
fn cargo_toml_release_profile_optimized() -> Result<(), TestError> {
    let cargo = std::fs::read_to_string("Cargo.toml")?;
    let release = cargo
        .split("\n[profile.release]\n")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .ok_or("Cargo.toml has a [profile.release] section")?;
    assert!(
        release.lines().any(|l| l.trim() == "panic = \"unwind\""),
        "the release profile must unwind so crash::contain can catch a parser's panic: {release}"
    );
    assert!(
        cargo.contains("lto = true"),
        "Release profile should have LTO enabled"
    );
    assert!(
        cargo.contains("strip = true"),
        "Release profile should strip symbols"
    );
    assert!(
        cargo.contains("codegen-units = 1"),
        "Release profile should use single codegen unit"
    );
    Ok(())
}

/// The crates the release profile builds for size (`opt-level = "s"`).
///
/// Each runs only at startup, while a config file is read, while a request is
/// parsed or answered on the MCP surface, for one terminal frame, or for one
/// log line: command-line parsing (clap and its helpers), TOML, the MCP
/// protocol and its JSON schemas, the OpenAPI document, regex pattern parsing
/// (`regex-syntax` compiles a pattern; the matching itself is
/// `regex-automata`, which stays at `opt-level = 3`), terminal layout and
/// drawing, the log formatter, key-file parsing and directory listing.
/// `Cargo.toml` records what the list saves.
const SIZE_OPTIMIZED_CRATES: &[&str] = &[
    "clap_builder",
    "clap_complete",
    "clap_lex",
    "crossterm",
    "der",
    "kasuari",
    "ratatui-core",
    "ratatui-widgets",
    "regex-syntax",
    "rmcp",
    "schemars",
    "serde_spanned",
    "strsim",
    "toml",
    "toml_datetime",
    "toml_edit",
    "toml_parser",
    "toml_writer",
    "tracing-subscriber",
    "utoipa",
    "walkdir",
    "winnow",
];

/// Crates on the capture and analysis path. None of them may be built for
/// size: they run once per packet, message or match.
const HOT_CRATES: &[&str] = &[
    "sipnab",
    "regex",
    "regex-automata",
    "aho-corasick",
    "memchr",
    "serde_json",
    "serde",
    "etherparse",
    "pcap",
    "pcap-file",
    "ring",
    "rustls",
    "aes",
    "chrono",
    "hashbrown",
    "indexmap",
    "crossbeam-channel",
    "parking_lot",
    "nom",
    "tokio",
    "flate2",
];

/// Every `[profile.release.package.NAME]` section of `cargo` with its body.
fn release_package_overrides(cargo: &str) -> Vec<(String, String)> {
    cargo
        .split("\n[profile.release.package.")
        .skip(1)
        .filter_map(|rest| {
            let (name, body) = rest.split_once("]\n")?;
            let body = body.split("\n[").next().unwrap_or("");
            let settings: Vec<&str> = body
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            Some((name.to_string(), settings.join("\n")))
        })
        .collect()
}

/// The release profile builds exactly the listed cold crates for size, each
/// with one `opt-level = "s"` line and nothing else.
#[test]
fn release_profile_builds_only_the_cold_crates_for_size() -> Result<(), TestError> {
    let cargo = std::fs::read_to_string("Cargo.toml")?;
    let overrides = release_package_overrides(&cargo);
    let mut names: Vec<&str> = overrides.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names, SIZE_OPTIMIZED_CRATES,
        "the release profile's per-crate overrides must be exactly the cold crates"
    );
    for (name, body) in &overrides {
        assert_eq!(
            body, "opt-level = \"s\"",
            "[profile.release.package.{name}] must set opt-level = \"s\" and nothing else"
        );
    }
    Ok(())
}

/// No crate on the packet path is built for size, and the profile itself
/// keeps the default `opt-level` (3) for everything not listed.
#[test]
fn release_profile_keeps_the_hot_crates_at_full_speed() -> Result<(), TestError> {
    let cargo = std::fs::read_to_string("Cargo.toml")?;
    let overrides = release_package_overrides(&cargo);
    for hot in HOT_CRATES {
        assert!(
            !overrides.iter().any(|(n, _)| n == hot),
            "{hot} runs per packet or per match and must not be built for size"
        );
        assert!(
            !SIZE_OPTIMIZED_CRATES.contains(hot),
            "{hot} is listed both as hot and as size-optimized"
        );
    }
    let release = cargo
        .split("\n[profile.release]\n")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .ok_or("Cargo.toml has a [profile.release] section")?;
    assert!(
        !release
            .lines()
            .any(|l| l.trim_start().starts_with("opt-level")),
        "[profile.release] itself must keep the default opt-level: {release}"
    );
    assert!(
        !cargo.contains("[profile.release.package.\"*\"]"),
        "a wildcard override would build every dependency for size"
    );
    Ok(())
}

/// The lines of the manifest section that starts with the line `header`, up
/// to the next section header. Empty when there is no such section.
fn manifest_section<'a>(cargo: &'a str, header: &str) -> Vec<&'a str> {
    cargo
        .lines()
        .skip_while(|l| l.trim() != header)
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .collect()
}

/// The section reader stops at the next header and finds nothing for a
/// header the manifest does not have.
#[test]
fn manifest_section_reader_stops_at_the_next_header() {
    let manifest = "[dependencies]\na = \"1\"\n# note\nb = \"2\"\n[dev-dependencies]\nc = \"3\"\n";
    assert_eq!(
        manifest_section(manifest, "[dependencies]"),
        vec!["a = \"1\"", "# note", "b = \"2\""],
        "the section ends at the next header"
    );
    assert_eq!(
        manifest_section(manifest, "[dev-dependencies]"),
        vec!["c = \"3\""],
        "the last section runs to the end"
    );
    assert!(
        manifest_section(manifest, "[features]").is_empty(),
        "an absent section reads as empty"
    );
}

/// The shipped build links one crypto library: aws-lc-rs.
///
/// rustls's provider is aws-lc-rs, because ring has no post-quantum key
/// exchange (SECURITY.md, "Post-quantum key exchange"). While sipnab's own
/// calls (vCon JOSE, the fleet seal, capture decryption, random numbers, the
/// WebSocket handshake's SHA-1) and rustls-webpki's certificate checks still
/// went to ring, the binary carried both libraries, and the x86_64 musl
/// release binary passed the size ceiling of website/config.toml. ring stays
/// a dev-dependency only: the tests use it as an implementation independent
/// of the one sipnab ships.
#[test]
fn the_shipped_build_links_one_crypto_library() -> Result<(), TestError> {
    let cargo = std::fs::read_to_string("Cargo.toml")?;
    let named = |line: &&str, name: &str| line.trim_start().starts_with(&format!("{name} = "));
    for header in [
        "[dependencies]",
        "[target.'cfg(not(target_arch = \"wasm32\"))'.dependencies]",
        "[target.'cfg(target_os = \"linux\")'.dependencies]",
    ] {
        let ring: Vec<&str> = manifest_section(&cargo, header)
            .into_iter()
            .filter(|l| named(l, "ring"))
            .collect();
        assert!(
            ring.is_empty(),
            "{header} must not name ring; aws-lc-rs is the one crypto library: {ring:?}"
        );
    }
    let features = manifest_section(&cargo, "[features]");
    assert!(!features.is_empty(), "Cargo.toml has a [features] section");
    let enabling: Vec<&&str> = features
        .iter()
        .filter(|l| l.contains("\"dep:ring\"") || l.contains("ring/") || l.contains("ring?/"))
        .collect();
    assert!(
        enabling.is_empty(),
        "no feature may build ring into sipnab: {enabling:?}"
    );
    let dependencies = manifest_section(&cargo, "[dependencies]");
    for name in ["aws-lc-rs", "rustls", "tokio-rustls", "webpki"] {
        let line = dependencies
            .iter()
            .find(|l| named(l, name))
            .ok_or_else(|| format!("[dependencies] has a {name} line"))?;
        assert!(
            !line.contains("\"ring\""),
            "{name} must not turn on its ring feature: {line}"
        );
    }
    let webpki = dependencies
        .iter()
        .find(|l| named(l, "webpki"))
        .ok_or("[dependencies] has a webpki line")?;
    assert!(
        webpki.contains("\"aws-lc-rs\""),
        "rustls-webpki must check certificates with aws-lc-rs: {webpki}"
    );
    let dev = manifest_section(&cargo, "[dev-dependencies]");
    assert!(
        dev.iter().any(|l| named(l, "ring")),
        "ring is a dev-dependency: the independent implementation the tests check against"
    );
    Ok(())
}

/// The override parser reads names and bodies, and finds none in a manifest
/// that has none.
#[test]
fn release_package_override_parser_reads_sections() {
    let manifest = "[profile.release]\nlto = true\n\n[profile.release.package.toml]\nopt-level = \"s\"\n\n[profile.release.package.rmcp]\nopt-level = \"z\"\n\n# a comment\n[[bin]]\nname = \"x\"\n";
    let got = release_package_overrides(manifest);
    assert_eq!(
        got,
        vec![
            ("toml".to_string(), "opt-level = \"s\"".to_string()),
            ("rmcp".to_string(), "opt-level = \"z\"".to_string()),
        ],
        "both sections must be read, each ending at the next header"
    );
    assert!(
        release_package_overrides("[profile.release]\nlto = true\n").is_empty(),
        "a manifest without overrides has none"
    );
}

/// contrib/sipnabrc.example is the shipped starter config: it must stay
/// parseable by the real loader and its values must land, or the first
/// thing a new user copies breaks.
#[test]
fn contrib_example_config_parses_with_real_loader() -> Result<(), TestError> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/sipnabrc.example");
    // skip_default=false: with `true` the loader returns defaults without
    // reading even the explicit path.
    let loaded = sipnab::config::Config::load(Some(path), false)?;
    // Spot-check a value from each section so a renamed key can't slip by
    // as silently-ignored TOML.
    assert_eq!(
        loaded.config.capture.portrange.as_deref(),
        Some("5060-5080"),
        "capture.portrange from the example must land"
    );
    assert_eq!(
        loaded.config.display.color.as_deref(),
        Some("auto"),
        "display.color from the example must land"
    );
    assert_eq!(
        loaded.config.limits.max_streams,
        Some(4096),
        "limits.max_streams from the example must land"
    );
    Ok(())
}

/// The example's commented TLS block is what a reader uncomments, so
/// uncommented it must be a config the real loader accepts with every key
/// known and every value landing where the reference says. Commented lines
/// are invisible to the test above; without this one a renamed key would
/// leave the example teaching a key sipnab warns about and ignores.
#[test]
fn contrib_example_tls_block_uncommented_is_a_real_config() -> Result<(), TestError> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/sipnabrc.example");
    let text = std::fs::read_to_string(path)?;
    let block = text
        .split("# -- TLS for the listeners")
        .nth(1)
        .ok_or("the example carries its TLS block")?;
    let uncommented: String = block
        .lines()
        .filter_map(|l| l.strip_prefix("# "))
        .filter(|l| l.starts_with('[') || l.starts_with("tls_"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(
        sipnab::config::Config::unknown_keys(&uncommented)?,
        Vec::<String>::new(),
        "every uncommented key is known:\n{uncommented}"
    );
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("sipnab.toml");
    std::fs::write(&file, &uncommented)?;
    let loaded = sipnab::config::Config::load(Some(file.to_str().ok_or("utf-8")?), false)?;
    let c = loaded.config;
    assert_eq!(c.api.tls_cert.as_deref(), Some("/etc/sipnab/api.pem"));
    assert_eq!(c.api.tls_key.as_deref(), Some("/etc/sipnab/api.key"));
    assert_eq!(c.mcp.tls_cert.as_deref(), Some("/etc/sipnab/mcp.pem"));
    assert_eq!(c.mcp.tls_key.as_deref(), Some("/etc/sipnab/mcp.key"));
    assert_eq!(
        c.metrics.tls_cert.as_deref(),
        Some("/etc/sipnab/metrics.pem")
    );
    assert_eq!(
        c.metrics.tls_key.as_deref(),
        Some("/etc/sipnab/metrics.key")
    );
    assert_eq!(
        c.hep.tls_extra_ca.as_deref(),
        Some(std::path::Path::new("/etc/sipnab/collector-ca.pem"))
    );
    assert_eq!(
        c.hep.tls_ca, None,
        "the example sets one trust key, not both"
    );
    assert_eq!(
        c.hep.tls_cert.as_deref(),
        Some(std::path::Path::new("/etc/sipnab/hep.pem"))
    );
    assert_eq!(
        c.hep.tls_key.as_deref(),
        Some(std::path::Path::new("/etc/sipnab/hep.key"))
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
//  [limits]: every documented key must change what the binary does
// ═══════════════════════════════════════════════════════════════════════════
//
// `dialog_limit`, `max_streams`, `max_reassembly` and `hep_rate_limit` were
// parsed, validated (`LimitsConfig::validate` rejects 0 by name) and
// documented as the way to bound sipnab's footprint — and read nowhere. A
// config capping dialogs at 100 loaded cleanly and the run still retained
// 18,948 of them. Validation made that worse than an absent key: sipnab
// confirmed the setting, so the operator believed the cap was real.
//
// The tests below drive the shipped binary over inputs that overrun each cap
// and assert the output is bounded. Parsing assertions cannot replace them —
// parsing is exactly what already passed.
//
// PRECEDENCE (documented in docs/config-reference.md and enforced here):
//
//     explicit CLI flag  >  config file  >  built-in default
//
// the same order every other CLI-vs-config pair in this repo resolves in
// (`cli.capture_args.portrange.or(config.capture.portrange)` in `bootstrap::plan`,
// `cli.capture_args.snaplen.or(config.capture.snaplen)`, `cli.matching_args.from.or(config.filter.from)`).

/// Run sipnab with owned arguments, adapting to the `&[&str]` [`run`] takes.
fn run_owned(args: &[String]) -> Result<(String, String, i32), TestError> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&refs)
}

/// Count the dialog objects on `--json-dialogs` stdout.
fn dialog_count(stdout: &str) -> usize {
    stdout.lines().filter(|l| l.starts_with('{')).count()
}

/// Count the RTP stream rows in a `--report` table (each starts with its SSRC).
fn stream_row_count(stdout: &str) -> usize {
    stdout.lines().filter(|l| l.starts_with("0x")).count()
}

/// Write a pcap of `calls` complete SIP calls, each with its own Call-ID.
fn write_multi_call_pcap(dir: &tempfile::TempDir, calls: usize) -> Result<PathBuf, TestError> {
    let path = dir.path().join("calls.pcap");
    let mut frames = Vec::new();
    for i in 0..calls {
        frames.extend(pcap_build::sip_call_frames(
            &format!("cap-call-{i}@10.1.0.1"),
            &format!("br{i}"),
            "alice",
            "bob",
        ));
    }
    pcap_build::write_pcap(&path, &frames)?;
    Ok(path)
}

/// A long dialog that then goes quiet, which is what idle compaction needs.
///
/// Two conditions have to hold at once before compaction touches anything, and
/// no existing fixture satisfies either: the dialog must hold MORE messages
/// than the keep-limit, and it must have been silent longer than the idle
/// window when the final sweep runs. `sip_call.pcap` is seven messages spanning
/// milliseconds, so a probe built on it observes no compaction under any
/// setting and would report "this key changes nothing" for a key that works.
///
/// So: `exchanges` complete calls sharing one Call-ID, differing by transaction
/// branch (the re-INVITE shape `sip_call_frames` already supports), followed by
/// one unrelated call `quiet_secs` later. That trailing call is what moves the
/// capture's final timestamp forward — the sweep measures idleness against the
/// last packet READ, so without it the long dialog is the newest thing in the
/// capture and is never idle.
fn write_idle_dialog_pcap(
    dir: &tempfile::TempDir,
    exchanges: usize,
    quiet_secs: u64,
) -> Result<(PathBuf, usize), TestError> {
    let path = dir.path().join("idle.pcap");
    let mut timed: Vec<(Vec<u8>, u64)> = Vec::new();
    let mut usec = 0u64;
    for i in 0..exchanges {
        for f in
            pcap_build::sip_call_frames("idle-dialog@10.1.0.1", &format!("br{i}"), "alice", "bob")
        {
            timed.push((f, usec));
            usec += 1_000;
        }
    }
    let messages = timed.len();

    let later = usec + quiet_secs * 1_000_000;
    for f in pcap_build::sip_call_frames("late-call@10.1.0.1", "late", "carol", "dave") {
        timed.push((f, later));
    }
    pcap_build::write_pcap_at(&path, &timed, 1)?;
    Ok((path, messages))
}

/// The four-stream RTP fixture the `max_streams` probes bound.
fn rtp_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("pcap-samples")
        .join("codec-negotiation.pcap")
}

// ── dialog_limit ──────────────────────────────────────────────────────────

/// `[limits] dialog_limit` bounds the dialogs a run retains.
///
/// This is the reported defect, reduced to a fixture: eight distinct calls
/// against `dialog_limit = 3`. Before the fix the capped run returned all
/// eight.
#[test]
fn config_dialog_limit_bounds_retained_dialogs() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    let cfg = write_config(&dir, "[limits]\ndialog_limit = 3\n")?;
    let pcap = pcap.to_str().ok_or("non-UTF-8 path")?.to_string();

    let (uncapped, _, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap.clone(),
        "--json-dialogs".into(),
        "--no-config".into(),
    ])?;
    assert_eq!(code, 0, "uncapped run should exit cleanly");
    assert_eq!(
        dialog_count(&uncapped),
        8,
        "the fixture must overrun the cap, or the test proves nothing"
    );

    let (capped, _, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap,
        "--json-dialogs".into(),
        "--config".into(),
        cfg.to_str().ok_or("non-UTF-8 path")?.into(),
    ])?;
    assert_eq!(code, 0, "capped run should exit cleanly");
    assert_eq!(
        dialog_count(&capped),
        3,
        "[limits] dialog_limit = 3 must bound the run to 3 dialogs; got {} \
         — the key is parsed and validated but not enforced",
        dialog_count(&capped)
    );
    Ok(())
}

/// An explicit `--limit` beats `[limits] dialog_limit`.
#[test]
fn cli_limit_overrides_config_dialog_limit() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    let cfg = write_config(&dir, "[limits]\ndialog_limit = 3\n")?;

    let (out, _, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap.to_str().ok_or("non-UTF-8 path")?.into(),
        "--json-dialogs".into(),
        "--config".into(),
        cfg.to_str().ok_or("non-UTF-8 path")?.into(),
        "--limit".into(),
        "6".into(),
    ])?;
    assert_eq!(code, 0, "run should exit cleanly");
    assert_eq!(
        dialog_count(&out),
        6,
        "an explicit --limit must win over [limits] dialog_limit"
    );
    Ok(())
}

/// `--limit` typed at its default value still beats the config key.
///
/// The precedence rule is "the operator typed it", not "the value differs
/// from the default": `--limit 100000` is an explicit instruction to track
/// 100,000 dialogs and must not be silently narrowed by a config file.
#[test]
fn cli_limit_at_its_default_value_still_overrides_config() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    let cfg = write_config(&dir, "[limits]\ndialog_limit = 3\n")?;

    let (out, _, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap.to_str().ok_or("non-UTF-8 path")?.into(),
        "--json-dialogs".into(),
        "--config".into(),
        cfg.to_str().ok_or("non-UTF-8 path")?.into(),
        "--limit".into(),
        "100000".into(),
    ])?;
    assert_eq!(code, 0, "run should exit cleanly");
    assert_eq!(
        dialog_count(&out),
        8,
        "--limit 100000 is explicit even though it equals the default, so \
         the config cap must not apply"
    );
    Ok(())
}

// ── max_streams ───────────────────────────────────────────────────────────

/// `[limits] max_streams` bounds the RTP stream table.
#[test]
fn config_max_streams_bounds_rtp_stream_table() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cfg = write_config(&dir, "[limits]\nmax_streams = 1\n")?;
    let pcap = rtp_fixture().to_str().ok_or("non-UTF-8 path")?.to_string();

    let (uncapped, _, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap.clone(),
        "--report".into(),
        "--no-config".into(),
    ])?;
    assert_eq!(code, 0, "uncapped run should exit cleanly");
    assert!(
        stream_row_count(&uncapped) > 1,
        "the fixture must carry more streams than the cap; got {}",
        stream_row_count(&uncapped)
    );

    let (capped, _, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap,
        "--report".into(),
        "--config".into(),
        cfg.to_str().ok_or("non-UTF-8 path")?.into(),
    ])?;
    assert_eq!(code, 0, "capped run should exit cleanly");
    assert_eq!(
        stream_row_count(&capped),
        1,
        "[limits] max_streams = 1 must bound the stream table to 1 row"
    );
    Ok(())
}

/// An explicit `--max-streams` beats `[limits] max_streams`.
#[test]
fn cli_max_streams_overrides_config() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cfg = write_config(&dir, "[limits]\nmax_streams = 1\n")?;

    let (out, _, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        rtp_fixture().to_str().ok_or("non-UTF-8 path")?.into(),
        "--report".into(),
        "--config".into(),
        cfg.to_str().ok_or("non-UTF-8 path")?.into(),
        "--max-streams".into(),
        "3".into(),
    ])?;
    assert_eq!(code, 0, "run should exit cleanly");
    assert_eq!(
        stream_row_count(&out),
        3,
        "an explicit --max-streams must win over [limits] max_streams"
    );
    Ok(())
}

// ── max_reassembly ────────────────────────────────────────────────────────

/// Write a pcap holding `flows` partial SIP messages open over TCP.
fn write_tcp_flow_pcap(dir: &tempfile::TempDir, flows: usize) -> Result<PathBuf, TestError> {
    let path = dir.path().join("tcp-flows.pcap");
    pcap_build::write_pcap(&path, &pcap_build::partial_tcp_sip_flows(flows))?;
    Ok(path)
}

/// The warning a reassembler at capacity logs, with the cap it enforced.
const TCP_AT_CAPACITY: &str = "TCP reassembler at capacity (1)";

/// `[limits] max_reassembly` bounds concurrent TCP reassembly sessions.
///
/// The eviction warning names the cap it enforced, so a run that reports
/// `at capacity (1)` proves the configured `1` reached the reassembler
/// rather than merely that some eviction happened.
#[test]
fn config_max_reassembly_bounds_tcp_sessions() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_tcp_flow_pcap(&dir, 4)?;
    let cfg = write_config(&dir, "[limits]\nmax_reassembly = 1\n")?;
    let pcap = pcap.to_str().ok_or("non-UTF-8 path")?.to_string();

    let (_, uncapped_err, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap.clone(),
        "--json".into(),
        "--no-config".into(),
    ])?;
    assert_eq!(code, 0, "uncapped run should exit cleanly");
    assert!(
        !uncapped_err.contains("TCP reassembler at capacity"),
        "the default cap must not bind on a 4-flow fixture:\n{uncapped_err}"
    );

    let (_, capped_err, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap,
        "--json".into(),
        "--config".into(),
        cfg.to_str().ok_or("non-UTF-8 path")?.into(),
    ])?;
    assert_eq!(code, 0, "capped run should exit cleanly");
    assert!(
        capped_err.contains(TCP_AT_CAPACITY),
        "[limits] max_reassembly = 1 must reach the TCP reassembler; \
         expected {TCP_AT_CAPACITY:?} on stderr, got:\n{capped_err}"
    );
    Ok(())
}

/// An explicit `--max-reassembly` beats `[limits] max_reassembly`.
///
/// Asserting the *presence* of `at capacity (2)` rather than the absence of
/// any warning keeps this test honest: an unwired key also produces no
/// warning, so an absence assertion would pass against the very defect this
/// file exists to catch.
#[test]
fn cli_max_reassembly_overrides_config() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_tcp_flow_pcap(&dir, 4)?;
    let cfg = write_config(&dir, "[limits]\nmax_reassembly = 1\n")?;

    let (_, stderr, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap.to_str().ok_or("non-UTF-8 path")?.into(),
        "--json".into(),
        "--config".into(),
        cfg.to_str().ok_or("non-UTF-8 path")?.into(),
        "--max-reassembly".into(),
        "2".into(),
    ])?;
    assert_eq!(code, 0, "run should exit cleanly");
    assert!(
        stderr.contains("TCP reassembler at capacity (2)"),
        "an explicit --max-reassembly 2 must win over [limits] \
         max_reassembly = 1, so the reassembler reports the cap it enforced \
         as 2:\n{stderr}"
    );
    assert!(
        !stderr.contains(TCP_AT_CAPACITY),
        "the config's max_reassembly = 1 must not reach the reassembler when \
         --max-reassembly was typed:\n{stderr}"
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
//  The gate: no [limits] key may be added dead
// ═══════════════════════════════════════════════════════════════════════════
//
// Four keys shipped parsed, validated and documented while reading nowhere.
// The gate below makes that state unreachable for the next key: it derives
// the key set from `LimitsConfig` itself, checks the loader and the reference
// documentation agree with it, and then demands that every key carry a probe
// which runs sipnab twice — once without the key, once with it — and returns
// two DIFFERENT observations. A registered probe that changes nothing fails
// as loudly as a missing one, so a parsing assertion cannot satisfy this.

/// One request of a burst, timed from the start of the burst.
///
/// `left` is read before the request is written and `answered` after its
/// reply is read, so the moment the limiter counted it lies between the two.
/// A datagram has no reply: both are read around the send.
#[derive(Debug, Clone, Copy)]
struct Sent {
    /// When the test began to send it.
    left: std::time::Duration,
    /// When the test had its answer.
    answered: std::time::Duration,
}

/// What a burst showed about a per-window ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BurstReading {
    /// At least one request was refused: a ceiling was applied.
    Refused,
    /// Nothing was refused, and the burst was one the reading can be trusted
    /// for (see [`read_burst`]).
    Served,
    /// Nothing was refused, and the burst never put enough requests inside
    /// one window for that to say anything about the ceiling.
    Unobservable,
}

/// How many consecutive served requests inside one window's length show that
/// `ceiling` was not applied: twice the ceiling, plus one.
///
/// [`sipnab::rate_limit::FixedWindowLimiter`] restarts its window at the first
/// check that arrives a full window after the last restart. A span shorter
/// than the window therefore crosses at most one restart, and a working
/// ceiling serves at most `ceiling` requests on each side of it. `None` when
/// the count does not fit in a `usize`: no burst is that long.
fn run_that_shows_a_dead_ceiling(ceiling: u64) -> Option<usize> {
    usize::try_from(ceiling)
        .ok()?
        .checked_mul(2)?
        .checked_add(1)
}

/// Read a burst against the `ceiling` that was in force for it.
///
/// The rate-limit probes send a burst twice, once under the default
/// configuration and once under a low ceiling, and compare the two readings.
/// "Nothing was refused" is only a reading when the burst could have been
/// refused, or could not have been at any speed. The rules, in order:
///
/// 1. A refusal is [`BurstReading::Refused`]. The clock is not consulted.
/// 2. A `ceiling` of 0 (the cap is disabled) or a burst of at most `ceiling`
///    requests is [`BurstReading::Served`]: no window can hold more than the
///    whole burst, so nothing could be refused however long it took. This is
///    the default-configuration burst, 40 requests under a ceiling of 100 or
///    of 50,000.
/// 3. Some [`run_that_shows_a_dead_ceiling`] consecutive requests, from the
///    first one's send to the last one's answer, lie inside a span shorter
///    than `window`: [`BurstReading::Served`], and that is evidence the
///    ceiling was not applied.
/// 4. Otherwise [`BurstReading::Unobservable`]: the machine never put enough
///    requests inside one window, and the reading describes the machine.
///
/// Until 2026-11-13 one rule stood in place of 2 to 4: "the whole burst took
/// less than the window". It ran on the default burst too, where it has no
/// meaning, and a loaded CI runner that took 1.047 s for those 40 requests
/// failed the gate (`the_default_burst_that_failed_in_ci_is_read_as_served`).
///
/// `requests` is in the order sent. `window` is an argument so the rules can
/// be tested without a clock; the probes pass [`sipnab::rate_limit::WINDOW`],
/// read from the limiter rather than restated here.
fn read_burst(
    ceiling: u64,
    requests: &[Sent],
    refused: usize,
    window: std::time::Duration,
) -> BurstReading {
    if refused > 0 {
        return BurstReading::Refused;
    }
    let sent = u64::try_from(requests.len()).unwrap_or(u64::MAX);
    if ceiling == 0 || sent <= ceiling {
        return BurstReading::Served;
    }
    let inside_one_window = run_that_shows_a_dead_ceiling(ceiling).is_some_and(|run| {
        requests.windows(run).any(
            |consecutive| match (consecutive.first(), consecutive.last()) {
                (Some(first), Some(last)) => last.answered.saturating_sub(first.left) < window,
                _ => false,
            },
        )
    });
    if inside_one_window {
        BurstReading::Served
    } else {
        BurstReading::Unobservable
    }
}

/// The error a probe returns for a burst [`read_burst`] could not read.
///
/// It exists because of what the gate would otherwise SAY: two equal readings
/// make it tell the reader the key may be dead, and a machine too slow to
/// observe the key is not a reason to delete it.
fn too_slow_to_observe(
    which: &str,
    ceiling: u64,
    requests: &[Sent],
    window: std::time::Duration,
) -> String {
    let run = run_that_shows_a_dead_ceiling(ceiling)
        .map_or_else(|| "more".to_string(), |run| run.to_string());
    let took = match (requests.first(), requests.last()) {
        (Some(first), Some(last)) => last.answered.saturating_sub(first.left),
        _ => std::time::Duration::ZERO,
    };
    format!(
        "the {which} burst of {} requests took {took:?} and nothing was \
         refused, but no {run} consecutive requests of it lie inside one \
         {window:?} rate-limit window, so a working ceiling of {ceiling} \
         would have served every one of them as well. This machine was too \
         slow to OBSERVE the key; that is not the same as the key being \
         dead, and the {which} limit must not be deleted on the strength of \
         it.",
        requests.len()
    )
}

/// `count` requests, one every `every`, each answered `took` after it left.
fn evenly_spaced(count: u32, every: std::time::Duration, took: std::time::Duration) -> Vec<Sent> {
    (0..count)
        .map(|i| Sent {
            left: every * i,
            answered: every * i + took,
        })
        .collect()
}

/// The window the judge tests pass in. It is an argument of [`read_burst`],
/// so these tests hold for whatever the limiter's own window is.
const JUDGE_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);

#[test]
fn a_refusal_is_read_as_refused_whatever_the_clock_says() {
    let slow = evenly_spaced(40, std::time::Duration::from_secs(5), JUDGE_WINDOW);
    assert_eq!(
        read_burst(3, &slow, 1, JUDGE_WINDOW),
        BurstReading::Refused,
        "one refusal is evidence of a ceiling at any speed"
    );
}

#[test]
fn the_default_burst_that_failed_in_ci_is_read_as_served() {
    // 40 requests in 1.047179585 s against the default ceiling of 100: the
    // run that failed `Features (group 0, aarch64)` on 2026-11-13.
    let gap = std::time::Duration::from_nanos(1_047_179_585 / 40);
    let burst = evenly_spaced(40, gap, gap);
    assert_eq!(
        read_burst(100, &burst, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "40 requests cannot pass a ceiling of 100 in any window, so no \
         refusal is the expected reading however long the burst took"
    );
}

#[test]
fn a_burst_no_larger_than_its_ceiling_is_served_at_any_speed() {
    let hour = evenly_spaced(40, std::time::Duration::from_secs(90), JUDGE_WINDOW);
    assert_eq!(
        read_burst(40, &hour, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "a burst of exactly the ceiling can never be refused"
    );
}

#[test]
fn seven_requests_inside_one_window_show_a_ceiling_of_three_was_not_applied() {
    let fast = evenly_spaced(
        7,
        std::time::Duration::from_millis(1),
        std::time::Duration::from_millis(1),
    );
    assert_eq!(
        read_burst(3, &fast, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "two windows of three hold six, so a seventh served request inside \
         one window's length is evidence the ceiling was not applied"
    );
}

#[test]
fn a_fast_run_inside_a_slow_burst_is_enough_to_read_it() {
    // Ten slow requests, seven fast ones, then slow again: far longer than a
    // window in total, yet seven of them sit inside 14 ms.
    let mut burst = evenly_spaced(10, std::time::Duration::from_millis(700), JUDGE_WINDOW / 2);
    let base = std::time::Duration::from_secs(8);
    for i in 0..7u32 {
        burst.push(Sent {
            left: base + std::time::Duration::from_millis(2) * i,
            answered: base + std::time::Duration::from_millis(2) * (i + 1),
        });
    }
    burst.push(Sent {
        left: std::time::Duration::from_secs(12),
        answered: std::time::Duration::from_secs(13),
    });
    assert_eq!(
        read_burst(3, &burst, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "the reading needs seven consecutive requests inside one window, \
         not the whole burst"
    );
}

#[test]
fn three_datagrams_inside_one_window_show_a_ceiling_of_one_was_not_applied() {
    let sends = evenly_spaced(
        3,
        std::time::Duration::from_micros(40),
        std::time::Duration::from_micros(30),
    );
    assert_eq!(
        read_burst(1, &sends, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "the hep probe's ceiling of one needs three sends inside a window"
    );
}

#[test]
fn a_limited_burst_spread_over_many_windows_cannot_be_read() {
    let slow = evenly_spaced(
        40,
        std::time::Duration::from_millis(400),
        std::time::Duration::from_millis(390),
    );
    assert_eq!(
        read_burst(3, &slow, 0, JUDGE_WINDOW),
        BurstReading::Unobservable,
        "at most three requests share any window here, which a working \
         ceiling of three serves in full"
    );
}

#[test]
fn six_fast_requests_do_not_show_anything_about_a_ceiling_of_three() {
    let fast = evenly_spaced(
        6,
        std::time::Duration::from_millis(1),
        std::time::Duration::from_millis(1),
    );
    assert_eq!(
        read_burst(3, &fast, 0, JUDGE_WINDOW),
        BurstReading::Unobservable,
        "the limiter's window can restart between the third and the fourth, \
         and a working ceiling then serves all six"
    );
}

#[test]
fn a_run_that_lasts_exactly_the_window_is_not_inside_it() {
    let gap = JUDGE_WINDOW / 7;
    let mut burst = evenly_spaced(7, gap, gap);
    if let Some(last) = burst.last_mut() {
        last.answered = JUDGE_WINDOW;
    }
    assert_eq!(
        read_burst(3, &burst, 0, JUDGE_WINDOW),
        BurstReading::Unobservable,
        "the limiter restarts its window at exactly the window's length"
    );
}

#[test]
fn a_run_one_nanosecond_short_of_the_window_is_inside_it() {
    let gap = JUDGE_WINDOW / 7;
    let mut burst = evenly_spaced(7, gap, gap);
    if let Some(last) = burst.last_mut() {
        last.answered = JUDGE_WINDOW - std::time::Duration::from_nanos(1);
    }
    assert_eq!(
        read_burst(3, &burst, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "seven requests in less than one window cross at most one restart"
    );
}

#[test]
fn a_run_is_measured_to_the_last_answer_not_the_last_send() {
    // All seven leave inside 6 ms; the last answer arrives after two seconds.
    let burst = evenly_spaced(
        7,
        std::time::Duration::from_millis(1),
        std::time::Duration::from_secs(2),
    );
    assert_eq!(
        read_burst(3, &burst, 0, JUDGE_WINDOW),
        BurstReading::Unobservable,
        "the server may have counted the last request any time before its \
         answer, so the sends alone do not place seven inside one window"
    );
}

#[test]
fn a_disabled_ceiling_is_served_whatever_the_count_and_speed() {
    let slow = evenly_spaced(40, std::time::Duration::from_secs(3), JUDGE_WINDOW);
    assert_eq!(
        read_burst(0, &slow, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "0 disables the cap, so nothing can be refused"
    );
    assert_eq!(
        read_burst(0, &[], 0, JUDGE_WINDOW),
        BurstReading::Served,
        "an empty burst under a disabled cap has nothing to refuse either"
    );
}

#[test]
fn a_ceiling_too_large_to_double_does_not_overflow() {
    let fast = evenly_spaced(
        40,
        std::time::Duration::from_millis(1),
        std::time::Duration::from_millis(1),
    );
    assert_eq!(
        read_burst(u64::MAX, &fast, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "40 requests are below the largest ceiling"
    );
}

#[test]
fn a_fast_burst_shorter_than_twice_the_ceiling_plus_one_cannot_be_read() {
    let fast = evenly_spaced(
        40,
        std::time::Duration::from_millis(1),
        std::time::Duration::from_millis(1),
    );
    assert_eq!(
        read_burst(20, &fast, 0, JUDGE_WINDOW),
        BurstReading::Unobservable,
        "a ceiling of 20 serves 40 across one restart; 41 are needed"
    );
    assert_eq!(
        read_burst(19, &fast, 0, JUDGE_WINDOW),
        BurstReading::Served,
        "a ceiling of 19 serves at most 38 across one restart"
    );
}

#[test]
fn the_too_slow_error_names_the_burst_and_forbids_deleting_the_key() {
    let slow = evenly_spaced(
        40,
        std::time::Duration::from_millis(400),
        std::time::Duration::from_millis(390),
    );
    let text = too_slow_to_observe("api", 3, &slow, JUDGE_WINDOW);
    for needle in [
        "the api burst",
        "40 requests",
        "7 consecutive",
        "ceiling of 3",
        "must not be deleted",
    ] {
        assert!(
            text.contains(needle),
            "the error must contain {needle:?}: {text}"
        );
    }
}

/// One documented `[limits]` key and the pair of runs that proves it bites.
struct LimitProbe {
    /// The key name, exactly as it appears in TOML and in the reference.
    key: &'static str,
    /// Whether this build compiled the feature the probe needs. A probe is
    /// only skipped when its whole subsystem is absent; `--all-features`
    /// runs every one.
    enabled: bool,
    /// Returns `(observed_without_the_key, observed_with_the_key)`.
    observe: fn() -> Result<(String, String), TestError>,
    /// Whether the probe's cost is an idle wait: one of its runs proves an
    /// ABSENCE (nothing dropped, nothing refused), which it can only see by
    /// waiting out its whole observation window. Those run on their own
    /// threads while the others run, so the waits overlap instead of adding
    /// up. Measured 2026-09-29: three such probes took ~10 s each of this
    /// test's 37.7 s.
    waits_out_a_window: bool,
}

/// Every field name of [`sipnab::config::LimitsConfig`], read off the struct.
///
/// Serializing the all-`None` default through serde_json keeps each field as
/// a `null` entry, so this follows the struct automatically: a new field
/// appears here the moment it is added, and the gate then demands a probe
/// for it. Deriving the list from the struct rather than from a hand-written
/// constant is the point — a hand-written list is the thing that drifts.
fn limits_struct_keys() -> Result<Vec<String>, TestError> {
    let value = serde_json::to_value(sipnab::config::LimitsConfig::default())?;
    Ok(value
        .as_object()
        .ok_or("LimitsConfig serializes as a map")?
        .keys()
        .cloned()
        .collect())
}

/// The keys the `[limits]` table of `docs/config-reference.md` documents.
fn documented_limits_keys() -> Vec<String> {
    const REFERENCE: &str = include_str!("../docs/config-reference.md");
    let mut keys = Vec::new();
    let mut inside = false;
    for line in REFERENCE.lines() {
        if let Some(heading) = line.strip_prefix("### ") {
            inside = heading.trim() == "[limits]";
            continue;
        }
        if inside
            && let Some(rest) = line.strip_prefix("| `")
            && let Some(key) = rest.split('`').next()
        {
            keys.push(key.to_string());
        }
    }
    keys
}

/// Every probe, one per documented key.
fn limit_probes() -> Vec<LimitProbe> {
    vec![
        LimitProbe {
            key: "dialog_limit",
            enabled: true,
            observe: probe_dialog_limit,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_max_rows",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_max_rows,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_streams",
            enabled: true,
            observe: probe_max_streams,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_reassembly",
            enabled: true,
            observe: probe_max_reassembly,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "hep_rate_limit",
            enabled: cfg!(all(unix, feature = "hep")),
            observe: probe_hep_rate_limit,
            waits_out_a_window: true,
        },
        LimitProbe {
            key: "max_header_line",
            enabled: true,
            observe: probe_max_header_line,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_headers_per_message",
            enabled: true,
            observe: probe_max_headers_per_message,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_messages_per_dialog",
            enabled: true,
            observe: probe_max_messages_per_dialog,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "idle_compact_after_secs",
            enabled: true,
            observe: probe_idle_compact_after_secs,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "keep_messages_per_idle_dialog",
            enabled: true,
            observe: probe_keep_messages_per_idle_dialog,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_audio_frames",
            enabled: true,
            observe: probe_max_audio_frames,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_audio_bytes",
            enabled: cfg!(feature = "vcon"),
            observe: probe_max_audio_bytes,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "lint_max_per_rule",
            enabled: true,
            observe: probe_lint_max_per_rule,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "exec_queue_depth",
            enabled: true,
            observe: probe_exec_queue_depth,
            waits_out_a_window: true,
        },
        LimitProbe {
            key: "mcp_max_body_bytes",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_max_body_bytes,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_max_response_bytes",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_max_response_bytes,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_max_wait_seconds",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_max_wait_seconds,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_sweep_max_files",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_sweep_max_files,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_sweep_deadline_ms",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_sweep_deadline_ms,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_sweep_max_running",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_sweep_max_running,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_sweep_max_held_results",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_sweep_max_held_results,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_sweep_result_retention_secs",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_sweep_result_retention_secs,
            waits_out_a_window: true,
        },
        LimitProbe {
            key: "max_lost_sequences",
            enabled: true,
            observe: probe_max_lost_sequences,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "quality_interval_secs",
            enabled: true,
            observe: probe_quality_interval_secs,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_groups",
            enabled: true,
            observe: probe_max_groups,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_grouped_messages",
            enabled: true,
            observe: probe_max_grouped_messages,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_metadata_file_bytes",
            enabled: true,
            observe: probe_max_metadata_file_bytes,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_gunzip_bytes",
            enabled: true,
            observe: probe_max_gunzip_bytes,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_tcp_buffer",
            enabled: true,
            observe: probe_max_tcp_buffer,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "api_max_rows",
            enabled: cfg!(feature = "api"),
            observe: probe_api_max_rows,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "api_rate_limit_per_peer",
            enabled: cfg!(feature = "api"),
            observe: probe_api_rate_limit_per_peer,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "mcp_max_findings",
            enabled: cfg!(feature = "mcp"),
            observe: probe_mcp_max_findings,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "reassembly_ttl_secs",
            // The KEY is wired on every build; the probe needs a command line
            // to walk the resolver half, and `crate::cli` is native-only.
            enabled: cfg!(feature = "native"),
            observe: probe_reassembly_ttl_secs,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "metrics_max_conn",
            enabled: cfg!(feature = "metrics"),
            observe: probe_metrics_max_conn,
            waits_out_a_window: false,
        },
        LimitProbe {
            key: "max_tracked_peers",
            // Linux-only, and not because the key is: the probe needs THREE
            // distinct source addresses to fill a tracking map, and only Linux
            // routes the whole of 127.0.0.0/8 to loopback without an interface
            // alias. The key itself is wired on every platform — `hep.rs` and
            // `mcp/server.rs` read it from one resolver — and the resolver half
            // is pinned in `cli.rs` everywhere.
            enabled: cfg!(all(target_os = "linux", feature = "hep")),
            observe: probe_max_tracked_peers,
            waits_out_a_window: true,
        },
        LimitProbe {
            key: "max_capture_sources",
            enabled: true,
            observe: probe_max_capture_sources,
            waits_out_a_window: false,
        },
    ]
}

/// Run sipnab over `pcap` with and without `toml`, returning both stdouts
/// reduced by `measure`.
fn observe_stdout(
    pcap: &std::path::Path,
    toml: &str,
    extra: &[&str],
    measure: fn(&str) -> Result<String, TestError>,
) -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let cfg = write_config(&dir, toml)?;
    let pcap = pcap.to_str().ok_or("non-UTF-8 path")?.to_string();

    let mut base: Vec<String> = vec!["-N".into(), "-I".into(), pcap];
    base.extend(extra.iter().map(|s| (*s).to_string()));

    let mut without = base.clone();
    without.push("--no-config".into());
    let (plain, _, code) = run_owned(&without)?;
    assert_eq!(code, 0, "uncapped run should exit cleanly");

    let mut with = base;
    with.push("--config".into());
    with.push(cfg.to_str().ok_or("non-UTF-8 path")?.into());
    let (limited, _, code) = run_owned(&with)?;
    assert_eq!(code, 0, "capped run should exit cleanly");

    Ok((measure(&plain)?, measure(&limited)?))
}

/// `dialog_limit`: eight calls against a cap of three.
fn probe_dialog_limit() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    observe_stdout(
        &pcap,
        "[limits]\ndialog_limit = 3\n",
        &["--json-dialogs"],
        |out| Ok(format!("dialogs={}", dialog_count(out))),
    )
}

/// `max_capture_sources`: two input files against a one-source table.
///
/// The files are the sources whose count is known before the run, so the key
/// bites at startup: sipnab refuses a limit that cannot hold them rather than
/// letting the second file's packets lose their frame pointers. The runtime
/// refusal (a traced process or a HEP sender past the table) is pinned in
/// `capture::packet`'s tests, against the table itself.
fn probe_max_capture_sources() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let a = write_multi_call_pcap(&dir, 1)?;
    let b = dir.path().join("second.pcap");
    std::fs::copy(&a, &b)?;
    let cfg = write_config(&dir, "[limits]\nmax_capture_sources = 1\n")?;
    let observe = |cfg_args: &[&str]| -> Result<String, TestError> {
        let mut args = vec![
            "-N",
            "-I",
            a.to_str().ok_or("non-UTF-8 path")?,
            "-I",
            b.to_str().ok_or("non-UTF-8 path")?,
        ];
        args.extend_from_slice(cfg_args);
        let (_, stderr, code) = run(&args)?;
        Ok(format!(
            "exit={code} names_key={}",
            stderr.contains("max_capture_sources is 1")
        ))
    };
    Ok((
        observe(&["--no-config"])?,
        observe(&["--config", cfg.to_str().ok_or("non-UTF-8 path")?])?,
    ))
}

/// The limit the flag or the config names is the one the process-wide table
/// enforces, read back through `capture_health` from a running server. The
/// startup check alone cannot show that: it reads the resolved value, and a
/// run that never handed that value to the table would still pass it.
#[cfg(feature = "mcp")]
#[test]
fn the_capture_source_limit_reaches_the_table_it_governs() -> Result<(), TestError> {
    fn limit_reported(args: &[&str]) -> Result<u64, TestError> {
        use std::io::{BufRead, BufReader, Write};
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .tied_to_test()
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("stdin")?;
        let mut out = BufReader::new(child.stdout.take().ok_or("stdout")?);
        let mut send = |v: serde_json::Value| -> std::io::Result<()> {
            writeln!(stdin, "{v}")?;
            stdin.flush()
        };
        send(serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2024-11-05","capabilities":{},
                      "clientInfo":{"name":"probe","version":"0"}}}))?;
        let mut line = String::new();
        out.read_line(&mut line)?;
        send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
        send(serde_json::json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"capture_health","arguments":{"sample_seconds":1}}}))?;
        let mut limit = None;
        for _ in 0..40 {
            line.clear();
            if out.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if v["id"] != serde_json::json!(2) {
                continue;
            }
            let text = v["result"]["content"][0]["text"].as_str().ok_or("text")?;
            let health: serde_json::Value = serde_json::from_str(text)?;
            limit = health["capture_sources"]["limit"].as_u64();
            break;
        }
        let _ = child.kill();
        let _ = child.wait();
        limit.ok_or_else(|| TestError::from("capture_health reported the table's limit"))
    }
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 1)?;
    let pcap = pcap.to_str().ok_or("non-UTF-8 path")?;
    let base = ["--mcp", "-N", "-I", pcap, "--quiet"];
    let flag: Vec<&str> = base
        .iter()
        .copied()
        .chain(["--no-config", "--max-capture-sources", "3"])
        .collect();
    assert_eq!(limit_reported(&flag)?, 3, "the flag's limit");
    let cfg = write_config(&dir, "[limits]\nmax_capture_sources = 5\n")?;
    let config: Vec<&str> = base
        .iter()
        .copied()
        .chain(["--config", cfg.to_str().ok_or("non-UTF-8 path")?])
        .collect();
    assert_eq!(limit_reported(&config)?, 5, "the config's limit");

    Ok(())
}

/// `mcp_max_rows`: eight dialogs asked for at once, against a cap of two.
///
/// This probe drives the MCP stdio server rather than stdout, because the key
/// is observable on no other surface. That is the point of the gate it
/// satisfies: a limit that only exists in a resolver is not wired, and this
/// tree already carries six thresholds accepted as parameters that no
/// production caller supplies.
fn probe_mcp_max_rows() -> Result<(String, String), TestError> {
    fn rows_with(
        cfg: Option<&std::path::Path>,
        pcap: &std::path::Path,
    ) -> Result<usize, TestError> {
        use std::io::{BufRead, BufReader, Write};
        let mut args: Vec<String> = vec![
            "--mcp".into(),
            "-N".into(),
            "-I".into(),
            pcap.to_str().ok_or("non-UTF-8 path")?.into(),
            "--quiet".into(),
        ];
        match cfg {
            Some(c) => {
                args.push("--config".into());
                args.push(c.to_str().ok_or("non-UTF-8 path")?.into());
            }
            None => args.push("--no-config".into()),
        }
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .tied_to_test()
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("stdin")?;
        let mut out = BufReader::new(child.stdout.take().ok_or("stdout")?);

        let send =
            |w: &mut std::process::ChildStdin, v: serde_json::Value| -> std::io::Result<()> {
                writeln!(w, "{v}")?;
                w.flush()
            };
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2024-11-05","capabilities":{},
                      "clientInfo":{"name":"probe","version":"0"}}}),
        )?;
        let mut line = String::new();
        out.read_line(&mut line)?;
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","method":"notifications/initialized"}),
        )?;
        // Poll `list_dialogs` until the row count settles, rather than reading
        // it once. A file source is still being ingested when the server begins
        // answering, so the first query can land before every call is in the
        // store -- and an uncapped run that read a half-loaded store would look
        // exactly like a capped one, failing this probe for a reason that has
        // nothing to do with the cap. Under CI load that race is what happened.
        // The cap makes the capped run settle at its ceiling immediately; the
        // uncapped run settles once ingestion finishes. Ask for far more than
        // either cap allows, so the cap is what bounds a settled count.
        let query = |w: &mut std::process::ChildStdin, id: i64| {
            send(
                w,
                serde_json::json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":"list_dialogs","arguments":{"limit":500}}}),
            )
        };
        let read_rows = |out: &mut BufReader<std::process::ChildStdout>,
                         line: &mut String,
                         id: i64|
         -> Option<usize> {
            for _ in 0..40 {
                line.clear();
                if out.read_line(line).unwrap_or(0) == 0 {
                    return None;
                }
                let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                if v["id"] != serde_json::json!(id) {
                    continue;
                }
                let text = v["result"]["content"][0]["text"].as_str().unwrap_or("");
                let parsed: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
                return Some(parsed["dialogs"].as_array().map(Vec::len).unwrap_or(0));
            }
            None
        };

        let mut rows = 0usize;
        let mut stable = 0u32;
        for id in 2i64..102 {
            query(&mut stdin, id)?;
            let Some(n) = read_rows(&mut out, &mut line, id) else {
                break;
            };
            if n == rows {
                stable += 1;
                if stable >= 2 {
                    break;
                }
            } else {
                rows = n;
                stable = 0;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = terminate(&mut child);
        Ok(rows)
    }

    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    let cfg = write_config(&dir, "[limits]\nmcp_max_rows = 2\n")?;
    Ok((
        format!("rows={}", rows_with(None, &pcap)?),
        format!("rows={}", rows_with(Some(&cfg), &pcap)?),
    ))
}

/// `mcp_max_findings`: what one accepted write says is left after it.
///
/// The budget is reported to the agent in every `save_findings` reply, as
/// `remaining`, so the observation is that number after a single write — the
/// same figure the refusal at the end of the budget is counted against. A
/// probe that wrote until it was refused would prove the same thing far more
/// slowly and would not distinguish a cap of 1000 from no cap at all inside a
/// test's patience.
#[cfg(feature = "mcp")]
fn probe_mcp_max_findings() -> Result<(String, String), TestError> {
    fn remaining_after_one_write(
        cfg: Option<&std::path::Path>,
        pcap: &std::path::Path,
    ) -> Result<i64, TestError> {
        use std::io::{BufRead, BufReader, Write};
        let mut args: Vec<String> = vec![
            "--mcp".into(),
            "--mcp-allow-save-findings".into(),
            "-N".into(),
            "-I".into(),
            pcap.to_str().ok_or("non-UTF-8 path")?.into(),
            "--quiet".into(),
        ];
        match cfg {
            Some(c) => {
                args.push("--config".into());
                args.push(c.to_str().ok_or("non-UTF-8 path")?.into());
            }
            None => args.push("--no-config".into()),
        }
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .tied_to_test()
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("stdin")?;
        let mut out = BufReader::new(child.stdout.take().ok_or("stdout")?);

        let send =
            |w: &mut std::process::ChildStdin, v: serde_json::Value| -> std::io::Result<()> {
                writeln!(w, "{v}")?;
                w.flush()
            };
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2024-11-05","capabilities":{},
                      "clientInfo":{"name":"probe","version":"0"}}}),
        )?;
        let mut line = String::new();
        out.read_line(&mut line)?;
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","method":"notifications/initialized"}),
        )?;
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"save_findings",
                      "arguments":{"summary":"probing the findings budget"}}}),
        )?;

        let mut remaining = -1i64;
        for _ in 0..40 {
            line.clear();
            if out.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if v["id"] != serde_json::json!(2) {
                continue;
            }
            let text = v["result"]["content"][0]["text"].as_str().unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
            remaining = parsed["remaining"].as_i64().unwrap_or(-1);
            break;
        }
        let _ = terminate(&mut child);
        Ok(remaining)
    }

    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 2)?;
    let cfg = write_config(&dir, "[limits]\nmcp_max_findings = 3\n")?;
    Ok((
        format!("remaining={}", remaining_after_one_write(None, &pcap)?),
        format!(
            "remaining={}",
            remaining_after_one_write(Some(&cfg), &pcap)?
        ),
    ))
}

/// Placeholder for builds without MCP; the gate never calls it.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_max_findings() -> Result<(String, String), TestError> {
    Err("the mcp_max_findings probe only runs in an `mcp` build".into())
}

/// `lint_max_per_rule`: forty repeats of one rule against a cap of five.
///
/// One dialog, forty `INVITE`s, none with a `Max-Forwards` header, so exactly
/// one rule fires forty times. The cap is per rule per DIALOG, which is why
/// the repeats share a Call-ID and differ only by `CSeq`.
fn probe_lint_max_per_rule() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let frames: Vec<Vec<u8>> = (0..40u32)
        .map(|i| pcap_build::invite_without_max_forwards("lint-probe", &format!("l{i}"), i + 1))
        .collect();
    let pcap = dir.path().join("lint.pcap");
    pcap_build::write_pcap(&pcap, &frames)?;
    observe_stdout(
        &pcap,
        "[limits]\nlint_max_per_rule = 5\n",
        &["--lint"],
        |out| {
            Ok(format!(
                "findings={}",
                out.lines()
                    .filter(|l| l.contains("MAX-FORWARDS-MISSING"))
                    .count()
            ))
        },
    )
}

/// `exec_queue_depth`: eight calls firing a hook that outlives the run,
/// against a depth of one.
///
/// The observation is how many events were DROPPED, which is the only thing
/// the depth decides. The hook sleeps so that every child is still live when
/// the next event arrives — a hook that returned immediately would be reaped
/// between events and the queue would never fill, whatever the depth.
///
/// Observed on stderr rather than stdout: the drop is a warning, because an
/// event whose command never ran is the thing an operator has to be told
/// about.
fn probe_exec_queue_depth() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    let cfg_dir = tempfile::tempdir()?;
    let cfg = write_config(&cfg_dir, "[limits]\nexec_queue_depth = 1\n")?;
    let pcap = pcap.to_str().ok_or("non-UTF-8 path")?.to_string();

    let count = |err: &str| {
        format!(
            "dropped={}",
            err.lines().filter(|l| l.contains("dropping event")).count()
        )
    };

    let (_, plain, code) = run(&[
        "-N",
        "-I",
        &pcap,
        "--on-dialog-exec",
        "sleep 5",
        "--no-config",
    ])?;
    assert_eq!(code, 0, "uncapped run should exit cleanly");

    let (_, limited, code) = run(&[
        "-N",
        "-I",
        &pcap,
        "--on-dialog-exec",
        "sleep 5",
        "--config",
        cfg.to_str().ok_or("non-UTF-8 path")?,
    ])?;
    assert_eq!(code, 0, "capped run should exit cleanly");

    Ok((count(&plain), count(&limited)))
}

/// `max_lost_sequences`: 1200 losses retained against a cap of 100.
///
/// The observation is the BURST COUNT the burst/gap analysis reports, not the
/// length of any log: the retained log is the only window that analysis can
/// reason over, so shrinking it is visible as bursts that stop being counted.
/// A capture losing three of every ten packets over 4000 sequence numbers
/// holds 400 bursts; the shipped 1000-loss retention sees 333 of them and a
/// 100-loss retention sees 33.
fn probe_max_lost_sequences() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("lossy-call.pcap");
    pcap_build::write_pcap(
        &pcap,
        &pcap_build::sdp_call_with_lossy_rtp("loss-probe", 4000, 3),
    )?;
    observe_stdout(
        &pcap,
        "[limits]\nmax_lost_sequences = 100\n",
        &["--json-dialogs"],
        |out| Ok(format!("bursts={}", first_stream_burst_count(out)?)),
    )
}

/// Bursts the first dialog's first stream reported, off `--json-dialogs`.
fn first_stream_burst_count(stdout: &str) -> Result<i64, TestError> {
    let line = stdout
        .lines()
        .find(|l| l.starts_with('{'))
        .ok_or("the probe capture must produce one dialog")?;
    let v: serde_json::Value = serde_json::from_str(line)?;
    v["streams"][0]["burst_gap"]["burst_count"]
        .as_i64()
        .ok_or_else(|| "the linked stream must carry a burst/gap analysis".into())
}

/// `quality_interval_secs`: thirty seconds of media, snapshotted at the
/// shipped five-second period and then at one second.
///
/// Counts the snapshots the stream published rather than inspecting the
/// setting. A period honored nowhere still parses, still validates and still
/// prints nothing different — which is the whole class of defect this gate
/// exists for.
fn probe_quality_interval_secs() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("half-minute.pcap");
    // 1500 packets at 20 ms is thirty seconds of wall clock, so the shipped
    // five-second period closes several intervals and a one-second period
    // closes several times more. A shorter capture would leave both at one
    // and the two observations would agree for the wrong reason.
    pcap_build::write_pcap_at(
        &pcap,
        &pcap_build::sdp_call_with_lossy_rtp_at("interval-probe", 1500, 1, 20),
        1,
    )?;
    observe_stdout(
        &pcap,
        "[limits]\nquality_interval_secs = 1\n",
        &["--json-dialogs"],
        |out| Ok(format!("snapshots={}", first_stream_interval_count(out)?)),
    )
}

/// Quality snapshots the first dialog's first stream published.
fn first_stream_interval_count(stdout: &str) -> Result<usize, TestError> {
    let line = stdout
        .lines()
        .find(|l| l.starts_with('{'))
        .ok_or("the probe capture must produce one dialog")?;
    let v: serde_json::Value = serde_json::from_str(line)?;
    Ok(v["streams"][0]["quality_intervals"]
        .as_array()
        .ok_or("the linked stream must carry a quality trend")?
        .len())
}

/// `max_groups`: eight Call-IDs grouped against a cap of two.
fn probe_max_groups() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    observe_stdout(
        &pcap,
        "[limits]\nmax_groups = 2\n",
        &["--group-by", "call-id"],
        |out| Ok(format!("groups={}", out.matches("── call-id ").count())),
    )
}

/// `max_grouped_messages`: a 56-message grouped run against a cap of three.
///
/// Distinct from `max_groups` above: the group cap bounds how many groups
/// exist, this one how much rendered output they hold between them, so the
/// observation is the MESSAGE count under an unrestricted number of groups.
fn probe_max_grouped_messages() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    observe_stdout(
        &pcap,
        "[limits]\nmax_grouped_messages = 3\n",
        &["--group-by", "call-id"],
        |out| {
            Ok(format!(
                "messages={}",
                out.lines().filter(|l| l.contains(" -> ")).count()
            ))
        },
    )
}

/// `max_metadata_file_bytes`: a pcapng stripped of its secrets, against a
/// ceiling of ten bytes.
///
/// `--strip-secrets` is the command that reads a whole pcapng into memory, so
/// it is where the ceiling bites. It also runs BEFORE the ordinary config
/// load, which is why this probe is worth having: the key reaching it is not
/// something the other paths prove.
fn probe_max_metadata_file_bytes() -> Result<(String, String), TestError> {
    fn strip_with(extra: &[&str]) -> Result<String, TestError> {
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("secrets.pcapng");
        let dst = dir.path().join("stripped.pcapng");
        pcap_build::write_pcapng_with_dsb(
            &src,
            "CLIENT_RANDOM abcd 0123\n",
            &pcap_build::udp_frame([10, 0, 0, 1], [10, 0, 0, 2], 5060, 5060, b"OPTIONS\r\n\r\n"),
        )?;
        let mut args: Vec<String> = vec![
            "-N".into(),
            "-I".into(),
            src.to_str().ok_or("non-UTF-8 path")?.into(),
            "--strip-secrets".into(),
            dst.to_str().ok_or("non-UTF-8 path")?.into(),
            "--no-cli-print".into(),
        ];
        args.extend(extra.iter().map(|s| (*s).to_string()));
        let (_out, _err, code) = run_owned(&args)?;
        if code == 0 && dst.exists() {
            Ok("stripped".into())
        } else {
            Ok("refused".into())
        }
    }
    let dir = tempfile::tempdir()?;
    let cfg = write_config(&dir, "[limits]\nmax_metadata_file_bytes = 10\n")?;
    Ok((
        strip_with(&["--no-config"])?,
        strip_with(&["--config", cfg.to_str().ok_or("non-UTF-8 path")?])?,
    ))
}

/// `max_gunzip_bytes`: a gzip-compressed pcapng against a 100-byte inflation
/// ceiling.
///
/// Driven through `--strip-secrets`, because that is a path where sipnab does
/// the inflating. The packet stream of a `-I capture.pcap.gz` is decompressed
/// by libpcap itself and this ceiling never sees it; what sipnab inflates is
/// the pcapng it reads for embedded names and TLS secrets, and the copy
/// `--strip-secrets` rewrites.
fn probe_max_gunzip_bytes() -> Result<(String, String), TestError> {
    fn strip_gzipped_with(extra: &[&str]) -> Result<String, TestError> {
        let dir = tempfile::tempdir()?;
        let plain = dir.path().join("secrets.pcapng");
        let gz = dir.path().join("secrets.pcapng.gz");
        let dst = dir.path().join("stripped.pcapng");
        pcap_build::write_pcapng_with_dsb(
            &plain,
            "CLIENT_RANDOM abcd 0123\n",
            &pcap_build::udp_frame([10, 0, 0, 1], [10, 0, 0, 2], 5060, 5060, b"OPTIONS\r\n\r\n"),
        )?;
        std::fs::write(&gz, pcap_build::gzip_stored(&std::fs::read(&plain)?))?;
        let mut args: Vec<String> = vec![
            "-N".into(),
            "-I".into(),
            gz.to_str().ok_or("non-UTF-8 path")?.into(),
            "--strip-secrets".into(),
            dst.to_str().ok_or("non-UTF-8 path")?.into(),
            "--no-cli-print".into(),
        ];
        args.extend(extra.iter().map(|s| (*s).to_string()));
        let (_out, _err, code) = run_owned(&args)?;
        if code == 0 && dst.exists() {
            Ok("stripped".into())
        } else {
            Ok("refused".into())
        }
    }

    let dir = tempfile::tempdir()?;
    let cfg = write_config(&dir, "[limits]\nmax_gunzip_bytes = 100\n")?;
    Ok((
        strip_gzipped_with(&["--no-config"])?,
        strip_gzipped_with(&["--config", cfg.to_str().ok_or("non-UTF-8 path")?])?,
    ))
}

/// `max_tcp_buffer`: a 100 KiB SIP/TCP INVITE against the shipped 64 KiB.
///
/// The one cap in this registry that DESTROYS data. At the shipped ceiling the
/// INVITE is dropped as oversized (D17), so the dialog holds only the `200 OK`
/// that answered a request sipnab never reported; at 256 KiB the same bytes
/// produce both messages.
///
/// The observation is the dialog's MESSAGE count, not the dialog count: the
/// answer alone still opens a dialog, so counting dialogs would report `1` in
/// both runs and this probe would pass while the INVITE was being destroyed —
/// which is exactly the shape of failure this registry exists to catch.
fn probe_max_tcp_buffer() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("big-tcp-invite.pcap");
    pcap_build::write_pcap(
        &pcap,
        &pcap_build::tcp_sip_call_with_body("big-tcp-probe", 100_000, false),
    )?;
    observe_stdout(
        &pcap,
        "[limits]\nmax_tcp_buffer = 262144\n",
        &["--json-dialogs"],
        |out| Ok(format!("messages={}", first_dialog_msg_count(out)?)),
    )
}

/// Messages the first reported dialog carried, off `--json-dialogs`.
fn first_dialog_msg_count(stdout: &str) -> Result<i64, TestError> {
    let Some(line) = stdout.lines().find(|l| l.starts_with('{')) else {
        return Ok(0);
    };
    let v: serde_json::Value = serde_json::from_str(line)?;
    v["msg_count"]
        .as_i64()
        .ok_or_else(|| "a dialog carries msg_count".into())
}

/// `mcp_max_body_bytes`: one `search_messages` snippet against a 64-byte
/// ceiling.
///
/// Driven over the MCP stdio server for the same reason `mcp_max_rows` is:
/// there is no other surface this key is visible on, and a cap that only
/// exists in a resolver is not wired.
#[cfg(feature = "mcp")]
fn probe_mcp_max_body_bytes() -> Result<(String, String), TestError> {
    fn snippet_len(
        cfg: Option<&std::path::Path>,
        pcap: &std::path::Path,
    ) -> Result<usize, TestError> {
        use std::io::{BufRead, BufReader, Write};
        let mut args: Vec<String> = vec![
            "--mcp".into(),
            "-N".into(),
            "-I".into(),
            pcap.to_str().ok_or("non-UTF-8 path")?.into(),
            "--quiet".into(),
        ];
        match cfg {
            Some(c) => {
                args.push("--config".into());
                args.push(c.to_str().ok_or("non-UTF-8 path")?.into());
            }
            None => args.push("--no-config".into()),
        }
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .tied_to_test()
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("stdin")?;
        let mut out = BufReader::new(child.stdout.take().ok_or("stdout")?);

        let send =
            |w: &mut std::process::ChildStdin, v: serde_json::Value| -> std::io::Result<()> {
                writeln!(w, "{v}")?;
                w.flush()
            };
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2024-11-05","capabilities":{},
                      "clientInfo":{"name":"probe","version":"0"}}}),
        )?;
        let mut line = String::new();
        out.read_line(&mut line)?;
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","method":"notifications/initialized"}),
        )?;
        // The server answers tools while it is still reading the capture, so
        // a search sent straight after `initialize` can find nothing yet: on a
        // loaded macOS runner both runs then reported `snippet=0` and the key
        // looked unwired. Ask again until the INVITE is there, within a bound.
        let mut len = 0usize;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut id = 2u64;
        while len == 0 && std::time::Instant::now() < deadline {
            send(
                &mut stdin,
                serde_json::json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":"search_messages","arguments":{"query":"INVITE","limit":1}}}),
            )?;
            for _ in 0..40 {
                line.clear();
                if out.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                    continue;
                };
                if v["id"] != serde_json::json!(id) {
                    continue;
                }
                let text = v["result"]["content"][0]["text"].as_str().unwrap_or("");
                let parsed: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
                len = parsed[0]["snippet"]
                    .as_str()
                    .map(str::len)
                    .or_else(|| parsed["hits"][0]["snippet"].as_str().map(str::len))
                    .unwrap_or(0);
                break;
            }
            if len == 0 {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            id += 1;
        }
        let _ = terminate(&mut child);
        Ok(len)
    }

    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 1)?;
    let cfg = write_config(&dir, "[limits]\nmcp_max_body_bytes = 64\n")?;
    Ok((
        format!("snippet={}", snippet_len(None, &pcap)?),
        format!("snippet={}", snippet_len(Some(&cfg), &pcap)?),
    ))
}

/// Placeholder for a build without the `mcp` feature; the registry marks the
/// probe disabled, so it is never called.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_max_body_bytes() -> Result<(String, String), TestError> {
    Ok((String::new(), String::new()))
}

/// `mcp_max_response_bytes`: a page of eight dialogs against a 2048-byte
/// response ceiling.
///
/// Driven over the MCP stdio server for the reason `mcp_max_body_bytes` is.
/// The observation is `returned` on a `list_dialogs` page asked for with
/// `limit: 8`, read only once the response says `source_exhausted: true`:
/// a page read while the file is still loading holds fewer dialogs for a
/// reason that has nothing to do with this key, and would make it look wired
/// when it is not, or unwired when it is.
#[cfg(feature = "mcp")]
fn probe_mcp_max_response_bytes() -> Result<(String, String), TestError> {
    fn rows_returned(
        cfg: Option<&std::path::Path>,
        pcap: &std::path::Path,
    ) -> Result<String, TestError> {
        use std::io::{BufRead, BufReader, Write};
        let mut args: Vec<String> = vec![
            "--mcp".into(),
            "-N".into(),
            "-I".into(),
            pcap.to_str().ok_or("non-UTF-8 path")?.into(),
            "--quiet".into(),
        ];
        match cfg {
            Some(c) => {
                args.push("--config".into());
                args.push(c.to_str().ok_or("non-UTF-8 path")?.into());
            }
            None => args.push("--no-config".into()),
        }
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .tied_to_test()
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("stdin")?;
        let mut out = BufReader::new(child.stdout.take().ok_or("stdout")?);
        let send =
            |w: &mut std::process::ChildStdin, v: serde_json::Value| -> std::io::Result<()> {
                writeln!(w, "{v}")?;
                w.flush()
            };
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2024-11-05","capabilities":{},
                      "clientInfo":{"name":"probe","version":"0"}}}),
        )?;
        let mut line = String::new();
        out.read_line(&mut line)?;
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        )?;

        let mut answer = String::from("never exhausted");
        'poll: for id in 2..202u64 {
            send(
                &mut stdin,
                serde_json::json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":"list_dialogs","arguments":{"limit":8}}}),
            )?;
            loop {
                line.clear();
                if out.read_line(&mut line).unwrap_or(0) == 0 {
                    break 'poll;
                }
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                    continue;
                };
                if v["id"] != serde_json::json!(id) {
                    continue;
                }
                let text = v["result"]["content"][0]["text"].as_str().unwrap_or("");
                let page: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
                if page["source_exhausted"] == serde_json::json!(true) {
                    answer = format!(
                        "returned={} truncated_by={}",
                        page["returned"], page["truncated_by"]
                    );
                    break 'poll;
                }
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = terminate(&mut child);
        Ok(answer)
    }

    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    let cfg = write_config(&dir, "[limits]\nmcp_max_response_bytes = 2048\n")?;
    Ok((
        rows_returned(None, &pcap)?,
        rows_returned(Some(&cfg), &pcap)?,
    ))
}

/// Placeholder for a build without the `mcp` feature; the registry marks the
/// probe disabled, so it is never called.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_max_response_bytes() -> Result<(String, String), TestError> {
    Ok((String::new(), String::new()))
}

/// `mcp_max_wait_seconds`: an hour asked for against a one-second ceiling.
///
/// Driven over the MCP stdio server for the same reason `mcp_max_body_bytes`
/// is: there is no other surface this key is visible on.
///
/// The observation is the EFFECTIVE deadline `await_condition` reports, which
/// is the value it actually waited to, not a copy of the setting: the tool
/// computes it as `min(requested, ceiling)` and answers with it. Asking for an
/// hour makes the ceiling the only thing that can decide the answer.
#[cfg(feature = "mcp")]
fn probe_mcp_max_wait_seconds() -> Result<(String, String), TestError> {
    fn effective_timeout(
        cfg: Option<&std::path::Path>,
        pcap: &std::path::Path,
    ) -> Result<u64, TestError> {
        use std::io::{BufRead, BufReader, Write};
        let mut args: Vec<String> = vec![
            "--mcp".into(),
            "-N".into(),
            "-I".into(),
            pcap.to_str().ok_or("non-UTF-8 path")?.into(),
            "--quiet".into(),
        ];
        match cfg {
            Some(c) => {
                args.push("--config".into());
                args.push(c.to_str().ok_or("non-UTF-8 path")?.into());
            }
            None => args.push("--no-config".into()),
        }
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .tied_to_test()
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("stdin")?;
        let mut out = BufReader::new(child.stdout.take().ok_or("stdout")?);

        let send =
            |w: &mut std::process::ChildStdin, v: serde_json::Value| -> std::io::Result<()> {
                writeln!(w, "{v}")?;
                w.flush()
            };
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2024-11-05","capabilities":{},
                      "clientInfo":{"name":"probe","version":"0"}}}),
        )?;
        let mut line = String::new();
        out.read_line(&mut line)?;
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","method":"notifications/initialized"}),
        )?;
        // A filter every capture with one INVITE satisfies, so the wait ends on
        // its first look and the probe measures the ceiling rather than the
        // clock.
        send(
            &mut stdin,
            serde_json::json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"await_condition","arguments":{
                "filter":"method == 'INVITE'","timeout_seconds":3600}}}),
        )?;

        let mut seconds = 0u64;
        for _ in 0..40 {
            line.clear();
            if out.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if v["id"] != serde_json::json!(2) {
                continue;
            }
            let text = v["result"]["content"][0]["text"].as_str().unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
            seconds = parsed["timeout_seconds"].as_u64().unwrap_or(0);
            break;
        }
        let _ = terminate(&mut child);
        Ok(seconds)
    }

    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 1)?;
    let cfg = write_config(&dir, "[limits]\nmcp_max_wait_seconds = 1\n")?;
    Ok((
        format!("timeout={}", effective_timeout(None, &pcap)?),
        format!("timeout={}", effective_timeout(Some(&cfg), &pcap)?),
    ))
}

/// Placeholder for a build without the `mcp` feature; the registry marks the
/// probe disabled, so it is never called.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_max_wait_seconds() -> Result<(String, String), TestError> {
    Ok((String::new(), String::new()))
}

/// One MCP stdio server with `root` as its file root, driven one tool call
/// at a time. The process is terminated when this is dropped.
#[cfg(feature = "mcp")]
struct McpSession {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    out: std::io::BufReader<std::process::ChildStdout>,
    next_id: u64,
}

#[cfg(feature = "mcp")]
impl McpSession {
    /// Start the server on `pcap` with `cfg` (or `--no-config`) and finish
    /// the MCP handshake.
    fn start(
        cfg: Option<&std::path::Path>,
        pcap: &std::path::Path,
        root: &std::path::Path,
    ) -> Result<Self, TestError> {
        use std::io::BufRead;
        let mut args: Vec<String> = vec![
            "--mcp".into(),
            "-N".into(),
            "-I".into(),
            pcap.to_str().ok_or("non-UTF-8 path")?.into(),
            "--mcp-file-root".into(),
            root.to_str().ok_or("non-UTF-8 path")?.into(),
            "--quiet".into(),
        ];
        match cfg {
            Some(c) => {
                args.push("--config".into());
                args.push(c.to_str().ok_or("non-UTF-8 path")?.into());
            }
            None => args.push("--no-config".into()),
        }
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .tied_to_test()
            .spawn()?;
        let stdin = child.stdin.take().ok_or("stdin")?;
        let out = std::io::BufReader::new(child.stdout.take().ok_or("stdout")?);
        let mut session = Self {
            child,
            stdin,
            out,
            next_id: 2,
        };
        session.send(serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2024-11-05","capabilities":{},
                  "clientInfo":{"name":"probe","version":"0"}}}))?;
        let mut line = String::new();
        session.out.read_line(&mut line)?;
        session.send(serde_json::json!({
        "jsonrpc":"2.0","method":"notifications/initialized"}))?;
        Ok(session)
    }

    /// Write one JSON-RPC message.
    fn send(&mut self, v: serde_json::Value) -> Result<(), TestError> {
        use std::io::Write;
        writeln!(self.stdin, "{v}")?;
        self.stdin.flush()?;
        Ok(())
    }

    /// Call tool `name` with `arguments` and return the JSON-RPC response to
    /// it (`null` when none arrived): `result` for an answer, `error` for a
    /// refusal.
    fn call(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value, TestError> {
        use std::io::BufRead;
        let id = self.next_id;
        self.next_id += 1;
        self.send(serde_json::json!({
        "jsonrpc":"2.0","id":id,"method":"tools/call",
        "params":{"name":name,"arguments":arguments}}))?;
        let mut line = String::new();
        for _ in 0..40 {
            line.clear();
            if self.out.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if v["id"] == serde_json::json!(id) {
                return Ok(v);
            }
        }
        Ok(serde_json::Value::Null)
    }
}

#[cfg(feature = "mcp")]
impl Drop for McpSession {
    fn drop(&mut self) {
        let _ = terminate(&mut self.child);
    }
}

/// The tool's JSON answer inside a JSON-RPC response, or `null` for a
/// refusal or no response.
#[cfg(feature = "mcp")]
fn tool_answer(response: &serde_json::Value) -> serde_json::Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    serde_json::from_str(text).unwrap_or_default()
}

/// Run `find_in_captures` once over the MCP stdio server, with `root` as the
/// file root, and return the tool's JSON answer (`null` when none arrived).
///
/// The `[limits]` sweep keys are visible on no other surface, so their
/// probes drive this tool the way `probe_mcp_max_wait_seconds` drives
/// `await_condition`.
#[cfg(feature = "mcp")]
fn mcp_find_in_captures(
    cfg: Option<&std::path::Path>,
    pcap: &std::path::Path,
    root: &std::path::Path,
) -> Result<serde_json::Value, TestError> {
    let mut session = McpSession::start(cfg, pcap, root)?;
    let response = session.call(
        "find_in_captures",
        serde_json::json!({"filter":"method == 'INVITE'"}),
    )?;
    Ok(tool_answer(&response))
}

/// A file root of `count` links to the largest pcapng fixture, so a sweep of
/// it is still reading when the next tool call arrives.
///
/// Hard links rather than symbolic ones: the sweep skips a symbolic link in
/// the file root (MCP-SWEEP-FOLLOWS-SYMLINKS), and a hard link is a regular
/// file that writes none of the fixture's bytes. Where the temp directory is
/// on another filesystem than the repository, a hard link fails and the file
/// is copied instead.
#[cfg(feature = "mcp")]
fn slow_sweep_root(dir: &tempfile::TempDir, count: usize) -> Result<PathBuf, TestError> {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("pcap-samples")
        .join("sipp-branch-scenario.pcapng");
    let root = dir.path().join("slow-root");
    std::fs::create_dir(&root)?;
    for i in 0..count {
        let name = root.join(format!("rot-{i:02}.pcapng"));
        if std::fs::hard_link(&fixture, &name).is_err() {
            std::fs::copy(&fixture, &name)?;
        }
    }
    Ok(root)
}

/// `mcp_sweep_max_running`: a second sweep started while the first still
/// reads, against a running bound of one.
///
/// The observation is whether the server admitted the second sweep, not a
/// copy of the setting. The first sweep reads twenty large files, so it is
/// still running when the second call arrives; the premise is asserted, so a
/// first sweep that finished early fails here rather than reading as a dead
/// key.
#[cfg(feature = "mcp")]
fn probe_mcp_sweep_max_running() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 1)?;
    let root = slow_sweep_root(&dir, 20)?;
    let cfg = write_config(&dir, "[limits]\nmcp_sweep_max_running = 1\n")?;
    let second = |cfg: Option<&std::path::Path>| -> Result<String, TestError> {
        let mut session = McpSession::start(cfg, &pcap, &root)?;
        let args = serde_json::json!({"filter":"method == 'INVITE'","wait_seconds":0});
        let first = tool_answer(&session.call("find_in_captures", args.clone())?);
        assert_eq!(
            first["status"], "running",
            "premise: the first sweep must still be running: {first}"
        );
        let response = session.call("find_in_captures", args)?;
        Ok(match response["error"]["message"].as_str() {
            Some(m) if m.contains("--mcp-sweep-max-running") => "second=refused".to_string(),
            Some(m) => format!("second=error:{m}"),
            None => format!("second={}", tool_answer(&response)["status"]),
        })
    };
    Ok((second(None)?, second(Some(&cfg))?))
}

/// Placeholder for a build without the `mcp` feature; the registry marks the
/// probe disabled, so it is never called.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_sweep_max_running() -> Result<(String, String), TestError> {
    Ok((String::new(), String::new()))
}

/// What polling a sweep job until it stops running produced.
#[cfg(feature = "mcp")]
enum Settled {
    /// The poll was refused, with the server's message.
    Refused(String),
    /// The result was handed over, with the instant the poll that got it was
    /// sent.
    HandedOver(serde_json::Value, std::time::Instant),
}

/// Poll job `id` until the server either hands its result over or refuses
/// the poll.
///
/// A poll that finds the job running hands nothing over and drops nothing
/// (only finished results are reaped), so repeating it changes no state the
/// probes observe. The 600 s ceiling is a liveness bound for a sweep that
/// never ends, not a measurement.
#[cfg(feature = "mcp")]
fn poll_until_settled(
    session: &mut McpSession,
    id: &str,
    wait_seconds: u64,
) -> Result<Settled, TestError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    loop {
        let sent = std::time::Instant::now();
        let response = session.call(
            "find_in_captures_status",
            serde_json::json!({"job_id":id,"wait_seconds":wait_seconds}),
        )?;
        if let Some(m) = response["error"]["message"].as_str() {
            return Ok(Settled::Refused(m.to_string()));
        }
        let answer = tool_answer(&response);
        if answer["status"] != "running" {
            return Ok(Settled::HandedOver(answer, sent));
        }
        if std::time::Instant::now() > deadline {
            return Err(format!("sweep {id} still ran after 600 s: {answer}").into());
        }
        if wait_seconds == 0 {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
}

/// The latest instant a handed-over result can have been ready at, given an
/// instant no earlier than its sweep's start.
///
/// The server stamps a job's start before it replies to the call that
/// started it, so `start_bound`, read when that reply arrives, is no earlier
/// than the start. The result's `elapsed_ms` is truncated to the
/// millisecond, hence the one added.
#[cfg(feature = "mcp")]
fn ready_no_later_than(
    start_bound: std::time::Instant,
    answer: &serde_json::Value,
) -> Result<std::time::Instant, TestError> {
    let ran = answer["progress"]["elapsed_ms"]
        .as_u64()
        .ok_or("the result's elapsed_ms")?
        .saturating_add(1);
    Ok(start_bound + std::time::Duration::from_millis(ran))
}

/// `mcp_sweep_max_held_results`: two finished results against a held bound
/// of one.
///
/// Sweep A reads twenty large files and sweep B one, both started without
/// waiting. A poll that waits for A then finds B finished too, so with a
/// bound of one the reap drops A, the older result, and the poll is refused;
/// without the key A's result is handed over.
///
/// Both halves of that assume something about timing, and both are checked. A
/// single poll waiting 30 s for A found it still running on a host with a
/// load average near 90, and both runs then reported `running`, which reads
/// as a dead key; so A is polled until it stops. Each poll waits for nothing
/// (`wait_seconds` 0), so the instant it is sent is within one poll of the
/// reap it triggers. A's result handed over is evidence only when B had
/// finished before that poll was sent, which B's own `elapsed_ms` shows; when
/// it had not, the pair is run again.
#[cfg(feature = "mcp")]
fn probe_mcp_sweep_max_held_results() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 1)?;
    let root = slow_sweep_root(&dir, 20)?;
    let cfg = write_config(&dir, "[limits]\nmcp_sweep_max_held_results = 1\n")?;
    let poll_a = |cfg: Option<&std::path::Path>| -> Result<String, TestError> {
        let mut session = McpSession::start(cfg, &pcap, &root)?;
        for _ in 0..5 {
            let a = tool_answer(&session.call(
                "find_in_captures",
                serde_json::json!({"filter":"method == 'INVITE'","wait_seconds":0}),
            )?);
            assert_eq!(a["status"], "running", "premise: A is still reading: {a}");
            let b = tool_answer(&session.call(
                "find_in_captures",
                serde_json::json!({"filter":"method == 'INVITE'","wait_seconds":0,"max_files":1}),
            )?);
            let b_start_bound = std::time::Instant::now();
            assert_eq!(b["status"], "running", "premise: B started as a job: {b}");
            let a_id = a["job_id"].as_str().ok_or("A's job id")?;
            let b_id = b["job_id"].as_str().ok_or("B's job id")?;
            let (a_answer, a_sent) = match poll_until_settled(&mut session, a_id, 0)? {
                Settled::Refused(m) if m.contains("unknown sweep job") => {
                    return Ok("a=dropped".to_string());
                }
                Settled::Refused(m) => return Ok(format!("a=error:{m}")),
                Settled::HandedOver(answer, sent) => (answer, sent),
            };
            let Settled::HandedOver(b_answer, _) = poll_until_settled(&mut session, b_id, 30)?
            else {
                return Err("B's result was refused after A's was handed over".into());
            };
            if ready_no_later_than(b_start_bound, &b_answer)? < a_sent {
                return Ok(format!("a={}", a_answer["status"]));
            }
        }
        Err(
            "five times in a row sweep B had not finished when sweep A was \
             polled, so the held bound was never reached"
                .into(),
        )
    };
    Ok((poll_a(None)?, poll_a(Some(&cfg))?))
}

/// Placeholder for a build without the `mcp` feature; the registry marks the
/// probe disabled, so it is never called.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_sweep_max_held_results() -> Result<(String, String), TestError> {
    Ok((String::new(), String::new()))
}

/// `mcp_sweep_result_retention_secs`: a finished result polled more than
/// one second after it finished, against a retention of one second.
///
/// The sweep reads one large file, so it is still running when the call
/// that started it returns. With the key the result has expired and the poll
/// is refused; without it the result is handed over.
///
/// The premise is that the result finished more than the retention before
/// the poll, and it is checked rather than assumed. A fixed three-second
/// sleep made it a guess about the machine: on a loaded host the sweep was
/// still running at the poll, or had finished less than a second before it,
/// and both runs then reported the same thing, which reads as a dead key. A
/// poll that finds the sweep running hands nothing over, so it is repeated.
/// A result that is handed over counts as evidence only when its own
/// `elapsed_ms` shows it finished more than the retention before the poll
/// was sent; one handed over sooner says nothing about the key, so the sweep
/// is run again with the first poll moved past its measured duration.
#[cfg(feature = "mcp")]
fn probe_mcp_sweep_result_retention_secs() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 1)?;
    let root = slow_sweep_root(&dir, 1)?;
    let retention = std::time::Duration::from_secs(1);
    let cfg = write_config(&dir, "[limits]\nmcp_sweep_result_retention_secs = 1\n")?;
    let poll_late = |cfg: Option<&std::path::Path>| -> Result<String, TestError> {
        let mut session = McpSession::start(cfg, &pcap, &root)?;
        let mut first_poll = std::time::Duration::from_secs(3);
        for _ in 0..5 {
            let started = tool_answer(&session.call(
                "find_in_captures",
                serde_json::json!({"filter":"method == 'INVITE'","wait_seconds":0}),
            )?);
            let start_bound = std::time::Instant::now();
            assert_eq!(
                started["status"], "running",
                "premise: the sweep is a job: {started}"
            );
            let id = started["job_id"].as_str().ok_or("a job id")?;
            std::thread::sleep(first_poll);
            let (answer, sent) = match poll_until_settled(&mut session, id, 0)? {
                Settled::Refused(m) if m.contains("unknown sweep job") => {
                    return Ok("result=expired".to_string());
                }
                Settled::Refused(m) => return Ok(format!("result=error:{m}")),
                Settled::HandedOver(answer, sent) => (answer, sent),
            };
            // The server reads its clock after the poll is sent, which only
            // adds age, so this is the least age the result had at the reap.
            // The 50 ms keeps the comparison off the boundary.
            let ready = ready_no_later_than(start_bound, &answer)?;
            if sent.saturating_duration_since(ready)
                > retention + std::time::Duration::from_millis(50)
            {
                return Ok(format!("result={}", answer["status"]));
            }
            first_poll = ready.saturating_duration_since(start_bound) + retention * 3;
        }
        Err(
            "five sweeps in a row finished too close to their poll to say \
             anything about the retention"
                .into(),
        )
    };
    Ok((poll_late(None)?, poll_late(Some(&cfg))?))
}

/// Placeholder for a build without the `mcp` feature; the registry marks the
/// probe disabled, so it is never called.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_sweep_result_retention_secs() -> Result<(String, String), TestError> {
    Ok((String::new(), String::new()))
}

/// `mcp_sweep_max_files`: a three-file root against a one-file ceiling.
///
/// The observation is `files_examined`, the number of files the sweep read,
/// not a copy of the setting.
#[cfg(feature = "mcp")]
fn probe_mcp_sweep_max_files() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 1)?;
    let root = dir.path().join("root");
    std::fs::create_dir(&root)?;
    for name in ["a.pcap", "b.pcap", "c.pcap"] {
        std::fs::copy(&pcap, root.join(name))?;
    }
    let cfg = write_config(&dir, "[limits]\nmcp_sweep_max_files = 1\n")?;
    let examined = |v: serde_json::Value| format!("examined={}", v["sweep"]["files_examined"]);
    Ok((
        examined(mcp_find_in_captures(None, &pcap, &root)?),
        examined(mcp_find_in_captures(Some(&cfg), &pcap, &root)?),
    ))
}

/// Placeholder for a build without the `mcp` feature; the registry marks the
/// probe disabled, so it is never called.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_sweep_max_files() -> Result<(String, String), TestError> {
    Ok((String::new(), String::new()))
}

/// `mcp_sweep_deadline_ms`: the deadline the sweep reports it ran under.
///
/// The tool reports the EFFECTIVE limits, after the clamp, so this observes
/// the value the sweep loop used without waiting out a deadline.
#[cfg(feature = "mcp")]
fn probe_mcp_sweep_deadline_ms() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 1)?;
    let root = dir.path().join("root");
    std::fs::create_dir(&root)?;
    std::fs::copy(&pcap, root.join("a.pcap"))?;
    let cfg = write_config(&dir, "[limits]\nmcp_sweep_deadline_ms = 1234\n")?;
    let deadline = |v: serde_json::Value| format!("deadline_ms={}", v["limits"]["deadline_ms"]);
    Ok((
        deadline(mcp_find_in_captures(None, &pcap, &root)?),
        deadline(mcp_find_in_captures(Some(&cfg), &pcap, &root)?),
    ))
}

/// Placeholder for a build without the `mcp` feature; the registry marks the
/// probe disabled, so it is never called.
#[cfg(not(feature = "mcp"))]
fn probe_mcp_sweep_deadline_ms() -> Result<(String, String), TestError> {
    Ok((String::new(), String::new()))
}

/// `max_streams`: a four-stream capture against a cap of one.
fn probe_max_streams() -> Result<(String, String), TestError> {
    observe_stdout(
        &rtp_fixture(),
        "[limits]\nmax_streams = 1\n",
        &["--report"],
        |out| Ok(format!("streams={}", stream_row_count(out))),
    )
}

/// `max_reassembly`: four open TCP flows against a cap of one.
///
/// The observation is the eviction warning, which names the cap it enforced,
/// so the capped run proves the configured value reached the reassembler.
fn probe_max_reassembly() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = write_tcp_flow_pcap(&dir, 4)?;
    let cfg = write_config(&dir, "[limits]\nmax_reassembly = 1\n")?;
    let pcap = pcap.to_str().ok_or("non-UTF-8 path")?.to_string();

    let (_, plain, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap.clone(),
        "--json".into(),
        "--no-config".into(),
    ])?;
    assert_eq!(code, 0, "uncapped run should exit cleanly");
    let (_, limited, code) = run_owned(&[
        "-N".into(),
        "-I".into(),
        pcap,
        "--json".into(),
        "--config".into(),
        cfg.to_str().ok_or("non-UTF-8 path")?.into(),
    ])?;
    assert_eq!(code, 0, "capped run should exit cleanly");

    let seen = |err: &str| {
        if err.contains(TCP_AT_CAPACITY) {
            "tcp-reassembler-at-capacity(1)".to_string()
        } else {
            "no-eviction".to_string()
        }
    };
    Ok((seen(&plain), seen(&limited)))
}

/// `max_header_line`: a `From` line padded past a 256-byte cap.
fn probe_max_header_line() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("long-header.pcap");
    pcap_build::write_pcap(
        &pcap,
        &[pcap_build::invite_with_long_from("long-header-1", 300)],
    )?;
    observe_stdout(
        &pcap,
        "[limits]\nmax_header_line = 256\n",
        &["--json"],
        |out| {
            Ok(format!(
                "from-present={}",
                out.contains("\"from\":\"<sip:alice")
            ))
        },
    )
}

/// `max_headers_per_message`: `From` pushed past a five-header cap.
fn probe_max_headers_per_message() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("many-headers.pcap");
    pcap_build::write_pcap(
        &pcap,
        &[pcap_build::invite_with_padded_headers("many-headers-1", 40)],
    )?;
    observe_stdout(
        &pcap,
        "[limits]\nmax_headers_per_message = 5\n",
        &["--json"],
        |out| {
            Ok(format!(
                "from-present={}",
                out.contains("\"from\":\"<sip:alice")
            ))
        },
    )
}

/// `max_messages_per_dialog`: a seven-message call against a cap of two.
fn probe_max_messages_per_dialog() -> Result<(String, String), TestError> {
    observe_stdout(
        &sip_call_fixture(),
        "[limits]\nmax_messages_per_dialog = 2\n",
        &["--json-dialogs"],
        |out| {
            let line = out
                .lines()
                .find(|l| l.starts_with('{'))
                .ok_or("a dialog object")?;
            let dialog: serde_json::Value = serde_json::from_str(line)?;
            Ok(format!("msg_count={}", dialog["msg_count"]))
        },
    )
}

/// The stored-message count of the long dialog in [`write_idle_dialog_pcap`].
///
/// Named rather than positional: the fixture holds a second, late call, and a
/// probe that read `dialogs[0]` would be measuring whichever one the store
/// happened to emit first.
fn idle_dialog_msg_count(out: &str) -> Result<String, TestError> {
    let dialog = out
        .lines()
        .filter(|l| l.starts_with('{'))
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|d| d["call_id"] == "idle-dialog@10.1.0.1")
        .ok_or("the long dialog must appear in --json-dialogs output")?;
    Ok(format!("msg_count={}", dialog["msg_count"]))
}

/// `keep_messages_per_idle_dialog`: how much of a quiet ladder survives.
///
/// The uncapped run already compacts — the fixture is idle by 700s against the
/// 600s default window — so this measures the KEEP limit alone, not the
/// difference between compacting and not. The window probe below is the one
/// that measures whether compaction runs at all.
fn probe_keep_messages_per_idle_dialog() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let (pcap, _) = write_idle_dialog_pcap(&dir, 5, 700)?;
    observe_stdout(
        &pcap,
        "[limits]\nkeep_messages_per_idle_dialog = 2\n",
        &["--json-dialogs"],
        idle_dialog_msg_count,
    )
}

/// `idle_compact_after_secs`: whether a 700-second silence counts as idle.
///
/// Under the 600s default it does, and the ladder is cut to the keep-limit.
/// Widened to an hour it does not, and every captured message survives. Same
/// capture, same sweep, opposite outcome — which is the operator-facing point
/// of the key: a call parked on hold outlives the default window while still
/// being the thing under investigation.
fn probe_idle_compact_after_secs() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let (pcap, _) = write_idle_dialog_pcap(&dir, 5, 700)?;
    observe_stdout(
        &pcap,
        "[limits]\nidle_compact_after_secs = 3600\n",
        &["--json-dialogs"],
        idle_dialog_msg_count,
    )
}

/// `max_audio_frames`: a G.711 capture exported to WAV under two caps.
///
/// This probe drives the library rather than the binary, because no headless
/// path reaches the audio ring buffer: `app::batch` turns audio capture off
/// outright (`ss.set_audio_capture(false)`), leaving the interactive TUI —
/// which calls exactly the [`sipnab::StreamStore::set_max_audio_frames`] used
/// here — as the only consumer. The observation is still behavioral: bytes
/// of exported WAV, from the real fixture, decoder and writer.
fn probe_max_audio_frames() -> Result<(String, String), TestError> {
    Ok((
        exported_wav_bytes(1500)?.to_string(),
        exported_wav_bytes(4)?.to_string(),
    ))
}

/// `max_audio_bytes`: a 60-second two-way G.711 call exported as a vCon with
/// `--retain-audio`, under the default budget and under the 1 MiB minimum.
///
/// The call is charged about 1.6 MB, so the default keeps it whole and the
/// minimum releases frames, which the vCon's `media_note` counts. Driven
/// through the binary: the observation is the container the run writes.
fn probe_max_audio_bytes() -> Result<(String, String), TestError> {
    const CALL: &str = "audio-budget@10.0.0.1";
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("call.pcap");
    let frames = pcap_build::g711_call_both_ways(CALL, 60, |stream, frame, i| {
        ((frame * 31 + i * 7 + stream * 101) % 251) as u8
    });
    pcap_build::write_pcap_at(&pcap, &frames, 1)?;
    observe_stdout(
        &pcap,
        "[limits]\nmax_audio_bytes = 1048576\n",
        &[
            "-q",
            "--no-cli-print",
            "--retain-audio",
            "--vcon-max-inline-media",
            "64",
            "--export-vcon",
            CALL,
        ],
        |out| {
            let vcon: serde_json::Value = serde_json::from_str(out)?;
            let body = match &vcon["analysis"][0]["body"] {
                serde_json::Value::String(text) => serde_json::from_str(text)?,
                other => other.clone(),
            };
            let note = body["capture_completeness"]["media_note"]
                .as_str()
                .ok_or_else(|| format!("no media_note in {body:#}"))?;
            Ok(format!(
                "budget-released={}",
                note.contains("max_audio_bytes retention budget was reached")
            ))
        },
    )
}

/// Bytes of WAV exported from the G.711 fixture with `max_audio_frames` set
/// to `cap`, through the same store API `app::tui_mode` calls.
fn exported_wav_bytes(cap: usize) -> Result<u64, TestError> {
    use sipnab::capture::packet::Packet;
    use sipnab::capture::parse::parse_packet;
    use sipnab::capture::pcap_reader::PcapReader;
    use sipnab::rtp::audio_export::export_dialog_to_wav;
    use sipnab::rtp::parser::parse_rtp_header;
    use sipnab::rtp::stream::RtpStream;
    use sipnab::rtp::stream_store::StreamStore;

    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("pcap-samples")
        .join("sip-rtp-g711.pcap");
    let data = std::fs::read(&path)?;
    let reader = PcapReader::new(&data)?;
    let link_type = reader.link_type as i32;

    let mut store = StreamStore::new(1000);
    store.set_max_audio_frames(cap);
    for pkt in reader {
        let ts = chrono::DateTime::from_timestamp(
            pkt.timestamp_secs as i64,
            (pkt.timestamp_usecs as u64 * 1000).min(999_999_999) as u32,
        )
        .unwrap_or_default();
        let caplen = pkt.data.len();
        let origlen = pkt.orig_len as usize;
        let packet = Packet::new(ts, pkt.data, caplen, origlen, None, link_type);
        if let Ok(parsed) = parse_packet(&packet)
            && sipnab::rtp::is_rtp_packet(&parsed.payload)
            && let Ok(header) = parse_rtp_header(&parsed.payload)
        {
            store.process_rtp(&parsed, &header, ts);
        }
    }

    let streams: Vec<&RtpStream> = store
        .iter()
        .filter(|s| !s.payload_buffer.is_empty())
        .collect();
    assert!(
        !streams.is_empty(),
        "the G.711 fixture must yield buffered audio"
    );
    let dir = tempfile::tempdir()?;
    let wav = dir.path().join("cap.wav");
    export_dialog_to_wav(&streams, &wav)?;
    Ok(std::fs::metadata(&wav)?.len())
}

/// `api_max_rows`: eight dialogs asked for at once, against a ceiling of two.
///
/// Observed on the ROWS the endpoint returns, not on the `limit` it echoes: a
/// wiring that moved only the echo would still hand a batch consumer a
/// thousand rows, which is the defect this key exists to fix.
#[cfg(feature = "api")]
fn probe_api_max_rows() -> Result<(String, String), TestError> {
    fn rows_with(pcap: &std::path::Path, extra: &[&str]) -> Result<String, TestError> {
        let srv =
            server::ApiServer::spawn_with_pcap(pcap.to_str().ok_or("non-UTF-8 path")?, extra)?;
        let resp = srv.get("/v1/dialogs?limit=1000")?;
        let rows = resp
            .json()?
            .get("dialogs")
            .and_then(|d| d.as_array())
            .map_or(0, Vec::len);
        Ok(format!("rows={rows}"))
    }

    let dir = tempfile::tempdir()?;
    let pcap = write_multi_call_pcap(&dir, 8)?;
    let cfg = write_config(&dir, "[limits]\napi_max_rows = 2\n")?;
    Ok((
        rows_with(&pcap, &["--no-config"])?,
        rows_with(&pcap, &["--config", cfg.to_str().ok_or("non-UTF-8 path")?])?,
    ))
}

/// Placeholder for builds without the REST API; the gate never calls it.
#[cfg(not(feature = "api"))]
fn probe_api_max_rows() -> Result<(String, String), TestError> {
    Err("the api_max_rows probe only runs in an `api` build".into())
}

/// `api_rate_limit_per_peer`: a burst of forty requests from one address
/// against a three-per-second ceiling.
///
/// The observation is whether any request was refused, so it does not depend
/// on exactly where the window boundary falls inside the burst. Each burst is
/// read by [`read_burst`] against the ceiling in force for it: the default
/// one, read from `Cli`, for the first, and the configured one for the second.
#[cfg(feature = "api")]
fn probe_api_rate_limit_per_peer() -> Result<(String, String), TestError> {
    /// The ceiling the second burst runs under.
    const CONFIGURED: u64 = 3;

    fn burst_verdict(ceiling: u64, extra: &[&str]) -> Result<String, TestError> {
        let srv = server::ApiServer::spawn(extra)?;
        let started = std::time::Instant::now();
        let mut refused = 0usize;
        let mut requests = Vec::new();
        for _ in 0..40 {
            let left = started.elapsed();
            // 503, not 429: the limiter runs BEFORE auth, so a refusal here
            // says nothing about the credential — see `guard_scoped`.
            if srv.get("/v1/stats")?.status == 503 {
                refused += 1;
            }
            requests.push(Sent {
                left,
                answered: started.elapsed(),
            });
        }

        let window = sipnab::rate_limit::WINDOW;
        match read_burst(ceiling, &requests, refused, window) {
            BurstReading::Refused => Ok("burst-refused".into()),
            BurstReading::Served => Ok("burst-served".into()),
            BurstReading::Unobservable => {
                Err(too_slow_to_observe("api", ceiling, &requests, window).into())
            }
        }
    }

    let dir = tempfile::tempdir()?;
    let cfg = write_config(
        &dir,
        &format!("[limits]\napi_rate_limit_per_peer = {CONFIGURED}\n"),
    )?;
    Ok((
        burst_verdict(
            u64::from(sipnab::cli::Cli::DEFAULT_API_RATE_LIMIT_PER_PEER),
            &["--no-config"],
        )?,
        burst_verdict(
            CONFIGURED,
            &["--config", cfg.to_str().ok_or("non-UTF-8 path")?],
        )?,
    ))
}

/// Placeholder for builds without the REST API; the gate never calls it.
#[cfg(not(feature = "api"))]
fn probe_api_rate_limit_per_peer() -> Result<(String, String), TestError> {
    Err("the api_rate_limit_per_peer probe only runs in an `api` build".into())
}

/// `max_tracked_peers`: three HEP sources against a two-peer tracking map.
///
/// The refusal this key governs is `Refusal::TrackingFull`, which turns away a
/// peer that is inside every rate limit, so the observation is the warning that
/// says so — the only surface on which the condition is visible at all.
#[cfg(all(target_os = "linux", feature = "hep"))]
fn probe_max_tracked_peers() -> Result<(String, String), TestError> {
    let dir = tempfile::tempdir()?;
    let cfg = write_config(&dir, "[limits]\nmax_tracked_peers = 2\n")?;
    Ok((
        hep_three_peer_verdict(&["--no-config"])?,
        hep_three_peer_verdict(&["--config", cfg.to_str().ok_or("non-UTF-8 path")?])?,
    ))
}

/// Placeholder for builds the probe cannot run on; the gate never calls it.
#[cfg(not(all(target_os = "linux", feature = "hep")))]
fn probe_max_tracked_peers() -> Result<(String, String), TestError> {
    Err("the max_tracked_peers probe only runs on Linux `hep` builds".into())
}

/// `reassembly_ttl_secs`: four half-sent SIP/TCP flows left to go quiet.
///
/// This probe drives the LIBRARY rather than the binary, for a reason the
/// mechanism forces. The sweep is paced by CAPTURE time — every five seconds of
/// packet timestamps — while the TTL is measured on the wall clock, so a
/// headless file run reads the whole capture in about twenty milliseconds and
/// no entry can ever reach any TTL. There is no observation to make from the
/// outside, which is exactly why nobody noticed the TTL was unsettable. The
/// observation is still behavioral: the real fixture frames, the real
/// `PacketProcessor` constructor a capture uses, and the eviction counter every
/// `/metrics` scrape publishes.
///
/// The whole chain from the FILE is covered as well: the key is read through
/// the real loader and the real resolver, and the value that reaches the setter
/// is the one `crate::app::bootstrap` would pass.
///
/// Gated on `native` because that resolver lives on `Cli`, and `crate::cli` is
/// compiled only for a native build — a `--no-default-features --features tls`
/// check has a reassembler and no command line at all. The reassembly TTL
/// itself is wired on every build; it is the RESOLVER half this probe walks
/// that needs the feature.
#[cfg(feature = "native")]
fn probe_reassembly_ttl_secs() -> Result<(String, String), TestError> {
    use sipnab::capture::packet::Packet;
    use sipnab::capture::reassembly::{reassembly_timeouts, set_reassembly_ttl_secs};

    fn verdict(toml: Option<&str>) -> Result<String, TestError> {
        use clap::Parser;
        let dir = tempfile::tempdir()?;
        let config = match toml {
            Some(t) => {
                let path = write_config(&dir, t)?;
                sipnab::config::Config::load(path.to_str(), false)?.config
            }
            None => sipnab::config::Config::default(),
        };
        let cli = sipnab::cli::Cli::try_parse_from(["sipnab"])?;
        set_reassembly_ttl_secs(cli.reassembly_ttl_secs(&config));

        let mut processor = sipnab::capture::PacketProcessor::with_max_sessions(100);
        for frame in pcap_build::partial_tcp_sip_flows(4) {
            let len = frame.len();
            let _ = processor.process(&Packet::new(chrono::Utc::now(), frame, len, len, None, 1));
        }

        let before = reassembly_timeouts();
        // Past a one-second TTL and nowhere near the shipped thirty.
        std::thread::sleep(std::time::Duration::from_millis(1_400));
        processor.sweep();
        let verdict = if reassembly_timeouts() > before {
            "half-sent-flows-swept"
        } else {
            "half-sent-flows-held"
        };
        set_reassembly_ttl_secs(sipnab::capture::reassembly::DEFAULT_TTL.as_secs().max(1));
        Ok(verdict.to_string())
    }

    Ok((
        verdict(None)?,
        verdict(Some("[limits]\nreassembly_ttl_secs = 1\n"))?,
    ))
}

/// Placeholder for a build with no command line; the gate never calls it.
#[cfg(not(feature = "native"))]
fn probe_reassembly_ttl_secs() -> Result<(String, String), TestError> {
    Err("the reassembly_ttl_secs probe only runs in a `native` build".into())
}

/// `metrics_max_conn`: one connection parked against a one-slot gate.
///
/// The refusal is what the key governs, so the observation is whether a second
/// scrape is served or answered `503`. It is made deterministic by what an
/// UNSENT request does: the accept loop takes a permit and hands the socket to
/// a handler that blocks reading the request line for five seconds, so an idle
/// connection holds its slot for as long as the probe needs and nothing has to
/// race a real scrape.
///
/// Driven against `--hep-listen` rather than a file for the reason
/// `tests/metrics_headless_test.rs` records: a headless FILE run lives about
/// 20 ms, so any connect races a process that has already exited.
#[cfg(feature = "metrics")]
fn probe_metrics_max_conn() -> Result<(String, String), TestError> {
    use std::io::{BufRead, BufReader, Read, Write};

    /// What `handle_metrics_connection` gives a client to send its request
    /// line, and therefore how long a parked connection holds its slot.
    /// Mirrors the `set_read_timeout` in `src/output/prometheus_server.rs`.
    const METRICS_HANDLER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    /// Scrapes in a row whose parked connection may give its slot back before
    /// the probe gives up: each one means only that this host stalled the
    /// probe past the handler's read timeout.
    const METRICS_PROBE_ATTEMPTS: u32 = 5;

    fn second_scrape_verdict(extra: &[&str]) -> Result<String, TestError> {
        // Both listeners on ports the kernel chose, never on a number picked
        // here and released first (see `support/headless_metrics.rs`).
        let run = headless_metrics::HeadlessMetrics::spawn(
            std::path::Path::new(env!("CARGO_BIN_EXE_sipnab")),
            extra,
            std::time::Duration::from_secs(30),
        )?;
        let addr = run.addr.clone();
        let mut child = run.child;

        // Wait until the server actually SERVES, not merely until a connect
        // succeeds. A bare connect takes a permit and its handler holds it for
        // as long as the read blocks, so under `metrics_max_conn = 1` the
        // readiness probe itself can still own the only slot when the parked
        // connection arrives -- the parked one is then refused, holds nothing,
        // and the measurement below reads "served" while the key works fine.
        // A completed scrape proves both that the server is up and that a
        // permit is free again.
        let ready_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut up = false;
        while std::time::Instant::now() < ready_by {
            if let Ok(mut s) = std::net::TcpStream::connect(&addr) {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let _ = write!(
                    s,
                    "GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
                );
                let mut line = String::new();
                if BufReader::new(&s).read_line(&mut line).unwrap_or(0) > 0
                    && !line.contains(" 503 ")
                {
                    up = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(up, "the metrics server never served a scrape on {addr}");

        // A "served" verdict is only evidence about the key if the parked
        // connection held its slot for the whole scrape. That is checked as
        // an EVENT, not by a stopwatch: the handler gives the slot back only
        // by closing the parked socket (at its read timeout), so a parked
        // socket that still reads as held AFTER the scrape held it
        // throughout. (This probe once asserted the scrape took less than
        // METRICS_HANDLER_READ_TIMEOUT, which a host that stalled the test
        // for five seconds failed while the key worked.) An attempt whose
        // slot was given back says nothing and is made again.
        let mut released = 0u32;
        let status = loop {
            assert!(
                released < METRICS_PROBE_ATTEMPTS,
                "the parked connection gave its slot back during {released} \
                 scrapes in a row (its handler's read timeout is {:?}), so no \
                 `served` verdict is evidence about metrics_max_conn. This \
                 machine was too slow to OBSERVE the key; that is not the same \
                 as the key being dead, and the limit must not be deleted on \
                 the strength of it.",
                METRICS_HANDLER_READ_TIMEOUT
            );
            let parked = park_a_metrics_connection(&addr)?;
            let status = second_scrape_status(&addr);
            if status == "second-scrape-refused" || still_holds_its_slot(&parked) {
                break status;
            }
            released += 1;
        };

        let _ = terminate(&mut child);
        Ok(status)
    }

    /// Park a connection and PROVE it holds a slot, rather than sleeping and
    /// assuming the accept loop got to it. The two outcomes are
    /// distinguishable on the wire: a REFUSED connection is answered `503`
    /// and closed, while a HELD one receives nothing at all, because its
    /// handler is blocked reading a request line this probe never sends. So
    /// an empty read IS the proof, and a 503 means this attempt took no slot
    /// and must be retried.
    fn park_a_metrics_connection(addr: &str) -> Result<std::net::TcpStream, TestError> {
        let parked_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            assert!(
                std::time::Instant::now() < parked_by,
                "no connection ever held a metrics slot on {addr}, so the \
                 premise this probe rests on was never established. That is a \
                 statement about this machine, not about the key."
            );
            let s = std::net::TcpStream::connect(addr)?;
            if still_holds_its_slot(&s) {
                return Ok(s);
            }
            // A `503`, or a close: no slot was taken. Drop it and try again.
        }
    }

    /// Whether the handler of `parked` is still blocked on its request line:
    /// a short read gets no byte and no close.
    fn still_holds_its_slot(parked: &std::net::TcpStream) -> bool {
        let _ = parked.set_read_timeout(Some(std::time::Duration::from_millis(250)));
        let mut buf = [0u8; 32];
        holds_a_slot(&(&*parked).read(&mut buf))
    }

    /// One scrape of `/metrics` on `addr`, as the verdict the gate reads.
    fn second_scrape_status(addr: &str) -> String {
        let mut status = String::from("no-answer");
        if let Ok(mut s) = std::net::TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let _ = write!(
                s,
                "GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            );
            let mut line = String::new();
            if BufReader::new(&s).read_line(&mut line).unwrap_or(0) > 0 {
                status = if line.contains(" 503 ") {
                    "second-scrape-refused".into()
                } else {
                    "second-scrape-served".into()
                };
            }
        }
        status
    }

    let dir = tempfile::tempdir()?;
    let cfg = write_config(&dir, "[limits]\nmetrics_max_conn = 1\n")?;
    Ok((
        second_scrape_verdict(&["--no-config"])?,
        second_scrape_verdict(&["--config", cfg.to_str().ok_or("non-UTF-8 path")?])?,
    ))
}

/// Whether a short read of a parked metrics connection says its handler
/// still holds the slot: the read timed out with no byte. A byte (a `503`),
/// a close, or any other error means the connection holds nothing.
fn holds_a_slot(read: &std::io::Result<usize>) -> bool {
    matches!(
        read,
        Err(e) if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )
    )
}

/// A read that timed out with nothing is a held slot.
#[test]
fn a_parked_read_that_times_out_holds_a_slot() {
    assert!(
        holds_a_slot(&Err(std::io::ErrorKind::WouldBlock.into())),
        "WouldBlock, as Linux reports a read timeout, is a held slot"
    );
}

/// macOS and others report a read timeout as `TimedOut`: also held.
#[test]
fn a_parked_read_that_reports_timed_out_holds_a_slot() {
    assert!(
        holds_a_slot(&Err(std::io::ErrorKind::TimedOut.into())),
        "TimedOut is a held slot"
    );
}

/// A close (a read of 0) is a slot given back: the handler timed out.
#[test]
fn a_parked_connection_that_was_closed_holds_no_slot() {
    assert!(!holds_a_slot(&Ok(0)), "a closed connection holds nothing");
}

/// Bytes (the start of a `503`) mean the connection was refused a slot.
#[test]
fn a_parked_connection_that_was_answered_holds_no_slot() {
    assert!(
        !holds_a_slot(&Ok(12)),
        "an answered connection holds nothing"
    );
}

/// A reset, or a read a signal interrupted, proves no hold: the attempt is
/// made again.
#[test]
fn a_parked_read_that_failed_otherwise_holds_no_slot() {
    for kind in [
        std::io::ErrorKind::ConnectionReset,
        std::io::ErrorKind::Interrupted,
        std::io::ErrorKind::UnexpectedEof,
    ] {
        assert!(!holds_a_slot(&Err(kind.into())), "{kind:?} is not a hold");
    }
}

/// Placeholder for builds without the metrics server; the gate never calls it.
#[cfg(not(feature = "metrics"))]
fn probe_metrics_max_conn() -> Result<(String, String), TestError> {
    Err("the metrics_max_conn probe only runs in a `metrics` build".into())
}

/// `hep_rate_limit`: a burst well above a one-packet-per-second ceiling.
#[cfg(all(unix, feature = "hep"))]
fn probe_hep_rate_limit() -> Result<(String, String), TestError> {
    /// The ceiling the second burst runs under.
    const CONFIGURED: u64 = 1;

    let dir = tempfile::tempdir()?;
    let cfg = write_config(&dir, &format!("[limits]\nhep_rate_limit = {CONFIGURED}\n"))?;
    Ok((
        hep_burst_verdict(sipnab::cli::Cli::DEFAULT_HEP_RATE_LIMIT, &["--no-config"])?,
        hep_burst_verdict(
            CONFIGURED,
            &["--config", cfg.to_str().ok_or("non-UTF-8 path")?],
        )?,
    ))
}

/// Placeholder for builds without the HEP subsystem; the gate never calls it.
#[cfg(not(all(unix, feature = "hep")))]
fn probe_hep_rate_limit() -> Result<(String, String), TestError> {
    Err("the hep_rate_limit probe only runs in a `hep` build".into())
}

/// A spawned `--hep-listen` process, its bound port, and its stderr as a
/// stream of lines.
///
/// Extracted because two probes need the same three things — a listener on an
/// ephemeral port, the port it chose, and the log line that says what it did
/// with a packet — and differ only in what they send and which line they wait
/// for. Written twice, the copies drift on the parts that are fiddly rather
/// than interesting: reaping the child on panic, and telling "the listener has
/// not logged yet" from "the listener died".
///
/// A purpose-built spawn rather than `hep_test`'s `HepListener`: these probes
/// need only the bound port and stderr, never the JSON stdout stream that
/// harness exists to scrape.
#[cfg(all(unix, feature = "hep"))]
struct HepProbeListener {
    /// The running process. Stopped on drop, however the probe leaves.
    child: std::process::Child,
    /// Stderr, one line per message, fed by a reader thread.
    lines: std::sync::mpsc::Receiver<String>,
    /// The ephemeral port the listener reported binding.
    port: u16,
}

#[cfg(all(unix, feature = "hep"))]
impl Drop for HepProbeListener {
    fn drop(&mut self) {
        let _ = terminate(&mut self.child);
    }
}

#[cfg(all(unix, feature = "hep"))]
impl HepProbeListener {
    /// Spawn `sipnab -N --hep-listen 127.0.0.1:0 --json --quiet` with
    /// `extra_args`, and block until it reports the port it bound.
    fn spawn(extra_args: &[&str]) -> Result<Self, TestError> {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sipnab"));
        cmd.args(["-N", "--hep-listen", "127.0.0.1:0", "--json", "--quiet"])
            .args(extra_args)
            .env("SIPNAB_LOG", "debug")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = cmd.tied_to_test().spawn()?;
        let stderr = child.stderr.take().ok_or("stderr pipe")?;
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });

        // Scrape the ephemeral port the listener bound.
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut port = None;
        let mut drained = Vec::new();
        while Instant::now() < deadline && port.is_none() {
            match lines.recv_timeout(Duration::from_millis(200)) {
                Ok(line) => {
                    if let Some(rest) = line.split("HEP listener started on ").nth(1)
                        && let Some(p) = rest.trim().rsplit(':').next()
                        && let Ok(p) = p.parse::<u16>()
                    {
                        port = Some(p);
                    }
                    drained.push(line);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Ok(Some(status)) = child.try_wait() {
                        let _ = child.wait();
                        return Err(format!(
                            "sipnab --hep-listen exited early: {status}\n{drained:#?}"
                        )
                        .into());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let Some(port) = port else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "the listener must report its bound port within 20s: {drained:#?}"
            )
            .into());
        };
        Ok(Self { child, lines, port })
    }

    /// Wait up to ten seconds for a stderr line containing `needle`.
    ///
    /// A window rather than a sleep-then-look: the listener logs as it decides,
    /// so the answer usually arrives in milliseconds and a fixed sleep would
    /// pay for the worst case on every run.
    fn saw(&self, needle: &str) -> bool {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match self.lines.recv_timeout(Duration::from_millis(200)) {
                Ok(line) if line.contains(needle) => return true,
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        false
    }
}

/// Send one HEP3 INVITE to `port` from a socket bound to `src`, so the OUTER
/// UDP source is the peer the rate limiter keys on — which is the whole point
/// of the peer probes.
#[cfg(all(unix, feature = "hep"))]
fn send_hep_invite(src: &str, port: u16, tag: &str) -> Result<(), TestError> {
    use std::net::UdpSocket;

    let socket = UdpSocket::bind((src, 0))?;
    let endpoint = sipnab::capture::hep::HepEndpoint {
        src_addr: src.parse()?,
        dst_addr: "127.0.0.1".parse()?,
        src_port: 5060,
        dst_port: 5062,
        transport: sipnab::net::TransportProto::Udp,
    };
    let invite = format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{tag}\r\n\
         From: <sip:alice@example.com>;tag=1\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: limits-{tag}@127.0.0.1\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let datagram = sipnab::capture::hep::build_hep_v3(
        &endpoint,
        chrono::Utc::now(),
        sipnab::capture::hep::HepProtocol::Sip,
        0,
        None,
        invite.as_bytes(),
    );
    socket.send_to(&datagram, ("127.0.0.1", port))?;
    Ok(())
}

/// Fire 40 HEP3 INVITEs from one source at a freshly spawned listener and
/// report whether it logged a rate-limit drop, read by [`read_burst`] against
/// `ceiling`, the packets-per-second ceiling in force for this listener.
///
/// A datagram has no answer, so each one is timed around its send. That
/// times the SENDS, not the listener's reads of them, which the test cannot
/// see: datagrams sent inside one window wait in the socket buffer and the
/// listener reads them one after another.
#[cfg(all(unix, feature = "hep"))]
fn hep_burst_verdict(ceiling: u64, extra_args: &[&str]) -> Result<String, TestError> {
    let mut args = vec!["--hep-allow", "127.0.0.1/32"];
    args.extend_from_slice(extra_args);
    let listener = HepProbeListener::spawn(&args)?;
    let started = std::time::Instant::now();
    let mut sends = Vec::new();
    for _ in 0..40 {
        let left = started.elapsed();
        send_hep_invite("127.0.0.1", listener.port, "hep1")?;
        sends.push(Sent {
            left,
            answered: started.elapsed(),
        });
    }
    let dropped = listener.saw("rate limit exceeded");
    let window = sipnab::rate_limit::WINDOW;
    match read_burst(ceiling, &sends, usize::from(dropped), window) {
        BurstReading::Refused => Ok("burst-dropped".into()),
        BurstReading::Served => Ok("burst-accepted".into()),
        BurstReading::Unobservable => {
            Err(too_slow_to_observe("hep", ceiling, &sends, window).into())
        }
    }
}

/// Send one HEP3 INVITE from each of three loopback addresses and report
/// whether the listener said its peer-tracking map filled.
///
/// Three, because the floor on the map is two: a run configured at the floor
/// has room for the first two senders and must turn away the third. Linux
/// routes all of 127.0.0.0/8 to loopback, which is what makes three distinct
/// sources available without touching interface configuration — and is why the
/// probe registry marks this one Linux-only.
#[cfg(all(target_os = "linux", feature = "hep"))]
fn hep_three_peer_verdict(extra_args: &[&str]) -> Result<String, TestError> {
    let mut args = vec![
        "--hep-allow",
        "127.0.0.0/8",
        // The tracking map is only consulted when the per-peer half is ON, and
        // that half ships `off`. A generous cap keeps the map the only thing
        // that can refuse: every peer here sends one packet.
        "--hep-rate-limit-per-peer",
        "1000",
    ];
    args.extend_from_slice(extra_args);
    let listener = HepProbeListener::spawn(&args)?;
    // One packet from each of three sources, inside one window: the map is
    // what refuses the third, not any rate.
    for src in ["127.0.0.1", "127.0.0.2", "127.0.0.3"] {
        send_hep_invite(src, listener.port, "peers")?;
    }
    if listener.saw("peer tracking is full") {
        Ok("tracking-full".into())
    } else {
        Ok("tracking-has-room".into())
    }
}

/// Every documented `[limits]` key is known to the loader, documented once,
/// probed, and observably changes what sipnab does.
///
/// The four assertions are one contract in four parts. The key set comes from
/// `LimitsConfig` itself, so adding a field to the struct immediately fails
/// this test until the loader, the reference and the probe registry all catch
/// up — and the probe has to produce two different observations from the real
/// binary, which is precisely what `dialog_limit`, `max_streams`,
/// `max_reassembly` and `hep_rate_limit` could not do.
#[test]
fn every_documented_limits_key_changes_observable_behavior() -> Result<(), TestError> {
    let mut expected = limits_struct_keys()?;
    expected.sort();
    assert!(
        !expected.is_empty(),
        "LimitsConfig must expose its fields to serde, or this gate is blind"
    );

    // 1. The loader accepts every field; a field missing from KNOWN_KEYS
    //    would warn the operator that a real key is unknown.
    let mut toml = String::from("[limits]\n");
    for key in &expected {
        toml.push_str(&format!("{key} = 1\n"));
    }
    let unknown = sipnab::config::Config::unknown_keys(&toml)?;
    assert!(
        unknown.is_empty(),
        "the loader does not know these [limits] keys: {unknown:?}"
    );

    // 2. docs/config-reference.md documents exactly those keys.
    let mut documented = documented_limits_keys();
    documented.sort();
    assert_eq!(
        documented, expected,
        "docs/config-reference.md's [limits] table and LimitsConfig disagree"
    );

    // 3. Every key carries a probe, and no probe is orphaned.
    let probes = limit_probes();
    let mut probed: Vec<String> = probes.iter().map(|p| p.key.to_string()).collect();
    probed.sort();
    assert_eq!(
        probed, expected,
        "every [limits] key needs a probe proving it changes behavior; \
         add one to limit_probes() rather than removing it from this list"
    );

    // 4. Each probe moves its observation. A key that parses, validates and
    //    documents cleanly while changing nothing fails here.
    //
    //    The probes that only wait out a window run on scoped threads while
    //    the rest run here in order; each still makes exactly the
    //    observations it made alone. A panic inside one is re-raised here,
    //    with its own message, rather than lost with its thread. A probe's
    //    error crosses its thread as text, because `TestError` is not `Send`.
    let enabled: Vec<&LimitProbe> = probes.iter().filter(|p| p.enabled).collect();

    let observed: Vec<(&LimitProbe, (String, String))> =
        std::thread::scope(|scope| -> Result<_, TestError> {
            let waiting: Vec<_> = enabled
                .iter()
                .filter(|p| p.waits_out_a_window)
                .map(|p| {
                    let observe = p.observe;
                    (
                        *p,
                        scope.spawn(move || observe().map_err(|e| e.to_string())),
                    )
                })
                .collect();
            let mut done = Vec::new();
            for p in enabled.iter().filter(|p| !p.waits_out_a_window) {
                done.push((*p, (p.observe)()?));
            }
            for (probe, handle) in waiting {
                let result = handle
                    .join()
                    .unwrap_or_else(|payload| std::panic::resume_unwind(payload))?;
                done.push((probe, result));
            }
            Ok(done)
        })?;

    assert_eq!(
        observed.len(),
        enabled.len(),
        "every enabled probe must report an observation; a lost one would \
         leave its key unchecked"
    );
    for (probe, (without, with)) in observed {
        assert_ne!(
            without, with,
            "[limits] {} did not change what sipnab reported: {without:?} \
             without it and {with:?} with it. The key is parsed, validated and \
             documented, so operators believe it works.\n\
             \n\
             Two different things produce this, and they need opposite fixes. \
             Either the key reaches no enforcement point -- then wire it up, or \
             remove it and its documentation -- or this probe cannot see the \
             effect it is looking for, in which case the key may be perfectly \
             sound and the PROBE is what needs fixing. Establish which before \
             deleting anything: the probes that spawn a server and time a burst \
             have a premise about the machine, and `read_burst` returns an error \
             of its own when that premise did not hold.",
            probe.key
        );
    }
    Ok(())
}

// ── Keys outside [limits] that were silently ignored ────────────────────

/// `[display] color` reaches the output, and `--color` still beats it.
///
/// This key parsed, validated and was documented while changing nothing, for
/// the reason named on `Cli::color`: the flag carried a clap `default_value`,
/// so the field was already populated and the key had nothing to override.
///
/// Observed on real output rather than through the resolver, because the
/// resolver is exactly what a broken wiring would still satisfy. stdout here
/// is a pipe, so `auto` must produce no escapes and `always` must produce
/// some — the difference IS the wiring.
#[test]
#[cfg(feature = "native")]
fn display_color_reaches_the_output_and_the_flag_still_wins() -> Result<(), TestError> {
    fn escapes(args: &[&str]) -> Result<usize, TestError> {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(["-N", "-I", "tests/pcap-samples/sip-rtp-g711.pcap"])
            .args(args)
            .output()?;
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains('\u{1b}'))
            .count())
    }

    let dir = tempfile::tempdir()?;
    let always = dir.path().join("always.toml");
    std::fs::write(&always, "[display]\ncolor = \"always\"\n")?;
    let always = always.to_str().ok_or("utf8")?;

    assert_eq!(
        escapes(&["--no-config"])?,
        0,
        "piped output with no color setting must carry no escapes"
    );
    assert!(
        escapes(&["--no-config", "--color", "always"])? > 0,
        "--color always must color piped output, or this test cannot detect color at all"
    );
    assert!(
        escapes(&["--config", always])? > 0,
        "[display] color must reach the output; it was parsed and ignored before"
    );
    assert_eq!(
        escapes(&["--config", always, "--color", "never"])?,
        0,
        "--color must beat the config key"
    );
    Ok(())
}

/// `[security] kill_response` reaches the bytes put on the wire.
///
/// The response is sent from a socket, so the observable end of it is the
/// frame `build_scanner_response` produces. Asserting the resolver alone would
/// prove the value was computed, not that it is what a scanner receives.
#[test]
#[cfg(feature = "native")]
fn security_kill_response_reaches_the_wire_bytes() -> Result<(), TestError> {
    use clap::Parser;
    let raw = b"OPTIONS sip:x@example.com SIP/2.0\r\n\
                Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKscan\r\n\
                From: <sip:scan@example.com>;tag=s1\r\n\
                To: <sip:x@example.com>\r\n\
                Call-ID: kill-response-wiring@example.com\r\n\
                CSeq: 1 OPTIONS\r\n\
                Content-Length: 0\r\n\r\n";
    let msg = sipnab::sip::parse_sip(
        raw,
        chrono::Utc::now(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 9)),
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        5060,
        5060,
        sipnab::net::TransportProto::Udp,
    )?;

    let mut cfg = sipnab::config::Config::default();
    cfg.security.kill_response = Some(486);
    let cli = sipnab::cli::Cli::try_parse_from(["sipnab"])?;

    let bytes =
        sipnab::security::scanner_kill::build_scanner_response(&msg, cli.kill_response_code(&cfg))
            .ok_or("response built")?;
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.starts_with("SIP/2.0 486"),
        "[security] kill_response must reach the wire; got {:?}",
        text.lines().next()
    );

    // And the flag still wins over the key.
    let cli = sipnab::cli::Cli::try_parse_from(["sipnab", "--kill-response", "603"])?;
    let bytes =
        sipnab::security::scanner_kill::build_scanner_response(&msg, cli.kill_response_code(&cfg))
            .ok_or("response built")?;
    assert!(
        String::from_utf8_lossy(&bytes).starts_with("SIP/2.0 603"),
        "--kill-response must beat the config key on the wire"
    );
    Ok(())
}

/// A config `kill_response` outside 100-699 is refused, as the flag is.
///
/// Without this the file was the lenient way in: clap range-checks
/// `--kill-response`, so a value it rejects must not be accepted from TOML and
/// then written onto the network as a malformed status line.
#[test]
#[cfg(feature = "native")]
fn an_out_of_range_kill_response_is_refused_from_the_config_file() -> Result<(), TestError> {
    let mut cfg = sipnab::config::SecurityConfig::default();
    for bad in [0u16, 99, 700, 9999] {
        cfg.kill_response = Some(bad);
        let err = cfg
            .validate()
            .err()
            .ok_or("out-of-range kill_response must be refused")?;
        let msg = err.to_string();
        assert!(
            msg.contains("kill_response") && msg.contains(&bad.to_string()),
            "the error must name the key and the offending value; got {msg:?}"
        );
    }
    for ok in [100u16, 200, 486, 699] {
        cfg.kill_response = Some(ok);
        assert!(cfg.validate().is_ok(), "{ok} is a valid SIP status");
    }
    Ok(())
}

/// `max_tcp_buffer` also raises the ceiling on a HELD PARTIAL, so a peer that
/// sets `PSH` on every segment is fixed by the same key.
///
/// The two ceilings shipped as separate spellings of 65536 that happened to
/// agree, and they bound the same message from opposite ends. Without a push
/// the reassembler accumulates and its own buffer decides; with one it
/// delivers each segment on arrival, the framer holds the incomplete message
/// between flushes, and the leftover ceiling decides instead. Raising only the
/// first would leave every PSH-per-write stack — which is most of them —
/// chopped at 64 KiB anyway, and from the outside that is a setting that does
/// nothing.
#[test]
#[cfg(feature = "native")]
fn the_tcp_buffer_ceiling_also_bounds_a_message_held_across_pushes() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("pushed-big-tcp-invite.pcap");
    pcap_build::write_pcap(
        &pcap,
        &pcap_build::tcp_sip_call_with_body("pushed-probe", 100_000, true),
    )?;
    let (shipped, raised) = observe_stdout(
        &pcap,
        "[limits]\nmax_tcp_buffer = 262144\n",
        &["--json-dialogs"],
        |out| Ok(format!("messages={}", first_dialog_msg_count(out)?)),
    )?;
    assert_ne!(
        shipped, raised,
        "a message pushed segment by segment must be bounded by the same key: \
         sipnab reported {shipped} at the shipped ceiling and {raised} at \
         256 KiB. Equal figures mean the held-partial ceiling is still a \
         separate 64 KiB constant, so the key fixes half the trunks it claims to"
    );
    Ok(())
}

/// `[capture] ws_ports` reaches the WebSocket unwrap, `--ws-portrange` beats
/// it, and what falls outside is REPORTED instead of vanishing.
///
/// The capture is one answered call carried as SIP-over-WebSocket on 8081 —
/// where a WSS listener behind a reverse proxy commonly lands, and where
/// Kamailio, OpenSIPS and Janus all sit outside sipnab's shipped set of 80,
/// 443, 8080 and 8443. Before this the run printed a clean, complete-looking
/// zero: no dialog, no message count, and no notice of any kind. `--portrange`
/// at least says what it skipped; this said nothing at all, which is why the
/// tally is asserted here alongside the analysis it replaces.
#[test]
#[cfg(feature = "native")]
fn ws_ports_reaches_the_unwrap_and_the_skip_is_reported() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("wss-8081.pcap");
    pcap_build::write_pcap(&pcap, &pcap_build::ws_sip_call("wss-probe", 8081))?;
    let pcap = pcap.to_str().ok_or("non-UTF-8 path")?.to_string();
    // `--portrange` is widened in every run: the WebSocket set and the
    // signaling port range are different gates, and leaving the default
    // 5060-5061 in place would let the second one claim the traffic the first
    // one just unwrapped.
    let base: Vec<String> = [
        "-N",
        "-I",
        &pcap,
        "--json-dialogs",
        "--portrange",
        "1-65535",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();

    let mut shipped = base.clone();
    shipped.push("--no-config".into());
    let (out, err, code) = run_owned(&shipped)?;
    assert_eq!(code, 0, "the run must exit cleanly:\n{err}");
    assert_eq!(
        dialog_count(&out),
        0,
        "8081 is outside the shipped WebSocket set, so the leg is not analyzed \
         — this is the state the key exists to change:\n{out}"
    );
    assert!(
        err.contains("NOT ANALYZED") && err.contains("SIP-over-WebSocket") && err.contains("8081"),
        "the run must SAY what it skipped and name the port, or the operator is \
         told nothing whatsoever about their entire WebRTC signaling leg:\n{err}"
    );

    let cfg = write_config(&dir, "[capture]\nws_ports = \"8081-8081\"\n")?;
    let mut declared = base.clone();
    declared.push("--config".into());
    declared.push(cfg.to_str().ok_or("non-UTF-8 path")?.into());
    let (out, err, code) = run_owned(&declared)?;
    assert_eq!(code, 0, "the run must exit cleanly:\n{err}");
    assert_eq!(
        dialog_count(&out),
        1,
        "[capture] ws_ports = \"8081-8081\" must reach the unwrap:\n{out}"
    );
    assert!(
        !err.contains("SIP-over-WebSocket"),
        "nothing was skipped, so nothing may be reported as skipped:\n{err}"
    );

    // The flag beats the key, pointed somewhere the traffic is not: the leg
    // goes back to being skipped, and the report says so again.
    let mut overridden = base;
    overridden.push("--ws-portrange".into());
    overridden.push("9443-9443".into());
    overridden.push("--config".into());
    overridden.push(cfg.to_str().ok_or("non-UTF-8 path")?.into());
    let (out, err, code) = run_owned(&overridden)?;
    assert_eq!(code, 0, "the run must exit cleanly:\n{err}");
    assert_eq!(
        dialog_count(&out),
        0,
        "--ws-portrange must outrank the [capture] ws_ports it shadows:\n{out}"
    );
    assert!(
        err.contains("SIP-over-WebSocket") && err.contains("8081"),
        "and the traffic the narrower range excluded must be reported:\n{err}"
    );
    Ok(())
}

// ── [names] dns_cache_entries ──────────────────────────────────────────

/// `[names] dns_cache_entries` reaches the resolver a RUN builds, and the flag
/// beats it.
///
/// Read off the constructed resolver rather than off the config, because the
/// link this covers is the one a resolved-value assertion cannot see: a key
/// that is parsed, validated, documented and then never handed to
/// `NameResolver::with_limits` produces exactly the same resolved number as a
/// wired one. What the cap then DOES — evict at the configured size rather
/// than at 4096 — is proved against the cache itself in
/// `names::tests::the_configured_cache_cap_is_the_one_the_cache_enforces`,
/// which is where the eviction is reachable.
#[test]
#[cfg(feature = "native")]
fn names_dns_cache_entries_reaches_the_resolver() -> Result<(), TestError> {
    use clap::Parser;

    fn built_with(args: &[&str], cfg: &sipnab::config::Config) -> Result<usize, TestError> {
        let cli = sipnab::cli::Cli::try_parse_from(args)?;
        // Reverse DNS stays off in every case here, so no lookup leaves the
        // box: the cap is a property of the resolver, not of the worker.
        let (resolver, _mode) = sipnab::app::build_resolver(&cli, cfg);
        Ok(resolver.dns_cache_capacity())
    }

    let shipped = sipnab::names::MAX_DNS_CACHE_ENTRIES;
    assert_eq!(
        built_with(&["sipnab"], &sipnab::config::Config::default())?,
        shipped,
        "with nothing set the run must build the cache at its own constant"
    );

    let mut tuned = sipnab::config::Config::default();
    tuned.names.dns_cache_entries = Some(9);
    assert_ne!(9, shipped, "the case value must differ from the default");
    assert_eq!(
        built_with(&["sipnab"], &tuned)?,
        9,
        "[names] dns_cache_entries must reach the resolver the run builds"
    );
    assert_eq!(
        built_with(&["sipnab", "--dns-cache-entries", "77"], &tuned)?,
        77,
        "--dns-cache-entries must outrank the key it shadows"
    );
    Ok(())
}

// ── [sip] active_idle_window_secs ──────────────────────────────────────

/// An `InCall` dialog whose only messages are an INVITE and its 200 OK at `t0`.
///
/// Built through the public store API rather than from a fixture file so the
/// dialog reaches `InCall` the way a captured call does. The store's idea of
/// "now" is supplied per call, which is what makes the window observable
/// without waiting out one.
#[cfg(feature = "native")]
fn answered_call_store(
    t0: chrono::DateTime<chrono::Utc>,
) -> Result<sipnab::sip::dialog_store::DialogStore, TestError> {
    use sipnab::net::TransportProto;
    use sipnab::sip::parse_sip;
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let msg = |raw: &str, ts| -> Result<_, TestError> {
        Ok(parse_sip(
            raw.as_bytes(),
            ts,
            loopback,
            loopback,
            5060,
            5060,
            TransportProto::Udp,
        )?)
    };
    let mut store = sipnab::sip::dialog_store::DialogStore::new(100, false);
    store.process_message(msg(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKidle\r\n\
         From: <sip:alice@example.com>;tag=t1\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: idle-window@example.com\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n",
        t0,
    )?);
    store.process_message(msg(
        "SIP/2.0 200 OK\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKidle\r\n\
         From: <sip:alice@example.com>;tag=t1\r\n\
         To: <sip:bob@example.com>;tag=t2\r\n\
         Call-ID: idle-window@example.com\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n",
        t0 + chrono::TimeDelta::seconds(1),
    )?);
    Ok(store)
}

/// `[sip] active_idle_window_secs` moves the active-call gauge.
///
/// The observation is the count itself, at one fixed instant, under two
/// windows: a call parked on hold for ninety minutes is zero channels in use
/// under the shipped hour and one under a contact center's two. Asserting the
/// resolved number instead would pass against a store that ignored it, which
/// is the state this key exists to make unreachable.
///
/// This test owns the process-wide window for the whole binary. Nothing else
/// in it reads an active count, and it restores the shipped value on the way
/// out so a later addition cannot inherit a narrowed one.
#[test]
#[cfg(feature = "native")]
fn sip_active_idle_window_reaches_the_active_call_gauge() -> Result<(), TestError> {
    use sipnab::sip::dialog_store::{
        DEFAULT_ACTIVE_IDLE_WINDOW, active_idle_window, set_active_idle_window_secs,
    };

    let t0 = chrono::DateTime::parse_from_rfc3339("2026-08-14T12:00:00Z")
        .map(|d| d.with_timezone(&chrono::Utc))?;
    let store = answered_call_store(t0)?;
    // Ninety minutes of silence: outside the shipped hour, inside a wider one.
    let now = t0 + chrono::TimeDelta::minutes(90);

    set_active_idle_window_secs(DEFAULT_ACTIVE_IDLE_WINDOW.num_seconds());
    assert_eq!(
        store.active_call_count_at(now),
        0,
        "under the shipped window a call silent for ninety minutes is not counted"
    );

    set_active_idle_window_secs(7200);
    assert_eq!(
        active_idle_window(),
        chrono::TimeDelta::seconds(7200),
        "the setter must be what the store reads"
    );
    assert_eq!(
        store.active_call_count_at(now),
        1,
        "[sip] active_idle_window_secs must reach the gauge: at two hours the \
         same parked call is a channel in use"
    );
    assert_eq!(
        store.active_dialog_count_at(now),
        1,
        "the wider window must reach active_dialog_count too — it shares the \
         same predicate, and a key honored by one gauge and not the other is \
         worse than none"
    );

    set_active_idle_window_secs(DEFAULT_ACTIVE_IDLE_WINDOW.num_seconds());
    Ok(())
}

/// `--active-idle-window` outranks the `[sip]` key, which outranks the default.
#[test]
#[cfg(feature = "native")]
fn active_idle_window_precedence_is_flag_then_key_then_default() -> Result<(), TestError> {
    use clap::Parser;
    use sipnab::sip::dialog_store::DEFAULT_ACTIVE_IDLE_WINDOW;

    let bare = sipnab::cli::Cli::try_parse_from(["sipnab"])?;
    let shipped = DEFAULT_ACTIVE_IDLE_WINDOW.num_seconds() as u64;
    assert_eq!(
        bare.active_idle_window_secs(&sipnab::config::Config::default()),
        shipped,
        "with nothing set the resolver must report the store's own constant"
    );

    let mut tuned = sipnab::config::Config::default();
    tuned.sip.active_idle_window_secs = Some(7200);
    assert_ne!(7200, shipped, "the case value must differ from the default");
    assert_eq!(
        bare.active_idle_window_secs(&tuned),
        7200,
        "[sip] active_idle_window_secs must reach the resolver"
    );

    let flagged = sipnab::cli::Cli::try_parse_from(["sipnab", "--active-idle-window", "300"])?;
    assert_eq!(
        flagged.active_idle_window_secs(&tuned),
        300,
        "--active-idle-window must outrank the key it shadows"
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
//  [capture] hep_parse and bpf_filter (issue #343)
// ═══════════════════════════════════════════════════════════════════════════

/// The loopback deployment from issue #343, from a config file alone.
///
/// A proxy mirrors its traffic as HEP to a loopback port, and every reader
/// sniffs `lo` instead of binding that port. The capture therefore holds BOTH
/// the HEP copy (here on UDP/9063) and whatever plain SIP crosses `lo` (here on
/// 5060). `-E` unwraps the first; the positional filter `udp dst port 9063`
/// drops the second. Each half is asserted in both directions, so a key that
/// parsed and did nothing fails here.
#[test]
#[cfg(all(feature = "native", feature = "hep"))]
fn hep_parse_and_bpf_filter_keys_reach_the_capture() -> Result<(), TestError> {
    use chrono::Utc;
    use sipnab::capture::hep::{HepEndpoint, HepProtocol, build_hep_v3};

    const PLAIN: &str = "plain-on-lo";
    const CARRIED: &str = "hep-carried";
    let mut frames = pcap_build::sip_call_frames(PLAIN, "plain1", "alice", "bob");
    let ep = HepEndpoint {
        src_addr: "10.3.0.1".parse()?,
        dst_addr: "10.4.0.1".parse()?,
        src_port: 5060,
        dst_port: 5060,
        transport: sipnab::net::TransportProto::Udp,
    };
    for msg in pcap_build::sip_call(CARRIED, "hep1", "carol", "dave") {
        let hep = build_hep_v3(&ep, Utc::now(), HepProtocol::Sip, 0, None, msg.as_bytes());
        frames.push(pcap_build::udp_frame(
            [127, 0, 0, 1],
            [127, 0, 0, 1],
            40000,
            9063,
            &hep,
        ));
    }
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("lo.pcap");
    pcap_build::write_pcap(&pcap, &frames)?;
    let pcap = pcap.to_str().ok_or("non-UTF-8 path")?.to_string();

    let probe = |extra: &[&str]| -> Result<(String, String), TestError> {
        let mut args: Vec<String> = [
            "-N",
            "-I",
            &pcap,
            "--json-dialogs",
            "--portrange",
            "1-65535",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        args.extend(extra.iter().map(|s| (*s).to_string()));
        let (out, err, code) = run_owned(&args)?;
        assert_eq!(code, 0, "the run must exit cleanly ({extra:?}):\n{err}");
        Ok((out, err))
    };

    let (out, _) = probe(&["--no-config"])?;
    assert!(
        out.contains(PLAIN) && !out.contains(CARRIED),
        "with neither key the HEP copy stays wrapped -- the state the key \
         exists to change:\n{out}"
    );

    let hep_only = write_config(&dir, "[capture]\nhep_parse = true\n")?;
    let (out, _) = probe(&["--config", hep_only.to_str().ok_or("non-UTF-8 path")?])?;
    assert!(
        out.contains(PLAIN) && out.contains(CARRIED),
        "[capture] hep_parse = true must unwrap the HEP copy, as -E does:\n{out}"
    );

    let both = write_config(
        &dir,
        "[capture]\nhep_parse = true\nbpf_filter = \"udp dst port 9063\"\n",
    )?;
    let cfg = both.to_str().ok_or("non-UTF-8 path")?;
    let (out, err) = probe(&["--config", cfg])?;
    assert!(
        out.contains(CARRIED) && !out.contains(PLAIN),
        "[capture] bpf_filter must drop the plain SIP beside the HEP copy:\n{out}"
    );
    assert!(
        err.contains("[capture] bpf_filter") && err.contains("udp dst port 9063"),
        "a capture FILE narrowed by the config must say so, or a file whose \
         calls sit outside the filter reads as an empty one:\n{err}"
    );

    // The positional filter replaces the key: pointed at the plain SIP, the
    // HEP copy is the half that disappears.
    let (out, err) = probe(&["--config", cfg, "udp", "port", "5060"])?;
    assert!(
        out.contains(PLAIN) && !out.contains(CARRIED),
        "the positional capture filter must outrank [capture] bpf_filter:\n{out}"
    );
    assert!(
        !err.contains("[capture] bpf_filter"),
        "the key was replaced, so it must not be reported as applied:\n{err}"
    );
    Ok(())
}

/// The example config's `[vcon_forward]` block, uncommented, is a real
/// configuration: every key is known, it loads, it passes the section's
/// validation, and each value lands where the forwarder reads it.
#[test]
fn contrib_example_vcon_forward_block_uncommented_is_a_real_config() -> Result<(), TestError> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/sipnabrc.example");
    let text = std::fs::read_to_string(path)?;
    let block = text
        .split("# -- vCon forwarder")
        .nth(1)
        .ok_or("the example carries a vCon forwarder block")?;
    let uncommented: String = block
        .lines()
        .take_while(|l| !l.starts_with("# --"))
        .filter_map(|l| l.strip_prefix("# "))
        .filter(|l| l.starts_with('[') || l.contains(" = "))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(
        sipnab::config::Config::unknown_keys(&uncommented)?,
        Vec::<String>::new(),
        "every uncommented key is known:\n{uncommented}"
    );
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("sipnab.toml");
    std::fs::write(&file, &uncommented)?;
    let loaded = sipnab::config::Config::load(Some(file.to_str().ok_or("utf-8")?), false)?;
    let v = loaded.config.vcon_forward;
    v.validate()?;
    assert_eq!(v.kind.as_deref(), Some("conserver"), "{uncommented}");
    assert_eq!(v.url.as_deref(), Some("https://vcon.example.net:8443"));
    assert_eq!(
        v.auth_file.as_deref(),
        Some(std::path::Path::new("/etc/sipnab/conserver.key"))
    );
    assert_eq!(v.interval, Some(5));
    Ok(())
}

// ── run() is isolated from the developer's own config ───────────────────

/// Environment variables a child would inherit, as (name, value).
type Ambient = Vec<(&'static str, std::ffi::OsString)>;

/// A config file planted in every place `Config::load` searches from the
/// environment: `$SIPNAB_CONFIG`, `$XDG_CONFIG_HOME/sipnab/sipnab.toml`,
/// `$HOME/.config/sipnab/sipnab.toml` and `$HOME/.sipnabrc`. Returns the
/// directory holding them and the ambient environment that points at them.
///
/// The planted files stand in for a developer's real ones. They are handed to
/// [`run_support::run_with_ambient`] as the environment the child would
/// otherwise inherit, rather than set on this process: changing this
/// process's `HOME` would race every other test in the binary.
fn planted_user_config(which: &[&str]) -> Result<(tempfile::TempDir, Ambient), TestError> {
    let dir = tempfile::tempdir()?;
    let home = dir.path().join("home");
    let xdg = dir.path().join("xdg");
    let body = "[theme]\n";
    let mut ambient = vec![
        ("HOME", home.clone().into_os_string()),
        ("XDG_CONFIG_HOME", xdg.clone().into_os_string()),
    ];
    for source in which {
        let file = match *source {
            "SIPNAB_CONFIG" => {
                let f = dir.path().join("env.toml");
                ambient.push(("SIPNAB_CONFIG", f.clone().into_os_string()));
                f
            }
            "XDG_CONFIG_HOME" => xdg.join("sipnab/sipnab.toml"),
            "HOME/.config" => home.join(".config/sipnab/sipnab.toml"),
            "HOME/.sipnabrc" => home.join(".sipnabrc"),
            other => return Err(format!("unknown config source {other}").into()),
        };
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&file, body)?;
    }
    std::fs::create_dir_all(&home)?;
    Ok((dir, ambient))
}

const ALL_USER_SOURCES: [&str; 4] = [
    "SIPNAB_CONFIG",
    "XDG_CONFIG_HOME",
    "HOME/.config",
    "HOME/.sipnabrc",
];

/// A developer's config does not reach a `run()` child.
///
/// `run()` passed no `-f` and pinned neither `HOME` nor `SIPNAB_CONFIG`, so
/// every caller without `-f` read whatever `~/.sipnabrc` the machine running
/// it held, and a result depended on whose machine ran it.
#[test]
fn run_ignores_a_config_planted_in_every_user_location() -> Result<(), TestError> {
    let (_dir, ambient) = planted_user_config(&ALL_USER_SOURCES)?;
    let (out, err, code) =
        run_support::run_with_ambient(&ambient, &["--dump-config"], Some("off"))?;
    assert_eq!(code, Some(0), "--dump-config failed:\n{err}");
    assert!(
        out.contains("# No config file loaded (defaults only)"),
        "a run() child loaded the developer's config:\n{out}"
    );
    Ok(())
}

/// Negative control: the planted file is a config the binary loads when it is
/// named, so the test above is not passing on a file sipnab would refuse.
#[test]
fn run_still_loads_a_config_named_with_dash_f() -> Result<(), TestError> {
    let (dir, ambient) = planted_user_config(&["HOME/.sipnabrc"])?;
    let rc = dir.path().join("home/.sipnabrc");
    let rc = rc.to_string_lossy();
    let (out, err, code) =
        run_support::run_with_ambient(&ambient, &["-f", &rc, "--dump-config"], Some("off"))?;
    assert_eq!(code, Some(0), "--dump-config -f failed:\n{err}");
    assert!(
        out.contains(&format!("# Loaded from: {rc}")),
        "an explicit -f must still load:\n{out}"
    );
    Ok(())
}

/// Edge: each user location on its own is ignored, so pinning one source does
/// not leave the next one in the search order open.
#[test]
fn run_ignores_each_user_config_location_alone() -> Result<(), TestError> {
    for source in ALL_USER_SOURCES {
        let (_dir, ambient) = planted_user_config(&[source])?;
        let (out, err, code) =
            run_support::run_with_ambient(&ambient, &["--dump-config"], Some("off"))?;
        assert_eq!(code, Some(0), "{source}: --dump-config failed:\n{err}");
        assert!(
            out.contains("# No config file loaded (defaults only)"),
            "{source}: a run() child loaded a config planted there:\n{out}"
        );
    }
    Ok(())
}

include!("support/child_lifetime.rs");
