// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Behavioral coverage for CLI flags that were in the T6.2 `KNOWN_UNTESTED`
//! debt baseline (verification plan M6 burn-down). Each test exercises the
//! flag's real effect, not just its name.
#![cfg(feature = "api")] // `api` implies `native` (pcap + mint + auth available)

#[path = "support/secret_file.rs"]
mod secret_file;

use std::io::Write;

use sipnab::auth::{TokenVerifier, VerifierConfig};

type TestError = Box<dyn std::error::Error>;

#[path = "support/run.rs"]
mod run_support;

/// Crate-root-relative path to the 7-message SIP call fixture used by most
/// tests here.
const FIXTURE: &str = "tests/fixtures/sip_call.pcap";

/// The Call-ID of the one dialog in [`FIXTURE`]. Its host part, like every
/// address in the fixture, moved to RFC 5737 documentation addresses in
/// September 2026, when the fixture was regenerated so that no committed
/// capture carries an address from a private network.
const FIXTURE_CALL_ID: &str = "test-call-1@192.0.2.1";

/// Run the binary under the shared test baseline (see [`run_support::run`])
/// with `SIPNAB_LOG=off`; return stdout, asserting the process exited 0.
///
/// # Arguments
/// * `args` — CLI arguments passed to the `sipnab` binary.
///
/// # Returns
/// The process's stdout; panics if the process exits non-zero.
///
/// # Side effects
/// Spawns the compiled `sipnab` binary as a subprocess.
/// The 127.0.0.1 UDP ports process `pid` itself holds.
///
/// Read from the kernel: the socket inodes behind the process's own file
/// descriptors, matched against `/proc/net/udp`. The live HEP harnesses used
/// to pick a port by binding 127.0.0.1:0 and letting go, start sipnab on it,
/// and wait until "a socket" held it. Under the parallel suite another socket
/// could take the port first; sipnab's bind then failed, the wait still
/// passed on the other socket, and the test sent its call to a stranger and
/// failed 30 s later saying the call was never read (PORT-RACE-FLAKE-1).
/// Asking which port sipnab itself holds, after it bound 127.0.0.1:0, leaves
/// nothing to race.
#[cfg(target_os = "linux")]
fn udp_ports_owned_by(pid: u32) -> Vec<u16> {
    let inodes: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|dir| {
            dir.filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
                .filter_map(|l| {
                    let l = l.to_string_lossy().into_owned();
                    l.strip_prefix("socket:[")?
                        .strip_suffix(']')
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    let table = std::fs::read_to_string("/proc/net/udp").unwrap_or_default();
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let (ip, port) = cols.get(1)?.split_once(':')?;
            let inode = cols.get(9)?;
            (ip == "0100007F" && inodes.iter().any(|i| i == inode))
                .then(|| u16::from_str_radix(port, 16).ok())
                .flatten()
        })
        .collect()
}

/// A socket this test process binds is found under this process's pid, and
/// only there: the lookup goes through the process's own descriptors, so a
/// socket another process holds on a port can never be mistaken for it.
#[cfg(target_os = "linux")]
#[test]
fn udp_ports_owned_by_finds_this_process_socket_and_not_another() -> Result<(), TestError> {
    // Started before the socket exists, so it cannot have inherited it: a
    // child spawned after would hold the socket for an instant inside its
    // execve, which is what `listener_candidates` is for, not what this test
    // is about.
    let mut other = std::process::Command::new("sleep")
        .arg("30")
        .tied_to_test()
        .spawn()?;
    let mine = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let port = mine.local_addr()?.port();
    assert!(
        udp_ports_owned_by(std::process::id()).contains(&port),
        "this process's own socket on {port} was not found"
    );
    let found = udp_ports_owned_by(other.id());
    other.kill()?;
    let _ = other.wait();
    assert!(
        !found.contains(&port),
        "a process that holds no socket was credited with this one's port {port}"
    );
    Ok(())
}

/// The ports `child` holds that can be its own listener: every port it holds
/// except those the harness process holds too.
///
/// `Command::spawn` returns once the child's `execve` has released the
/// harness's memory, and the kernel closes the close-on-exec descriptors a
/// moment later in that same `execve`. In between, the child still holds every
/// socket the harness has open. Under load the child is preempted there, and a
/// read of its descriptors credited it with the harness's own socket (the red
/// `udp_ports_owned_by_finds_this_process_socket_and_not_another` on CI's
/// arm64 runner, 2026-09-27; 4999 of 5000 spawns on one contended core
/// reproduced it). A port the harness also holds is inherited, never bound.
fn listener_candidates(child: &[u16], harness: &[u16]) -> Vec<u16> {
    child
        .iter()
        .copied()
        .filter(|p| !harness.contains(p))
        .collect()
}

/// What two consecutive reads of the child's candidate ports settle.
#[derive(Debug, PartialEq)]
enum Settled {
    /// No single port has held across both reads yet.
    Pending,
    /// One port, present in both reads.
    Port(u16),
    /// More than one port held across both reads.
    Ambiguous(Vec<u16>),
}

/// A candidate counts only when it holds across two reads, so a socket the
/// child held for an instant, such as one the harness closed while the child
/// was still inside `execve`, is never taken for its listener.
fn settle(previous: &[u16], now: &[u16]) -> Settled {
    let mut held: Vec<u16> = now
        .iter()
        .copied()
        .filter(|p| previous.contains(p))
        .collect();
    held.sort_unstable();
    held.dedup();
    match held.as_slice() {
        [] => Settled::Pending,
        [port] => Settled::Port(*port),
        _ => Settled::Ambiguous(held),
    }
}

#[test]
fn a_port_the_harness_itself_holds_is_never_the_listener() -> Result<(), TestError> {
    assert_eq!(
        listener_candidates(&[5000, 6000], &[5000, 7000]),
        vec![6000]
    );
    assert_eq!(listener_candidates(&[5000], &[5000]), Vec::<u16>::new());
    assert_eq!(listener_candidates(&[6000], &[]), vec![6000]);
    Ok(())
}

#[test]
fn a_listener_port_must_hold_across_two_reads() -> Result<(), TestError> {
    assert_eq!(settle(&[], &[6000]), Settled::Pending);
    assert_eq!(settle(&[6000], &[]), Settled::Pending);
    assert_eq!(settle(&[5000], &[6000]), Settled::Pending);
    assert_eq!(settle(&[6000], &[6000]), Settled::Port(6000));
    assert_eq!(settle(&[5000, 6000], &[6000]), Settled::Port(6000));
    assert_eq!(
        settle(&[6000, 7000], &[7000, 6000]),
        Settled::Ambiguous(vec![6000, 7000])
    );
    Ok(())
}

/// Wait until `child` holds its HEP listener's socket, and return its address.
///
/// The child was started with `--hep-listen 127.0.0.1:0`, so the kernel picked
/// the port and only the child can hold it. Fails at once, with `stderr()`,
/// if the child exits first; before, a listener that never bound left the
/// harness sending its call into the void and failing 30 s later.
#[cfg(all(feature = "hep", target_os = "linux"))]
fn wait_for_own_udp_listener(
    child: &mut std::process::Child,
    stderr: &dyn Fn() -> String,
) -> Result<String, TestError> {
    let by = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut previous = Vec::new();
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(format!(
                "sipnab exited ({status}) before its HEP listener bound:\n{}",
                stderr()
            )
            .into());
        }
        let now = listener_candidates(
            &udp_ports_owned_by(child.id()),
            &udp_ports_owned_by(std::process::id()),
        );
        match settle(&previous, &now) {
            Settled::Port(port) => return Ok(format!("127.0.0.1:{port}")),
            Settled::Pending => {}
            Settled::Ambiguous(many) => {
                return Err(format!(
                    "sipnab holds {many:?} on 127.0.0.1; which one is the HEP listener?"
                )
                .into());
            }
        }
        previous = now;
        assert!(
            std::time::Instant::now() < by,
            "the HEP listener never bound within 30 s:\n{}",
            stderr()
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn run(args: &[&str]) -> Result<String, TestError> {
    let (stdout, stderr, code) = run_support::run(args, Some("off"))?;
    assert!(code == Some(0), "sipnab {args:?} failed: {stderr}");
    Ok(stdout)
}

/// Parses every line of `s` that starts with `{` as a JSON value (NDJSON
/// message output).
///
/// # Arguments
/// * `s` — raw stdout from a `--json` run.
///
/// # Returns
/// The parsed JSON objects, one per emitted message.
fn ndjson_lines(s: &str) -> Result<Vec<serde_json::Value>, TestError> {
    Ok(s.lines()
        .filter(|l| l.starts_with('{'))
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?)
}

/// `--count 3` stops capture after 3 packets, yielding exactly 3 JSON messages.
#[test]
fn count_limits_message_output() -> Result<(), TestError> {
    // --count N stops after N packets → at most N messages.
    let msgs = ndjson_lines(&run(&["-N", "-I", FIXTURE, "--count", "3", "--json"])?)?;
    assert_eq!(msgs.len(), 3, "--count 3 must yield exactly 3 messages");
    Ok(())
}

/// `--calls-only` still emits the fixture call, and every emitted message
/// carries a `call_id` (no standalone messages).
#[test]
fn calls_only_emits_only_call_associated_messages() -> Result<(), TestError> {
    // --calls-only suppresses standalone messages → every emitted message
    // carries a call_id.
    let msgs = ndjson_lines(&run(&["-N", "-I", FIXTURE, "--calls-only", "--json"])?)?;
    assert!(!msgs.is_empty(), "--calls-only should still emit the call");
    for m in &msgs {
        assert!(
            m.get("call_id").and_then(|v| v.as_str()).is_some(),
            "--calls-only must not emit standalone (call_id-less) messages: {m}"
        );
    }
    Ok(())
}

/// `--text-dump` output contains the raw SIP request line and Via header.
#[test]
fn text_dump_emits_raw_sip() -> Result<(), TestError> {
    // --text-dump prints the raw SIP message text (request line + headers).
    let out = run(&["-N", "-I", FIXTURE, "--text-dump"])?;
    assert!(
        out.contains("INVITE sip:1002@192.0.2.2 SIP/2.0"),
        "--text-dump must contain the raw SIP request line"
    );
    assert!(out.contains("Via: SIP/2.0/UDP"), "raw headers expected");
    Ok(())
}

/// `-O <file> --pcapng` writes a file starting with the PCAP-NG Section
/// Header Block magic (0x0a0d0d0a).
#[test]
fn pcapng_output_writes_pcapng_magic() -> Result<(), TestError> {
    // -O <file> --pcapng writes a PCAP-NG file (Section Header Block magic).
    let dir = tempfile::tempdir()?;
    let out_path = dir.path().join("out.pcapng");
    run(&[
        "-N",
        "-I",
        FIXTURE,
        "-O",
        out_path.to_str().ok_or("out_path is not UTF-8")?,
        "--pcapng",
    ])?;
    let bytes = std::fs::read(&out_path)?;
    assert!(bytes.len() >= 4, "pcapng too short");
    assert_eq!(&bytes[..4], &[0x0a, 0x0d, 0x0d, 0x0a], "pcapng SHB magic");
    Ok(())
}

/// A token minted via `--mint-token --api-signing-key-file --api-token-ttl 60`
/// verifies now and is rejected at now+61.
#[test]
fn mint_with_api_signing_key_file_and_ttl_roundtrips_with_expiry() -> Result<(), TestError> {
    // --api-signing-key-file (key from a file) + --api-token-ttl (lifetime):
    // mint a token via the CLI, then verify it round-trips and expires per TTL.
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("api.key");
    let key = b"file-loaded-signing-key-0123456789";
    secret_file::write(&key_path, key)?;

    let token = run(&[
        "--mint-token",
        "--api-signing-key-file",
        key_path.to_str().ok_or("key_path is not UTF-8")?,
        "--api-token-ttl",
        "60",
        "--token-id",
        "burn-down-1",
    ])?
    .trim()
    .to_string();
    assert!(token.starts_with("s2."), "minted token shape: {token}");

    let verifier = TokenVerifier::new(VerifierConfig {
        signing_keys: vec![key.to_vec()],
        static_keys: vec![],
        revoked_file: None,
        audience: sipnab::auth::AUDIENCE_API.to_string(),
    });
    let now = chrono::Utc::now().timestamp();
    assert!(
        verifier.verify(&token, now, sipnab::auth::SCOPE_FULL),
        "token must verify now"
    );
    assert!(
        !verifier.verify(&token, now + 61, sipnab::auth::SCOPE_FULL),
        "token minted with --api-token-ttl 60 must be expired at now+61"
    );

    // Minted from --api-signing-key-file, so the MCP surface must refuse it
    // even though it is configured with the very same signing key.
    let mcp_verifier = TokenVerifier::new(VerifierConfig {
        signing_keys: vec![key.to_vec()],
        static_keys: vec![],
        revoked_file: None,
        audience: sipnab::auth::AUDIENCE_MCP.to_string(),
    });
    assert!(
        !mcp_verifier.verify(&token, now, sipnab::auth::SCOPE_FULL),
        "an --api-signing-key token must not authenticate against HTTP MCP"
    );
    Ok(())
}

// Minting from an MCP signing key needs the `mcp` feature (the MCP verifier
// config is mcp-gated); only run this where mcp is compiled in.
/// `--mint-token --mcp-signing-key-file` produces a well-formed `s2.` token
/// with exactly two dot separators, bound to the `mcp` audience.
#[cfg(feature = "mcp")]
#[test]
fn mint_with_mcp_signing_key_file_produces_token() -> Result<(), TestError> {
    // --mcp-signing-key-file: mint using an MCP signing key loaded from a file.
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("mcp.key");
    secret_file::write(&key_path, b"mcp-file-signing-key-987654321")?;

    let token = run(&[
        "--mint-token",
        "--mcp-signing-key-file",
        key_path.to_str().ok_or("key_path is not UTF-8")?,
        "--token-id",
        "burn-down-mcp",
    ])?
    .trim()
    .to_string();
    assert!(
        token.starts_with("s2.") && token.matches('.').count() == 2,
        "minted MCP token shape: {token}"
    );

    // Minted from --mcp-signing-key-file, so the REST API must refuse it even
    // when configured with the identical signing key.
    let key = b"mcp-file-signing-key-987654321";
    let now = chrono::Utc::now().timestamp();
    let api_verifier = TokenVerifier::new(VerifierConfig {
        signing_keys: vec![key.to_vec()],
        static_keys: vec![],
        revoked_file: None,
        audience: sipnab::auth::AUDIENCE_API.to_string(),
    });
    assert!(
        !api_verifier.verify(&token, now, sipnab::auth::SCOPE_FULL),
        "an --mcp-signing-key token must not authenticate against the REST API"
    );
    Ok(())
}

/// With signing keys on both surfaces, `--mint-token` signs with the REST
/// API's key, for the API audience, with the API's TTL: the API is preferred,
/// and MCP is used only when the API supplies no key.
#[cfg(all(feature = "api", feature = "mcp"))]
#[test]
fn with_keys_on_both_surfaces_the_api_key_signs() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let api_path = dir.path().join("api.key");
    let mcp_path = dir.path().join("mcp.key");
    let api_key = b"both-surfaces-api-key-0123456789";
    let mcp_key = b"both-surfaces-mcp-key-9876543210";
    secret_file::write(&api_path, api_key)?;
    secret_file::write(&mcp_path, mcp_key)?;

    let token = run(&[
        "--mint-token",
        "--api-signing-key-file",
        api_path.to_str().ok_or("api_path is not UTF-8")?,
        "--api-token-ttl",
        "60",
        "--mcp-signing-key-file",
        mcp_path.to_str().ok_or("mcp_path is not UTF-8")?,
        "--mcp-token-ttl",
        "7200",
        "--token-id",
        "both-surfaces",
    ])?
    .trim()
    .to_string();

    let verifier = |key: &[u8], audience: &str| {
        TokenVerifier::new(VerifierConfig {
            signing_keys: vec![key.to_vec()],
            static_keys: vec![],
            revoked_file: None,
            audience: audience.to_string(),
        })
    };
    let now = chrono::Utc::now().timestamp();
    assert!(
        verifier(api_key, sipnab::auth::AUDIENCE_API).verify(&token, now, sipnab::auth::SCOPE_FULL),
        "the API key, for the API audience, must sign it"
    );
    assert!(
        !verifier(api_key, sipnab::auth::AUDIENCE_API).verify(
            &token,
            now + 61,
            sipnab::auth::SCOPE_FULL
        ),
        "the API's 60 s TTL, not MCP's 7200 s, must apply"
    );
    assert!(
        !verifier(mcp_key, sipnab::auth::AUDIENCE_MCP).verify(
            &token,
            now,
            sipnab::auth::SCOPE_FULL
        ),
        "the MCP key must not have signed it"
    );
    Ok(())
}

/// `--limit 1` on a two-dialog fixture leaves exactly one dialog in the report.
#[test]
fn limit_caps_tracked_dialogs() -> Result<(), TestError> {
    // --limit N caps the number of dialogs tracked. The RTP fixture has 2
    // dialogs; --limit 1 must keep only 1 in the report.
    let rtp = "tests/pcap-samples/sip-rtp-g711.pcap";
    let full = run(&["-N", "-I", rtp, "--report", "--no-cli-print"])?;
    let full_rows = full.lines().filter(|l| l.contains('@')).count();
    assert!(
        full_rows >= 2,
        "RTP fixture should have ≥2 dialogs, got {full_rows}"
    );

    let capped = run(&[
        "-N",
        "-I",
        rtp,
        "--limit",
        "1",
        "--report",
        "--no-cli-print",
    ])?;
    let capped_rows = capped.lines().filter(|l| l.contains('@')).count();
    assert_eq!(capped_rows, 1, "--limit 1 must keep exactly one dialog");
    Ok(())
}

/// `--config <file>` is loaded: `--dump-config` reports the source and echoes
/// the file's `payload_limit = 99` value.
#[test]
fn config_file_is_loaded() -> Result<(), TestError> {
    // --config: the loader reads the file and --dump-config reflects it.
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("c.toml");
    std::fs::File::create(&cfg)?.write_all(b"[display]\npayload_limit = 99\n")?;

    let out = run(&["-D", "--config", cfg.to_str().ok_or("cfg is not UTF-8")?])?;
    assert!(
        out.contains("Loaded from:"),
        "must report the loaded source"
    );
    assert!(
        out.contains("payload_limit = 99"),
        "--config values must appear in the dumped config:\n{out}"
    );
    Ok(())
}

/// `--bpf-file` applies the filter read from the file: a matching filter
/// passes all 7 messages, a non-matching one passes zero.
#[test]
fn bpf_file_filters_from_a_file() -> Result<(), TestError> {
    // --bpf-file: a matching filter passes all packets; a non-matching one
    // passes none — proving the BPF is read from the file and applied.
    let dir = tempfile::tempdir()?;
    let matching = dir.path().join("match.bpf");
    std::fs::File::create(&matching)?.write_all(b"udp port 5060\n")?;
    let none = dir.path().join("none.bpf");
    std::fs::File::create(&none)?.write_all(b"tcp port 80\n")?;

    let pass = ndjson_lines(&run(&[
        "-N",
        "-I",
        FIXTURE,
        "--bpf-file",
        matching.to_str().ok_or("matching is not UTF-8")?,
        "--json",
    ])?)?;
    assert_eq!(
        pass.len(),
        7,
        "matching --bpf-file must pass all 7 messages"
    );

    let drop = ndjson_lines(&run(&[
        "-N",
        "-I",
        FIXTURE,
        "--bpf-file",
        none.to_str().ok_or("none is not UTF-8")?,
        "--json",
    ])?)?;
    assert!(drop.is_empty(), "non-matching --bpf-file must pass none");
    Ok(())
}

/// `--on-dialog-exec` runs the command when a dialog completes, proven by a
/// `touch`-created marker file existing afterward.
#[test]
fn on_dialog_exec_runs_per_dialog() -> Result<(), TestError> {
    // --on-dialog-exec: the command runs as dialogs complete. Use a command
    // that creates a marker file and assert it exists afterward.
    let dir = tempfile::tempdir()?;
    let marker = dir.path().join("fired");
    run(&[
        "-N",
        "-I",
        FIXTURE,
        "--on-dialog-exec",
        &format!("touch {}", marker.to_str().ok_or("marker is not UTF-8")?),
    ])?;
    assert!(
        marker.exists(),
        "--on-dialog-exec command must run for the fixture's dialog"
    );
    Ok(())
}

/// A wrong-case `--ua SIPNAB` matches nothing by default but matches the
/// fixture's `sipnab-test/1.0` UA with `--ignore-case`.
#[test]
fn ignore_case_matches_case_insensitively() -> Result<(), TestError> {
    // The fixture's User-Agent is "sipnab-test/1.0". A wrong-case --ua pattern
    // matches nothing by default but matches with --ignore-case.
    let sensitive = ndjson_lines(&run(&["-N", "-I", FIXTURE, "--ua", "SIPNAB", "--json"])?)?;
    assert!(
        sensitive.is_empty(),
        "case-sensitive --ua SIPNAB must not match"
    );
    let insensitive = ndjson_lines(&run(&[
        "-N",
        "-I",
        FIXTURE,
        "--ua",
        "SIPNAB",
        "--ignore-case",
        "--json",
    ])?)?;
    assert!(
        !insensitive.is_empty(),
        "--ignore-case must match the differently-cased User-Agent"
    );
    Ok(())
}

/// `--from 1001` matches all 7 messages; adding `--invert` flips the match to
/// zero messages.
#[test]
fn invert_shows_non_matching() -> Result<(), TestError> {
    // Every message's From is 1001, so --from 1001 matches all; --invert flips
    // it to none.
    let matched = ndjson_lines(&run(&["-N", "-I", FIXTURE, "--from", "1001", "--json"])?)?;
    assert_eq!(matched.len(), 7, "--from 1001 should match all 7 messages");
    let inverted = ndjson_lines(&run(&[
        "-N", "-I", FIXTURE, "--from", "1001", "--invert", "--json",
    ])?)?;
    assert!(
        inverted.is_empty(),
        "--invert must drop the matching messages"
    );
    Ok(())
}

/// `--ua nab` matches as a substring but yields nothing with `--word`, since
/// "nab" is not a whole word in `sipnab-test`.
#[test]
fn word_matches_whole_words_only() -> Result<(), TestError> {
    // "nab" is a substring of the UA "sipnab-test" but not a whole word, so
    // --word excludes it while a plain substring match includes it.
    let substring = ndjson_lines(&run(&["-N", "-I", FIXTURE, "--ua", "nab", "--json"])?)?;
    assert!(!substring.is_empty(), "substring --ua nab should match");
    let whole = ndjson_lines(&run(&[
        "-N", "-I", FIXTURE, "--ua", "nab", "--word", "--json",
    ])?)?;
    assert!(whole.is_empty(), "--word must require a whole-word match");
    Ok(())
}

/// `--after 2` (grep `-A` style) adds the two messages following the single
/// UA match, growing output from 1 to 3 messages.
#[test]
fn after_shows_trailing_context() -> Result<(), TestError> {
    // --after N is grep -A: N messages after each match. The UA appears on one
    // request; --after 2 adds the two following messages.
    let match_only = ndjson_lines(&run(&["-N", "-I", FIXTURE, "--ua", "sipnab", "--json"])?)?;
    assert_eq!(match_only.len(), 1, "exactly one message carries the UA");
    let with_after = ndjson_lines(&run(&[
        "-N", "-I", FIXTURE, "--ua", "sipnab", "--after", "2", "--json",
    ])?)?;
    assert_eq!(with_after.len(), 3, "--after 2 adds two trailing messages");
    Ok(())
}

/// The `--tag` value appears in the report's Tags column.
#[test]
fn tag_labels_dialogs() -> Result<(), TestError> {
    // --tag applies the given tag to dialogs; it shows in the report Tags column.
    let out = run(&[
        "-N",
        "-I",
        FIXTURE,
        "--tag",
        "burndown-tag",
        "--report",
        "--no-cli-print",
    ])?;
    assert!(
        out.contains("burndown-tag"),
        "--tag value must appear in the report:\n{out}"
    );
    Ok(())
}

/// SNB-0004: dialog rotation is ON by default. With `--limit` below the call
/// count and no `--rotate` flag, the store must evict the OLDEST dialog (keep the
/// newest) — not drop new legitimate calls. `--no-rotate` inverts it. This runs
/// the real binary end-to-end so a miswired call site (there are two) can't pass
/// silently. The fixture has two sequential calls: 1-1966 (older) then 1-1968.
#[test]
fn dialog_rotation_defaults_on_keep_newest() -> Result<(), TestError> {
    let fx = "tests/pcap-samples/sip-rtp-g711.pcap";
    let default = run(&["-N", "-I", fx, "--limit", "1", "--report", "--no-cli-print"])?;
    assert!(
        default.contains("1-1968@10.0.2.20") && !default.contains("1-1966@10.0.2.20"),
        "default rotation must keep the NEWEST call (1-1968), evicting 1-1966:\n{default}"
    );
    let no_rotate = run(&[
        "-N",
        "-I",
        fx,
        "--limit",
        "1",
        "--no-rotate",
        "--report",
        "--no-cli-print",
    ])?;
    assert!(
        no_rotate.contains("1-1966@10.0.2.20") && !no_rotate.contains("1-1968@10.0.2.20"),
        "--no-rotate must keep the OLDEST call (1-1966), dropping 1-1968:\n{no_rotate}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Flags that the coverage ratchet counted as tested because their names
// appeared in a COMMENT somewhere under tests/. Five flags were covered that
// way; these are the real behavior tests that replace the prose.
// ---------------------------------------------------------------------------

#[path = "support/pcap_build.rs"]
mod pcap_build;

/// `--rotate` states the default explicitly; it must behave as the default
/// does (keep the NEWEST dialog at capacity), not merely parse.
#[test]
fn rotate_explicitly_keeps_the_newest_dialog() -> Result<(), TestError> {
    let fx = "tests/pcap-samples/sip-rtp-g711.pcap";
    let explicit = run(&[
        "-N",
        "-I",
        fx,
        "--limit",
        "1",
        "--rotate",
        "--report",
        "--no-cli-print",
    ])?;
    let default = run(&["-N", "-I", fx, "--limit", "1", "--report", "--no-cli-print"])?;
    assert_eq!(
        explicit.trim(),
        default.trim(),
        "--rotate must be identical to the default it documents"
    );
    assert!(
        explicit.contains("1-1968@10.0.2.20"),
        "--rotate must retain the NEWEST call:\n{explicit}"
    );
    Ok(())
}

/// `--duration` must reject an unparseable value instead of ignoring it — a
/// capture that silently ran forever because "5 minutes" was not "5m" is a
/// worse outcome than a startup error.
#[test]
fn duration_rejects_an_unparseable_value() -> Result<(), TestError> {
    let (_out, err, code) = run_support::run(
        &[
            "-N",
            "-I",
            FIXTURE,
            "--duration",
            "five-minutes",
            "--no-cli-print",
        ],
        // SIPNAB_LOG must stay on. The rejection is reported through the
        // logger, so with `off` the user gets a bare exit code and no reason —
        // worth knowing, and pinned here so the message cannot quietly vanish.
        Some("error"),
    )?;
    assert_ne!(code, Some(0), "--duration must reject 'five-minutes'");
    // The whole reason, quoting the value as the operator typed it.
    assert!(
        err.contains("Invalid --duration: Invalid duration value: 'five-minutes'"),
        "rejecting --duration must say what was wrong, quoting what was typed:\n{err}"
    );
    Ok(())
}

/// `--strip-secrets` must remove the Decryption Secrets Block and leave the
/// input untouched.
///
/// No checked-in sample carries a DSB, so the fixture is built here.
#[test]
fn strip_secrets_removes_the_dsb_and_preserves_the_input() -> Result<(), TestError> {
    const DSB: u32 = 0x0000_000a;
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("with-secrets.pcapng");
    let output = dir.path().join("stripped.pcapng");

    let frame = pcap_build::udp_frame(
        [10, 1, 0, 1],
        [10, 2, 0, 1],
        5060,
        5060,
        b"OPTIONS sip:a@b SIP/2.0\r\nCall-ID: strip-test\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
    );
    pcap_build::write_pcapng_with_dsb(&input, "CLIENT_RANDOM 0011 22334455\n", &frame)?;
    let before = std::fs::read(&input)?;
    assert_eq!(
        pcap_build::count_pcapng_blocks(&input, DSB)?,
        1,
        "fixture must start with exactly one DSB"
    );

    let (_out, err, code) = run_support::run(
        &[
            "-N",
            "-I",
            input.to_str().ok_or("input is not UTF-8")?,
            "--strip-secrets",
            output.to_str().ok_or("output is not UTF-8")?,
            "--no-cli-print",
        ],
        Some("off"),
    )?;
    assert_eq!(code, Some(0), "--strip-secrets must succeed:\n{err}");
    assert_eq!(
        pcap_build::count_pcapng_blocks(&output, DSB)?,
        0,
        "the stripped copy must contain no Decryption Secrets Block"
    );
    assert_eq!(
        std::fs::read(&input)?,
        before,
        "--strip-secrets must never modify its input"
    );
    Ok(())
}

/// What one `--strip-secrets` run over a one-DSB fixture left: its output
/// streams, its exit code, the paths as typed, and the directory that holds
/// them (kept alive for as long as the caller holds this).
struct StripRun {
    stdout: String,
    stderr: String,
    code: Option<i32>,
    input: String,
    output: String,
    _dir: tempfile::TempDir,
}

/// Run `--strip-secrets` over a one-DSB fixture with `extra` flags and the
/// given `SIPNAB_LOG`.
fn strip_one_dsb(extra: &[&str], log: Option<&str>) -> Result<StripRun, TestError> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("with-secrets.pcapng");
    let output = dir.path().join("stripped.pcapng");
    let frame = pcap_build::udp_frame(
        [192, 0, 2, 1],
        [198, 51, 100, 1],
        5060,
        5060,
        b"OPTIONS sip:a@example.com SIP/2.0\r\nCall-ID: strip-line\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
    );
    pcap_build::write_pcapng_with_dsb(&input, "CLIENT_RANDOM 0011 22334455\n", &frame)?;
    let out_s = output.to_str().ok_or("output is not UTF-8")?.to_string();
    let in_s = input.to_str().ok_or("input is not UTF-8")?.to_string();
    let mut args = vec!["-I", in_s.as_str(), "--strip-secrets", out_s.as_str()];
    args.extend_from_slice(extra);
    let (stdout, stderr, code) = run_support::run(&args, log)?;
    Ok(StripRun {
        stdout,
        stderr,
        code,
        input: in_s,
        output: out_s,
        _dir: dir,
    })
}

/// On success `--strip-secrets` says what it removed and where it wrote, on
/// stderr, even with logging turned off.
///
/// Owed: the line went through `tracing::info!`, which the default filter
/// for a run without `-N` (`error`) and `SIPNAB_LOG=off` both drop, so the
/// command printed nothing and the operator had no record of what was removed.
#[test]
fn strip_secrets_reports_what_it_removed_and_where() -> Result<(), TestError> {
    let run = strip_one_dsb(&["-N"], Some("off"))?;
    let (out, err, code, in_s, out_s) = (run.stdout, run.stderr, run.code, run.input, run.output);
    assert_eq!(code, Some(0), "{err}");
    let want = format!("Stripped 1 Decryption Secrets Block (1 TLS Key Log): {in_s} -> {out_s}");
    assert!(
        err.lines().any(|l| l == want),
        "stderr lacks {want:?}:\n{err}"
    );
    assert!(
        !out.contains("Stripped"),
        "the line belongs on stderr, not stdout:\n{out}"
    );
    Ok(())
}

/// The neighbor: without `-N`, where the default log level is `error`.
#[test]
fn strip_secrets_reports_without_no_tui_too() -> Result<(), TestError> {
    let run = strip_one_dsb(&[], None)?;
    let (err, code, out_s) = (run.stderr, run.code, run.output);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        err.contains("Stripped 1 Decryption Secrets Block (1 TLS Key Log)") && err.contains(&out_s),
        "{err}"
    );
    Ok(())
}

/// `--quiet` keeps results; the removal is the command's result.
#[test]
fn strip_secrets_reports_under_quiet() -> Result<(), TestError> {
    let run = strip_one_dsb(&["-N", "--quiet"], None)?;
    let (err, code) = (run.stderr, run.code);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        err.matches("Stripped 1 Decryption Secrets Block").count(),
        1,
        "the line is missing or printed twice:\n{err}"
    );
    Ok(())
}

/// `-E`/`--hep-parse` must decode HEP-encapsulated SIP out of a capture.
///
/// No checked-in sample carries HEP traffic, so the fixture is built with the
/// production encoder (`build_hep_v3`) and wrapped in real UDP frames — the
/// same wire format `--hep-listen` consumes, but read from a file so the test
/// needs no socket.
///
/// Without the flag those datagrams are opaque UDP payloads, so the Call-ID
/// must NOT surface; with it, it must. Asserting both directions is what makes
/// this a test of the flag rather than of the parser.
#[cfg(feature = "hep")]
#[test]
fn hep_parse_decodes_encapsulated_sip_from_a_capture() -> Result<(), TestError> {
    use chrono::Utc;
    use sipnab::capture::hep::{HepEndpoint, HepProtocol, build_hep_v3};

    const CALL_ID: &str = "hepflag1";
    let sip = format!(
        "INVITE sip:b@ex.invalid SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.1.0.1:5060;branch=z9hG4bKhep1\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:a@example.invalid>;tag=hep1\r\n\
         To: <sip:b@example.invalid>\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );

    let ep = HepEndpoint {
        src_addr: "10.1.0.1".parse()?,
        dst_addr: "10.2.0.1".parse()?,
        src_port: 5060,
        dst_port: 5060,
        transport: sipnab::net::TransportProto::Udp,
    };
    let hep = build_hep_v3(&ep, Utc::now(), HepProtocol::Sip, 0, None, sip.as_bytes());

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hep.pcap");
    // HEP rides UDP/9060 by convention.
    let frame = pcap_build::udp_frame([10, 1, 0, 1], [10, 2, 0, 1], 9060, 9060, &hep);
    pcap_build::write_pcap(&path, &[frame])?;

    let with_flag = run(&[
        "-N",
        "-I",
        path.to_str().ok_or("path is not UTF-8")?,
        "--hep-parse",
        "--report",
        "--no-cli-print",
    ])?;
    assert!(
        with_flag.contains(CALL_ID),
        "--hep-parse must decode the encapsulated INVITE:\n{with_flag}"
    );

    let without = run(&[
        "-N",
        "-I",
        path.to_str().ok_or("path is not UTF-8")?,
        "--report",
        "--no-cli-print",
    ])?;
    assert!(
        !without.contains(CALL_ID),
        "without --hep-parse the HEP payload must stay opaque, else the flag \
         gates nothing:\n{without}"
    );
    Ok(())
}

/// A registration flood carried by HEP is not written to the fail2ban jail
/// log, and the same flood off the wire is.
///
/// `--hep-listen 0.0.0.0:9060 --hep-allow 198.51.100.0/24 --reg-flood --fail2ban`:
/// any host in that range, or a UDP source spoofed into it, can send HEP-wrapped
/// REGISTERs whose inner source is the customer's SBC, and the jail bans the
/// SBC. The inner addresses are the sender's claim. The kill path has refused
/// to act on that claim without `--hep-allow-kill` since SN-01; the ban path
/// wrote the line unconditionally, and a firewall rule outlives the process
/// that asked for it.
///
/// Driven against a real `--hep-listen` on loopback with real HEP datagrams,
/// because that listener is the path that tags addressing as HEP-asserted.
/// The run is stopped with SIGTERM, the shutdown path the listener is known
/// to take cleanly. Both directions are asserted: the finding still reaches
/// stderr (a human is told), the jail line does not (a firewall is not), the
/// run says so once at startup, `--hep-allow-kill` admits the line, and the
/// same flood read off the wire is written without any opt-in.
#[cfg(all(feature = "hep", target_os = "linux"))]
#[test]
fn a_hep_carried_register_flood_is_not_written_to_the_jail_log() -> Result<(), TestError> {
    use chrono::Utc;
    use sipnab::capture::hep::{HepEndpoint, HepProtocol, build_hep_v3};
    use std::io::Read;

    const SBC: [u8; 4] = [10, 1, 0, 1];
    const REGISTRAR: [u8; 4] = [10, 2, 0, 1];
    const SILENT_BY_DESIGN: &str = "writes nothing for detections carried by HEP";
    let endpoint = |src: [u8; 4], dst: [u8; 4]| HepEndpoint {
        src_addr: std::net::IpAddr::from(src),
        dst_addr: std::net::IpAddr::from(dst),
        src_port: 5060,
        dst_port: 5060,
        transport: sipnab::net::TransportProto::Udp,
    };
    let register = |i: usize| {
        format!(
            "REGISTER sip:10.2.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.1.0.1:5060;branch=z9hG4bKf2b{i}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@10.1.0.1>;tag=f{i}\r\n\
             To: <sip:alice@10.2.0.1>\r\n\
             Call-ID: f2b-{i}@10.1.0.1\r\n\
             CSeq: 1 REGISTER\r\n\
             Authorization: Digest username=\"alice\", realm=\"10.2.0.1\", nonce=\"n\", \
             uri=\"sip:10.2.0.1\", response=\"0\"\r\n\
             Content-Length: 0\r\n\r\n"
        )
    };
    let refusal = |i: usize| {
        format!(
            "SIP/2.0 401 Unauthorized\r\n\
             Via: SIP/2.0/UDP 10.1.0.1:5060;branch=z9hG4bKf2b{i}\r\n\
             From: <sip:alice@10.1.0.1>;tag=f{i}\r\n\
             To: <sip:alice@10.2.0.1>;tag=t{i}\r\n\
             Call-ID: f2b-{i}@10.1.0.1\r\n\
             CSeq: 1 REGISTER\r\n\
             Content-Length: 0\r\n\r\n"
        )
    };
    // Three refused registrations: one more than a threshold of 2 allows.
    let exchange: Vec<(String, [u8; 4], [u8; 4])> = (0..3)
        .flat_map(|i| [(register(i), SBC, REGISTRAR), (refusal(i), REGISTRAR, SBC)])
        .collect();

    // Run the listener, deliver `exchange` to it as HEP, stop it, and return
    // (stdout, stderr).
    let listen = |extra: &[&str]| -> Result<(String, String), TestError> {
        let mut args = vec![
            "-N",
            "--hep-listen",
            "127.0.0.1:0",
            "--hep-parse",
            "--reg-flood",
            "--reg-flood-threshold",
            "2",
            "--fail2ban",
        ];
        args.extend_from_slice(extra);
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&args)
            .env("NO_COLOR", "1")
            .env("SIPNAB_LOG", "warn")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .tied_to_test()
            .spawn()?;

        let bind = wait_for_own_udp_listener(&mut child, &|| {
            "(stderr is read when the run ends)".to_string()
        })?;

        let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
        for (sip, src, dst) in &exchange {
            let hep = build_hep_v3(
                &endpoint(*src, *dst),
                Utc::now(),
                HepProtocol::Sip,
                0,
                None,
                sip.as_bytes(),
            );
            sock.send_to(&hep, &bind)?;
        }
        // Stop the run the way an operator does, but only once the flood has
        // been analyzed. SIGTERM ends the receive loop without draining what
        // is still queued, so a fixed sleep here was a guess about how fast a
        // loaded runner reads six datagrams, and CI lost that guess: the run
        // saw no SIP at all. The alert is the evidence both runs assert, and
        // it is written the moment the detector fires.
        let seen = {
            let pipe = child.stderr.take().ok_or("stderr piped")?;
            let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
            let into = std::sync::Arc::clone(&seen);
            let reader = std::thread::spawn(move || {
                use std::io::BufRead;
                for line in std::io::BufReader::new(pipe).lines() {
                    let Ok(line) = line else { break };
                    let mut all = into.lock().map_err(|e| e.to_string())?;
                    all.push_str(&line);
                    all.push('\n');
                }
                Ok::<(), String>(())
            });
            (seen, reader)
        };
        let alerted = |text: &str| {
            text.lines()
                .any(|l| l.contains("[ALERT]") && l.contains("reg_flood"))
        };
        let analyzed_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !alerted(&seen.0.lock().map_err(|e| e.to_string())?) {
            if std::time::Instant::now() >= analyzed_by {
                break; // the assertions below report what stderr did say
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let status = std::process::Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()?;
        assert!(status.success(), "kill -TERM failed");
        let exit_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if child.try_wait()?.is_some() {
                break;
            }
            if std::time::Instant::now() >= exit_by {
                let _ = child.kill();
                return Err("sipnab did not exit within 30 s of SIGTERM".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .ok_or("stdout piped")?
            .read_to_string(&mut stdout)?;
        let (seen, reader) = seen;
        reader.join().map_err(|_| "reader thread panicked")??;
        let stderr = std::mem::take(&mut *seen.lock().map_err(|e| e.to_string())?);
        Ok((stdout, stderr))
    };

    let (stdout, stderr) = listen(&[])?;
    assert!(
        stderr
            .lines()
            .any(|l| l.contains("[ALERT]") && l.contains("reg_flood")),
        "the flood must still reach a human on stderr -- only the jail line is \
         origin-gated:\n{stderr}"
    );
    assert!(
        !stdout.contains("reg_flood src="),
        "a HEP-carried flood reached the jail log: the inner source address is the \
         sender's claim, and this line bans it:\n{stdout}"
    );
    assert!(
        stderr.contains(SILENT_BY_DESIGN),
        "an operator running --fail2ban over HEP input without the opt-in must be told \
         at startup that the jail log stays empty by design:\n{stderr}"
    );

    let (stdout, stderr) = listen(&["--hep-allow-kill"])?;
    assert!(
        stdout.contains("reg_flood src=10.1.0.1 count=3"),
        "--hep-allow-kill must admit the HEP-carried flood to the jail log, the same \
         way it admits it to the wire:\n{stdout}"
    );
    assert!(
        !stderr.contains(SILENT_BY_DESIGN),
        "with the opt-in given, the startup warning is wrong:\n{stderr}"
    );

    // Control: the same six messages read off the wire, with no opt-in.
    let dir = tempfile::tempdir()?;
    let wire_pcap = dir.path().join("wire-flood.pcap");
    let frames: Vec<(Vec<u8>, u64)> = exchange
        .iter()
        .enumerate()
        .map(|(i, (sip, src, dst))| {
            (
                pcap_build::udp_frame(*src, *dst, 5060, 5060, sip.as_bytes()),
                i as u64 * 10_000,
            )
        })
        .collect();
    pcap_build::write_pcap_at(&wire_pcap, &frames, 1)?;
    let (stdout, stderr, code) = run_support::run(
        &[
            "-N",
            "-I",
            wire_pcap.to_str().ok_or("utf-8 path")?,
            "--reg-flood",
            "--reg-flood-threshold",
            "2",
            "--fail2ban",
        ],
        Some("warn"),
    )?;
    assert_eq!(code, Some(0), "the wire run failed:\n{stderr}");
    assert!(
        stdout.contains("reg_flood src=10.1.0.1 count=3"),
        "control: the same flood read off the wire must reach the jail log, else the \
         gate above is vacuous:\n{stdout}"
    );
    Ok(())
}

/// The caller and callee addresses of [`live_hep_call`].
#[cfg(all(
    feature = "hep",
    any(feature = "vcon", feature = "tls"),
    target_os = "linux"
))]
const LIVE_CALLER: [u8; 4] = [10, 1, 0, 1];
#[cfg(all(
    feature = "hep",
    any(feature = "vcon", feature = "tls"),
    target_os = "linux"
))]
const LIVE_CALLEE: [u8; 4] = [10, 2, 0, 1];

/// One complete call, INVITE/100/180/200/ACK/BYE/200, as (SIP text, source,
/// destination), for the live `--hep-listen` vCon tests.
#[cfg(all(
    feature = "hep",
    any(feature = "vcon", feature = "tls"),
    target_os = "linux"
))]
fn live_hep_call(call_id: &str) -> Vec<(String, [u8; 4], [u8; 4])> {
    let head = |start: &str, via_branch: &str, to_tag: bool, cseq: &str| {
        format!(
            "{start}\r\n\
             Via: SIP/2.0/UDP 10.1.0.1:5060;branch={via_branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@10.1.0.1>;tag=a1\r\n\
             To: <sip:bob@10.2.0.1>{}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq}\r\n\
             Contact: <sip:alice@10.1.0.1:5060>\r\n\
             Content-Length: 0\r\n\r\n",
            if to_tag { ";tag=b1" } else { "" }
        )
    };
    vec![
        (
            head(
                "INVITE sip:bob@10.2.0.1 SIP/2.0",
                "z9hG4bKi",
                false,
                "1 INVITE",
            ),
            LIVE_CALLER,
            LIVE_CALLEE,
        ),
        (
            head("SIP/2.0 100 Trying", "z9hG4bKi", false, "1 INVITE"),
            LIVE_CALLEE,
            LIVE_CALLER,
        ),
        (
            head("SIP/2.0 180 Ringing", "z9hG4bKi", true, "1 INVITE"),
            LIVE_CALLEE,
            LIVE_CALLER,
        ),
        (
            head("SIP/2.0 200 OK", "z9hG4bKi", true, "1 INVITE"),
            LIVE_CALLEE,
            LIVE_CALLER,
        ),
        (
            head("ACK sip:bob@10.2.0.1 SIP/2.0", "z9hG4bKa", true, "1 ACK"),
            LIVE_CALLER,
            LIVE_CALLEE,
        ),
        (
            head("BYE sip:bob@10.2.0.1 SIP/2.0", "z9hG4bKb", true, "2 BYE"),
            LIVE_CALLER,
            LIVE_CALLEE,
        ),
        (
            head("SIP/2.0 200 OK", "z9hG4bKb", true, "2 BYE"),
            LIVE_CALLEE,
            LIVE_CALLER,
        ),
    ]
}

/// The HEP endpoint for one message of [`live_hep_call`].
#[cfg(all(
    feature = "hep",
    any(feature = "vcon", feature = "tls"),
    target_os = "linux"
))]
fn live_hep_endpoint(src: [u8; 4], dst: [u8; 4]) -> sipnab::capture::hep::HepEndpoint {
    sipnab::capture::hep::HepEndpoint {
        src_addr: std::net::IpAddr::from(src),
        dst_addr: std::net::IpAddr::from(dst),
        src_port: 5060,
        dst_port: 5060,
        transport: sipnab::net::TransportProto::Udp,
    }
}

/// LIVE-VCON-1: a live `--export-vcon-when` writes a finished call's container
/// while the capture is still running, and a stop signal writes nothing more.
///
/// Measured on 0.5.190: a live capture wrote no container while calls
/// completed, and `systemctl stop` then wrote every one of them. That broke
/// the spool contract (a directory a forwarder drains as calls end) and the
/// rule that stopping sipnab leaves no residual data behind.
///
/// Driven through a real `--hep-listen` on loopback, which is a live source
/// that needs no root. The first call's container must appear while the
/// process is still running. The second call is delivered, confirmed read
/// (its seven messages reach stdout), and the run is stopped with SIGTERM at
/// once, inside the settle period, so the live path cannot have written it
/// and only an end-of-run flush could: the container must not exist.
#[cfg(all(feature = "hep", feature = "vcon", target_os = "linux"))]
#[test]
fn a_live_vcon_export_writes_while_running_and_nothing_on_a_stop() -> Result<(), TestError> {
    use chrono::Utc;
    use sipnab::capture::hep::{HepProtocol, build_hep_v3};
    use std::io::BufRead;

    const FIRST: &str = "live-vcon-first@10.1.0.1";
    const SECOND: &str = "live-vcon-second@10.1.0.1";
    let call = live_hep_call;
    let endpoint = live_hep_endpoint;
    // Every container in the spool, as text. A name still being written is
    // a temporary the writer renames into place, so only parseable JSON counts.
    let containers = |dir: &std::path::Path| -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                    .filter(|t| serde_json::from_str::<serde_json::Value>(t).is_ok())
                    .collect()
            })
            .unwrap_or_default()
    };

    let spool = tempfile::tempdir()?;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "--hep-listen",
            "127.0.0.1:0",
            "--hep-parse",
            "--export-vcon-when",
            "state == 'Completed'",
            "--export-vcon-dir",
            spool.path().to_str().ok_or("utf-8 temp path")?,
        ])
        .env("NO_COLOR", "1")
        .env("SIPNAB_LOG", "info")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .tied_to_test()
        .spawn()?;

    // Drain both pipes on threads, so a full pipe never stalls the run and
    // the test can watch stdout for the messages it delivered.
    let drain = |pipe: Box<dyn std::io::Read + Send>| {
        let text = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let into = std::sync::Arc::clone(&text);
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                let mut all = into.lock().map_err(|e| e.to_string())?;
                all.push_str(&line);
                all.push('\n');
            }
            Ok::<(), String>(())
        });
        (text, reader)
    };
    let (stdout, out_reader) = drain(Box::new(child.stdout.take().ok_or("stdout piped")?));
    let (stderr, err_reader) = drain(Box::new(child.stderr.take().ok_or("stderr piped")?));
    let lines_out = || -> Result<usize, TestError> {
        Ok(stdout.lock().map_err(|e| e.to_string())?.lines().count())
    };

    let bind = wait_for_own_udp_listener(&mut child, &|| {
        stderr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    })?;
    let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let deliver = |call_id: &str| -> Result<_, TestError> {
        for (sip, src, dst) in call(call_id) {
            let hep = build_hep_v3(
                &endpoint(src, dst),
                Utc::now(),
                HepProtocol::Sip,
                0,
                None,
                sip.as_bytes(),
            );
            sock.send_to(&hep, &bind)?;
        }
        Ok(())
    };

    // The first call: its container must appear while the run is running.
    deliver(FIRST)?;
    let written_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        assert!(
            child.try_wait()?.is_none(),
            "sipnab exited before writing the first container:\n{}",
            stderr.lock().map_err(|e| e.to_string())?
        );
        if containers(spool.path()).iter().any(|t| t.contains(FIRST)) {
            break;
        }
        assert!(
            std::time::Instant::now() < written_by,
            "no container for a completed call within 30 s of a LIVE run \
             (it is only written at the end of the run):\nstdout:\n{}\nstderr:\n{}",
            stdout.lock().map_err(|e| e.to_string())?,
            stderr.lock().map_err(|e| e.to_string())?
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        child.try_wait()?.is_none(),
        "the container must be written by a running process"
    );

    // The second call: confirmed read, then stopped at once.
    let before = lines_out()?;
    deliver(SECOND)?;
    let read_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while lines_out()? < before + 7 {
        assert!(
            std::time::Instant::now() < read_by,
            "the second call was never read, so the stop below would prove \
             nothing:\n{}",
            stdout.lock().map_err(|e| e.to_string())?
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let status = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()?;
    assert!(status.success(), "kill -TERM failed");
    let exit_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while child.try_wait()?.is_none() {
        if std::time::Instant::now() >= exit_by {
            let _ = child.kill();
            return Err("sipnab did not exit within 30 s of SIGTERM".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    out_reader.join().map_err(|_| "reader thread panicked")??;
    err_reader.join().map_err(|_| "reader thread panicked")??;

    let written = containers(spool.path());
    assert!(
        written.iter().any(|t| t.contains(FIRST)),
        "the first call's container must still be there"
    );
    assert!(
        !written.iter().any(|t| t.contains(SECOND)),
        "a stopped live run wrote the second call's container on its way out; \
         a stop must leave no residual data:\n{}",
        stderr.lock().map_err(|e| e.to_string())?
    );
    Ok(())
}

/// A live `--export-vcon-when` run that ends on its own (`--duration`) after
/// its sweep wrote every container says so at the end, rather than printing
/// `Wrote 0 vCon container(s)` beneath the sweep's `Wrote 1`.
///
/// Measured on 0.5.209 in a replay call: the sweep logged one container for a
/// call that ended, and the end of the run then printed a count of zero for
/// the same directory.
#[cfg(all(feature = "hep", feature = "vcon", target_os = "linux"))]
#[test]
fn a_live_vcon_run_that_ends_on_its_own_does_not_report_zero_written() -> Result<(), TestError> {
    use chrono::Utc;
    use sipnab::capture::hep::{HepProtocol, build_hep_v3};
    use std::io::Read;

    const CALL: &str = "live-vcon-duration@example.invalid";
    let spool = tempfile::tempdir()?;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "--no-cli-print",
            "--hep-listen",
            "127.0.0.1:0",
            "--hep-parse",
            "--duration",
            "20s",
            "--export-vcon-when",
            "state == 'Completed'",
            "--export-vcon-dir",
            spool.path().to_str().ok_or("utf-8 temp path")?,
        ])
        .env("NO_COLOR", "1")
        .env("SIPNAB_LOG", "info")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .tied_to_test()
        .spawn()?;
    let mut pipe = child.stderr.take().ok_or("stderr piped")?;
    let text = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let into = std::sync::Arc::clone(&text);
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            if let Ok(mut all) = into.lock() {
                all.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        }
    });
    let stderr = || {
        text.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    };
    let bind = wait_for_own_udp_listener(&mut child, &stderr)?;
    let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
    for (sip, src, dst) in live_hep_call(CALL) {
        let hep = build_hep_v3(
            &live_hep_endpoint(src, dst),
            Utc::now(),
            HepProtocol::Sip,
            0,
            None,
            sip.as_bytes(),
        );
        sock.send_to(&hep, &bind)?;
    }
    let exit_by = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= exit_by {
            let _ = child.kill();
            return Err(format!("sipnab did not end on --duration:\n{}", stderr()).into());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    reader.join().map_err(|_| "reader thread panicked")?;
    let err = stderr();
    assert!(status.success(), "{status}:\n{err}");
    assert!(
        err.contains("for calls that ended"),
        "the live sweep must have written the container, or the line below \
         proves nothing:\n{err}"
    );
    assert!(
        !err.contains("Wrote 0 vCon container(s)"),
        "the end of the run reported zero after the sweep wrote one:\n{err}"
    );
    assert!(
        err.contains("Wrote no further vCon containers to")
            && err.contains("1 container(s) were written there as their calls ended."),
        "the end of the run must say the sweep already wrote the container:\n{err}"
    );
    Ok(())
}

/// Run a live `--hep-listen` capture with `--export-vcon <call_id> --vcon-out
/// <out>`, deliver one complete call, then stop it with SIGTERM.
///
/// With `wait_for_container`, the stop comes only once `out` holds a parseable
/// container, and the loop asserts the process was still running when it
/// appeared. Without it, the stop comes as soon as the call's seven messages
/// have reached stdout, which is inside the settle period, so only an
/// end-of-run write could create `out`.
///
/// Returns the exit status and stderr.
#[cfg(all(feature = "hep", feature = "vcon", target_os = "linux"))]
fn run_live_single_vcon_export(
    call_id: &str,
    out: &std::path::Path,
    wait_for_container: bool,
) -> Result<(std::process::ExitStatus, String), TestError> {
    use chrono::Utc;
    use sipnab::capture::hep::{HepProtocol, build_hep_v3};
    use std::io::BufRead;

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "--hep-listen",
            "127.0.0.1:0",
            "--hep-parse",
            "--export-vcon",
            call_id,
            "--vcon-out",
            out.to_str().ok_or("utf-8 temp path")?,
        ])
        .env("NO_COLOR", "1")
        .env("SIPNAB_LOG", "info")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .tied_to_test()
        .spawn()?;
    let drain = |pipe: Box<dyn std::io::Read + Send>| {
        let text = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let into = std::sync::Arc::clone(&text);
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                let mut all = into.lock().map_err(|e| e.to_string())?;
                all.push_str(&line);
                all.push('\n');
            }
            Ok::<(), String>(())
        });
        (text, reader)
    };
    let (stdout, out_reader) = drain(Box::new(child.stdout.take().ok_or("stdout piped")?));
    let (stderr, err_reader) = drain(Box::new(child.stderr.take().ok_or("stderr piped")?));

    let bind = wait_for_own_udp_listener(&mut child, &|| {
        stderr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    })?;
    let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
    for (sip, src, dst) in live_hep_call(call_id) {
        let hep = build_hep_v3(
            &live_hep_endpoint(src, dst),
            Utc::now(),
            HepProtocol::Sip,
            0,
            None,
            sip.as_bytes(),
        );
        sock.send_to(&hep, &bind)?;
    }

    let container_written = || {
        std::fs::read_to_string(out)
            .ok()
            .is_some_and(|t| serde_json::from_str::<serde_json::Value>(&t).is_ok())
    };
    let by = std::time::Instant::now() + std::time::Duration::from_secs(30);
    if wait_for_container {
        loop {
            assert!(
                child.try_wait()?.is_none(),
                "sipnab exited before writing the container:\n{}",
                stderr.lock().map_err(|e| e.to_string())?
            );
            if container_written() {
                break;
            }
            assert!(
                std::time::Instant::now() < by,
                "no container for the completed call within 30 s of a LIVE run \
                 (it is only written at the end of the run):\nstdout:\n{}\nstderr:\n{}",
                stdout.lock().map_err(|e| e.to_string())?,
                stderr.lock().map_err(|e| e.to_string())?
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            child.try_wait()?.is_none(),
            "the container must be written by a running process"
        );
    } else {
        while stdout.lock().map_err(|e| e.to_string())?.lines().count() < 7 {
            assert!(
                child.try_wait()?.is_none(),
                "sipnab exited before reading the call:\n{}",
                stderr.lock().map_err(|e| e.to_string())?
            );
            assert!(
                std::time::Instant::now() < by,
                "the call was never read, so the stop below would prove \
                 nothing:\nstdout:\n{}\nstderr:\n{}",
                stdout.lock().map_err(|e| e.to_string())?,
                stderr.lock().map_err(|e| e.to_string())?
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    let status = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()?;
    assert!(status.success(), "kill -TERM failed");
    let exit_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let exit = loop {
        if let Some(exit) = child.try_wait()? {
            break exit;
        }
        if std::time::Instant::now() >= exit_by {
            let _ = child.kill();
            return Err("sipnab did not exit within 30 s of SIGTERM".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    out_reader.join().map_err(|_| "reader thread panicked")??;
    err_reader.join().map_err(|_| "reader thread panicked")??;
    let stderr = std::mem::take(&mut *stderr.lock().map_err(|e| e.to_string())?);
    Ok((exit, stderr))
}

/// STOP-AUDIT-1: a live `--export-vcon <CALL-ID> --vcon-out <FILE>` writes the
/// call's container when the call ends, while the capture is still running.
///
/// Measured 2026-09-26 on a live HEP run: the file appeared only when SIGTERM
/// stopped the run, the one end-of-run write that did so. The container must
/// now appear while the process runs, and the stop must leave it as written.
#[cfg(all(feature = "hep", feature = "vcon", target_os = "linux"))]
#[test]
fn a_live_single_vcon_export_writes_when_the_call_ends() -> Result<(), TestError> {
    const CALL: &str = "live-single-ended@10.1.0.1";
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("one.json");
    let (exit, stderr) = run_live_single_vcon_export(CALL, &out, true)?;
    assert!(exit.success(), "the run failed ({exit}):\n{stderr}");
    let text = std::fs::read_to_string(&out)?;
    let json: serde_json::Value = serde_json::from_str(&text)?;
    assert!(json["uuid"].is_string(), "not a vCon: {json}");
    assert!(json["parties"].is_array(), "not a vCon: {json}");
    assert!(
        text.contains(CALL),
        "the container is for another call: {text}"
    );
    Ok(())
}

/// STOP-AUDIT-1: a live `--export-vcon` stopped by a signal before its call
/// settled writes nothing, and the stop is not an error.
///
/// "If sipnab is stopped, no residual data should be kept": the single-call
/// export used to create its `--vcon-out` file at the stop.
#[cfg(all(feature = "hep", feature = "vcon", target_os = "linux"))]
#[test]
fn a_stopped_live_single_vcon_export_writes_nothing() -> Result<(), TestError> {
    const CALL: &str = "live-single-stopped@10.1.0.1";
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("one.json");
    let (exit, stderr) = run_live_single_vcon_export(CALL, &out, false)?;
    assert!(
        exit.success(),
        "a stop that writes nothing is what was asked for, not a failure ({exit}):\n{stderr}"
    );
    assert!(
        !out.exists(),
        "a stopped live run wrote the call's container on its way out; a stop \
         must leave no residual data:\n{stderr}"
    );
    Ok(())
}

/// PCAPX-DEC D4: a live `--pcap-export-mode decrypted` run stopped by a signal
/// writes none of the frames its reorder buffer held, and says how many it
/// discarded. Stop means stop (Norm, 2026-09-24): nothing held is drained on
/// the way out. The call's seven messages arrive well inside the buffer's
/// five-second window, so every one of them is still held at the stop.
#[cfg(all(feature = "hep", feature = "tls", target_os = "linux"))]
#[test]
fn a_stopped_live_decrypted_export_writes_nothing_it_held() -> Result<(), TestError> {
    use chrono::Utc;
    use sipnab::capture::hep::{HepProtocol, build_hep_v3};
    use std::io::BufRead;
    const CALL: &str = "live-decrypted-stopped@10.1.0.1";

    let dir = tempfile::tempdir()?;
    let out = dir.path().join("held.pcapng");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "--hep-listen",
            "127.0.0.1:0",
            "--hep-parse",
            "--pcapng",
            "-O",
            out.to_str().ok_or("utf-8 temp path")?,
            "--pcap-export-mode",
            "decrypted",
        ])
        .env("NO_COLOR", "1")
        .env("SIPNAB_LOG", "info")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .tied_to_test()
        .spawn()?;
    let drain = |pipe: Box<dyn std::io::Read + Send>| {
        let text = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let into = std::sync::Arc::clone(&text);
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                let mut all = into.lock().map_err(|e| e.to_string())?;
                all.push_str(&line);
                all.push('\n');
            }
            Ok::<(), String>(())
        });
        (text, reader)
    };
    let (stdout, out_reader) = drain(Box::new(child.stdout.take().ok_or("stdout piped")?));
    let (stderr, err_reader) = drain(Box::new(child.stderr.take().ok_or("stderr piped")?));
    let bind = wait_for_own_udp_listener(&mut child, &|| {
        stderr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    })?;
    let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let call = live_hep_call(CALL);
    for (sip, src, dst) in &call {
        let hep = build_hep_v3(
            &live_hep_endpoint(*src, *dst),
            Utc::now(),
            HepProtocol::Sip,
            0,
            None,
            sip.as_bytes(),
        );
        sock.send_to(&hep, &bind)?;
    }
    let by = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while stdout.lock().map_err(|e| e.to_string())?.lines().count() < call.len() {
        assert!(
            child.try_wait()?.is_none(),
            "sipnab exited before reading the call:\n{}",
            stderr.lock().map_err(|e| e.to_string())?
        );
        assert!(
            std::time::Instant::now() < by,
            "the call was never read, so the stop below would prove nothing:\n{}",
            stderr.lock().map_err(|e| e.to_string())?
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let status = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()?;
    assert!(status.success(), "kill -TERM failed");
    let exit_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let exit = loop {
        if let Some(exit) = child.try_wait()? {
            break exit;
        }
        if std::time::Instant::now() >= exit_by {
            let _ = child.kill();
            return Err("sipnab did not exit within 30 s of SIGTERM".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    out_reader.join().map_err(|_| "reader thread panicked")??;
    err_reader.join().map_err(|_| "reader thread panicked")??;
    let stderr = std::mem::take(&mut *stderr.lock().map_err(|e| e.to_string())?);
    assert!(exit.success(), "a stop is not an error ({exit}):\n{stderr}");

    let frames = match std::fs::read(&out) {
        Err(_) => 0,
        Ok(raw) => {
            let mut reader = pcap_file::pcapng::PcapNgReader::new(&raw[..])?;
            let mut n = 0;
            while let Some(block) = reader.next_block() {
                if matches!(block?.0, pcap_file::pcapng::Block::EnhancedPacket(_)) {
                    n += 1;
                }
            }
            n
        }
    };
    assert_eq!(frames, 0, "a stopped run wrote frames it held:\n{stderr}");
    let discarded = format!("{} discarded at stop", call.len());
    assert!(
        stderr.contains(&discarded),
        "expected {discarded:?}:\n{stderr}"
    );
    Ok(())
}

/// `--alert reg-flood:50/10s:5m` end to end: once the rule fires for a source,
/// a second flood from that source inside five minutes raises no alert, and
/// one after the five minutes does.
///
/// The rule string, the detector and the alert engine are all the real ones,
/// driven by a capture. `--reg-flood-threshold 1` makes every refused
/// registration after the first in a second one detector finding, so a burst
/// of 60 is 59 findings: past the rule's 50-in-10-seconds, once. Three bursts,
/// at 0 s, 60 s and 400 s of capture time. The first fires, the second is
/// inside the cooldown and the third is past it, so the answer is exactly two
/// alerts. Without the rule the engine's default (one finding, 60 s cooldown)
/// fires on every burst, and a broken cooldown fires on every finding past the
/// fiftieth, so both regressions change the count.
#[test]
fn reg_flood_rule_cooldown_suppresses_repeat_alert() -> Result<(), TestError> {
    const SBC: [u8; 4] = [10, 1, 0, 1];
    const REGISTRAR: [u8; 4] = [10, 2, 0, 1];
    let register = |i: usize| {
        format!(
            "REGISTER sip:10.2.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.1.0.1:5060;branch=z9hG4bKcool{i}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@10.1.0.1>;tag=c{i}\r\n\
             To: <sip:alice@10.2.0.1>\r\n\
             Call-ID: cool-{i}@10.1.0.1\r\n\
             CSeq: 1 REGISTER\r\n\
             Authorization: Digest username=\"alice\", realm=\"10.2.0.1\", nonce=\"n\", \
             uri=\"sip:10.2.0.1\", response=\"0\"\r\n\
             Content-Length: 0\r\n\r\n"
        )
    };
    let refusal = |i: usize| {
        format!(
            "SIP/2.0 401 Unauthorized\r\n\
             Via: SIP/2.0/UDP 10.1.0.1:5060;branch=z9hG4bKcool{i}\r\n\
             From: <sip:alice@10.1.0.1>;tag=c{i}\r\n\
             To: <sip:alice@10.2.0.1>;tag=t{i}\r\n\
             Call-ID: cool-{i}@10.1.0.1\r\n\
             CSeq: 1 REGISTER\r\n\
             Content-Length: 0\r\n\r\n"
        )
    };
    let mut frames: Vec<(Vec<u8>, u64)> = Vec::new();
    for (burst, start_secs) in [0u64, 60, 400].into_iter().enumerate() {
        for n in 0..60u64 {
            let i = burst * 60 + n as usize;
            let at = start_secs * 1_000_000 + n * 10_000;
            frames.push((
                pcap_build::udp_frame(SBC, REGISTRAR, 5060, 5060, register(i).as_bytes()),
                at,
            ));
            frames.push((
                pcap_build::udp_frame(REGISTRAR, SBC, 5060, 5060, refusal(i).as_bytes()),
                at + 5_000,
            ));
        }
    }
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("reg-flood-cooldown.pcap");
    pcap_build::write_pcap_at(&pcap, &frames, 1)?;

    let (_, stderr, code) = run_support::run(
        &[
            "--no-config",
            "-N",
            "-I",
            pcap.to_str().ok_or("utf-8 path")?,
            "--reg-flood",
            "--reg-flood-threshold",
            "1",
            "--alert",
            "reg-flood:50/10s:5m",
        ],
        Some("warn"),
    )?;
    assert_eq!(code, Some(0), "the run failed:\n{stderr}");
    let alerts: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("[ALERT] reg_flood src=10.1.0.1"))
        .collect();
    assert_eq!(
        alerts.len(),
        2,
        "the flood at 0 s alerts, the one at 60 s is inside the 5 m cooldown, \
         the one at 400 s is past it:\n{}",
        alerts.join("\n")
    );
    Ok(())
}

/// `--reg-flood --fail2ban` arms a producer of jail lines, so the startup
/// warning that this run "will emit nothing" must stay quiet -- and with no
/// producer armed it must print. The warning looked at the scanner detector
/// alone, so `sipnab -d eth0 --reg-flood --fail2ban -N` announced an empty
/// jail log and then wrote `reg_flood src=` lines into it.
///
/// Through the real binary: the predicate is unit-tested beside the warning,
/// and this pins that the run consults it with the flood detector it
/// actually built rather than with the flag alone.
#[test]
fn the_empty_jail_log_warning_is_silent_when_reg_flood_is_armed() -> Result<(), TestError> {
    const SILENCE_WARNING: &str = "An empty jail log means";

    let (_, stderr, code) = run_support::run(
        &["-N", "-I", FIXTURE, "--reg-flood", "--fail2ban"],
        Some("warn"),
    )?;
    assert_eq!(code, Some(0), "the --reg-flood run failed:\n{stderr}");
    assert!(
        !stderr.contains(SILENCE_WARNING),
        "--reg-flood writes jail lines, so the run must not announce that it \
         will emit nothing:\n{stderr}"
    );

    // Control: with no producer armed, the warning is the one thing the run
    // can say about the empty log it is about to leave behind.
    let (_, stderr, code) = run_support::run(&["-N", "-I", FIXTURE, "--fail2ban"], Some("warn"))?;
    assert_eq!(code, Some(0), "the unarmed run failed:\n{stderr}");
    assert!(
        stderr.contains(SILENCE_WARNING),
        "control: nothing armed must still warn of the coming silence:\n{stderr}"
    );
    Ok(())
}

/// A capture truncated by a full disk must not report success.
///
/// `src/capture/writer.rs` has unit tests proving the writer surfaces ENOSPC,
/// and `run_loop` logged it — but the process still exited 0, so
/// `sipnab -O out.pcap && next-step` ran the next step on partial data. The
/// coverage stopped at the writer boundary; this asserts the property a script
/// actually depends on.
///
/// /dev/full fails every write, which is how the writer's own ENOSPC tests
/// simulate a full disk. The capture must be large enough to spill the
/// BufWriter, or nothing reaches the device and there is no error to find.
///
/// Linux-gated, not `cfg(unix)`: /dev/full is a Linux device and macOS is also
/// unix, so the looser gate ran this on a runner with no such file. That is
/// the same `target_os = "linux"` the writer's own ENOSPC module uses.
#[cfg(target_os = "linux")]
#[test]
fn output_write_failure_exits_nonzero() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let big = dir.path().join("big.pcap");
    let frames: Vec<Vec<u8>> = (0..600)
        .flat_map(|i| {
            pcap_build::sip_call_frames(&format!("wf-{i}@t"), &format!("{i:06x}"), "a", "b")
        })
        .collect();
    pcap_build::write_pcap(&big, &frames)?;

    let (_out, err, code) = run_support::run(
        &[
            "-N",
            "-I",
            big.to_str().ok_or("big is not UTF-8")?,
            "-O",
            "/dev/full",
            "--pcapng",
            "--no-cli-print",
        ],
        Some("error"),
    )?;
    assert_ne!(
        code,
        Some(0),
        "a capture whose output could not be written must not exit 0 — \
         stderr was:\n{err}"
    );
    assert!(
        err.to_lowercase().contains("write"),
        "the failure must say what went wrong:\n{err}"
    );

    // And the same run against a writable path must still succeed, so the
    // gate cannot be satisfied by failing everything.
    let good = dir.path().join("good.pcapng");
    let (_o2, e2, code2) = run_support::run(
        &[
            "-N",
            "-I",
            big.to_str().ok_or("big is not UTF-8")?,
            "-O",
            good.to_str().ok_or("good is not UTF-8")?,
            "--pcapng",
            "--no-cli-print",
        ],
        Some("error"),
    )?;
    assert_eq!(code2, Some(0), "a writable output must still exit 0:\n{e2}");
    assert!(
        std::fs::metadata(&good)?.len() > 0,
        "the control run must actually produce a file"
    );
    Ok(())
}

/// Emitted output that could not be written must fail — unless the reader
/// simply went away.
///
/// `BatchSink` swallowed every write error alike. That was right for a
/// downstream `| head`, which must never fail the capture, and wrong for a
/// full disk: `sipnab --json > out.ndjson` wrote a truncated file and exited 0.
/// The two are indistinguishable to `write_all` and opposite in meaning.
///
/// All three cases are asserted together on purpose. Surfacing ENOSPC is easy
/// to do in a way that also breaks the pipe case — the first version of this
/// fix boxed the error with `io::Error::other`, which resets the kind, and
/// `| head` started exiting 1.
///
/// Linux-gated for /dev/full, as above.
#[cfg(target_os = "linux")]
#[test]
fn json_output_distinguishes_a_full_disk_from_a_closed_pipe() -> Result<(), TestError> {
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("cap.pcap");
    let frames: Vec<Vec<u8>> = (0..400)
        .flat_map(|i| {
            pcap_build::sip_call_frames(&format!("js-{i}@t"), &format!("{i:06x}"), "a", "b")
        })
        .collect();
    pcap_build::write_pcap(&cap, &frames)?;
    let input = cap.to_str().ok_or("utf-8 path")?;

    // 1. A writable destination succeeds and actually emits.
    let good = dir.path().join("out.ndjson");
    let status = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-I", input, "--json"])
        .stdout(std::fs::File::create(&good)?)
        .stderr(Stdio::null())
        .status()?;
    assert!(status.success(), "writable output must exit 0");
    assert!(
        std::fs::metadata(&good)?.len() > 0,
        "the control must actually emit NDJSON, or the other two prove nothing"
    );

    // 2. A full disk is data loss and must fail.
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full")?;
    let status = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-I", input, "--json"])
        .stdout(full)
        .stderr(Stdio::null())
        .status()?;
    assert!(
        !status.success(),
        "--json to a full disk must not report success"
    );

    // 3. A closed pipe is the reader's choice and must NOT fail.
    let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-I", input, "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .tied_to_test()
        .spawn()?;
    // Drop the read end immediately: the next write gets EPIPE.
    drop(child.stdout.take());
    let status = child.wait()?;
    assert!(
        status.success() || status.code().is_none(),
        "a closed downstream pipe must not fail the capture (got {status:?}) — \
         this is the case a naive ENOSPC fix breaks"
    );
    Ok(())
}

/// `--report` must fail cleanly on an unwritable stdout, not panic — and a
/// closed pipe must still be fine.
///
/// It used `print!`, which panics if stdout cannot be written, so
/// `sipnab --report > /full/disk` died with exit 101 and a Rust backtrace
/// while `-O` and `--json` reported the identical condition as a clean error.
#[cfg(target_os = "linux")]
#[test]
fn report_output_fails_cleanly_and_tolerates_a_closed_pipe() -> Result<(), TestError> {
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("cap.pcap");
    let frames: Vec<Vec<u8>> = (0..400)
        .flat_map(|i| {
            pcap_build::sip_call_frames(&format!("rp-{i}@t"), &format!("{i:06x}"), "a", "b")
        })
        .collect();
    pcap_build::write_pcap(&cap, &frames)?;
    let input = cap.to_str().ok_or("utf-8 path")?;

    // Full disk: a clean non-zero, and specifically NOT a panic (101).
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full")?;
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-I", input, "--report"])
        .stdout(full)
        .stderr(Stdio::piped())
        .output()?;
    assert!(
        !out.status.success(),
        "--report to a full disk must not exit 0"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.contains("panicked"),
        "must fail cleanly rather than panic:\n{err}"
    );
    assert_ne!(
        out.status.code(),
        Some(101),
        "101 is the panic exit; the failure should be reported, not unwound"
    );

    // Closed pipe: still success.
    let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-I", input, "--report"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .tied_to_test()
        .spawn()?;
    drop(child.stdout.take());
    let status = child.wait()?;
    assert!(
        status.success() || status.code().is_none(),
        "a closed pipe must not fail --report (got {status:?})"
    );
    Ok(())
}

/// A report that could not be produced must exit non-zero on the `--cores`
/// path too.
///
/// `generate_reports` returns false for exactly this, and its doc says the
/// caller exits non-zero so "scripts must be able to trust the exit code" —
/// but the two multi-core callers discarded the value, so an unknown
/// `--call-report` id exited 0 there and 1 everywhere else.
#[test]
fn unknown_call_report_fails_on_the_multicore_path() -> Result<(), TestError> {
    let (_out, err, code) = run_support::run(
        &[
            "-N",
            "-I",
            FIXTURE,
            "--cores",
            "4",
            "--call-report",
            "definitely-not-a-call-id",
        ],
        Some("error"),
    )?;
    assert_ne!(
        code,
        Some(0),
        "an unknown --call-report id must fail on --cores too:\n{err}"
    );
    Ok(())
}

// ── --dialog-track (docs/design/dialog-tracking-modes.md) ──────────────────

/// The sipp corpus reuses one Call-ID across many transactions, so the two
/// modes must disagree about how many units exist.
///
/// This disagreement is the only proof the flag is wired to anything. The
/// version removed in 0.5.52 was declared and never read, so `call-id`,
/// `branch` and an invented value all produced byte-identical output — and its
/// only "coverage" was a test asserting its default was None, which passed
/// precisely because it did nothing.
#[test]
fn dialog_track_branch_splits_what_call_id_merges() -> Result<(), TestError> {
    let fx = "tests/pcap-samples/sipp-branch-scenario.pcapng";
    let count = |mode: &str| -> Result<_, TestError> {
        Ok(run(&[
            "-N",
            "-I",
            fx,
            "--dialog-track",
            mode,
            "--report",
            "--no-cli-print",
        ])?
        .lines()
        .filter(|l| l.split_whitespace().next().is_some_and(|w| w.contains('@')))
        .count())
    };
    let by_call_id = count("call-id")?;
    let by_branch = count("branch")?;
    assert!(
        by_call_id > 0 && by_branch > 0,
        "both modes must track something"
    );
    assert!(
        by_branch > by_call_id,
        "branch must split what call-id merges ({by_branch} vs {by_call_id})"
    );
    Ok(())
}

/// `call-id` is the default, so passing it explicitly must change nothing.
#[test]
fn dialog_track_call_id_is_the_default() -> Result<(), TestError> {
    let fx = "tests/pcap-samples/sipp-branch-scenario.pcapng";
    let explicit = run(&[
        "-N",
        "-I",
        fx,
        "--dialog-track",
        "call-id",
        "--report",
        "--no-cli-print",
    ])?;
    let default = run(&["-N", "-I", fx, "--report", "--no-cli-print"])?;
    assert_eq!(
        explicit, default,
        "--dialog-track call-id must be the default"
    );
    Ok(())
}

/// One ordinary call is one dialog but SEVERAL transactions.
///
/// RFC 3261 gives the ACK to a 2xx a new branch (§17.1.1.3) and the BYE
/// another, so `branch` reports more units for a single call. Asserted here
/// rather than left to be discovered as an apparent miscount.
#[test]
fn dialog_track_branch_splits_a_single_call_into_transactions() -> Result<(), TestError> {
    let count = |args: &[&str]| -> Result<_, TestError> {
        Ok(run(args)?
            .lines()
            .filter(|l| l.split_whitespace().next().is_some_and(|w| w.contains('@')))
            .count())
    };
    let as_dialog = count(&["-N", "-I", FIXTURE, "--report", "--no-cli-print"])?;
    let as_txns = count(&[
        "-N",
        "-I",
        FIXTURE,
        "--dialog-track",
        "branch",
        "--report",
        "--no-cli-print",
    ])?;
    assert_eq!(as_dialog, 1, "the fixture is one dialog");
    assert!(
        as_txns > as_dialog,
        "one call is several transactions ({as_txns} vs {as_dialog})"
    );
    Ok(())
}

/// An unknown method is rejected at startup.
///
/// The removed flag accepted `--dialog-track telepathy` and exited 0, so a
/// typo silently selected the default.
#[test]
fn dialog_track_rejects_an_unknown_method() -> Result<(), TestError> {
    let (_out, err, code) = run_support::run(
        &[
            "-N",
            "-I",
            FIXTURE,
            "--dialog-track",
            "telepathy",
            "--no-cli-print",
        ],
        Some("error"),
    )?;
    assert_ne!(code, Some(0), "an unknown method must fail");
    assert!(
        err.contains("telepathy") || err.to_lowercase().contains("dialog-track"),
        "the error must name the rejected value:\n{err}"
    );
    Ok(())
}

/// The `--cores` path builds its own per-worker stores, so the flag has to be
/// carried through the parallel config — a separate code path that would
/// otherwise ignore it silently.
#[test]
fn dialog_track_applies_on_the_multicore_path() -> Result<(), TestError> {
    let fx = "tests/pcap-samples/sipp-branch-scenario.pcapng";
    let count = |args: &[&str]| -> Result<_, TestError> {
        Ok(run(args)?
            .lines()
            .filter(|l| l.split_whitespace().next().is_some_and(|w| w.contains('@')))
            .count())
    };
    let single = count(&[
        "-N",
        "-I",
        fx,
        "--dialog-track",
        "branch",
        "--report",
        "--no-cli-print",
    ])?;
    let parallel = count(&[
        "-N",
        "-I",
        fx,
        "--cores",
        "4",
        "--dialog-track",
        "branch",
        "--report",
        "--no-cli-print",
    ])?;
    assert_eq!(
        single, parallel,
        "--cores must group identically to single-core ({parallel} vs {single})"
    );
    Ok(())
}

/// A Call-ID still resolves in branch mode, where it names several units.
///
/// `--call-report`, the REST API, the MCP tools and the TUI all look a dialog
/// up by Call-ID; branch mode must not break that.
#[test]
fn call_report_resolves_by_call_id_in_branch_mode() -> Result<(), TestError> {
    let (_out, err, code) = run_support::run(
        &[
            "-N",
            "-I",
            FIXTURE,
            "--dialog-track",
            "branch",
            "--call-report",
            FIXTURE_CALL_ID,
            "--no-cli-print",
        ],
        Some("error"),
    )?;
    assert_eq!(
        code,
        Some(0),
        "a Call-ID must still resolve under branch tracking:\n{err}"
    );
    Ok(())
}

/// A startup failure after the capture thread is spawned exits cleanly.
///
/// `bootstrap::launch` starts the capture thread before the readiness
/// hand-shake, the chroot and the privilege drop, and every failure from there
/// on used to call `std::process::exit` directly — which joins nothing, so the
/// capture thread was abandoned mid-read while still holding its source. That
/// is invisible to an ordinary test run: the exit code and the message are the
/// same either way, and the process dies before anything can observe the
/// difference.
///
/// It is NOT invisible under ThreadSanitizer, which reports the abandoned
/// thread as a thread leak — and this suite is one of the five the sanitizer
/// job runs. So this test is the guard: ordinarily it asserts the contract
/// below, and under `sanitizers.yml` it additionally forces the leak to
/// reappear if `capture::stop_and_join` is ever dropped from these paths.
/// `-I <missing>` is the everyday version (a mistyped filename), which is why
/// it earns a test rather than being left to the exotic ones.
#[test]
fn startup_failures_after_the_capture_thread_starts_exit_cleanly() -> Result<(), TestError> {
    // A missing file is now rejected during planning, BEFORE any thread is
    // spawned — `-I` resolves directories and globs into a file list, and that
    // resolution validates what it is handed. Still exit 1, and the message is
    // more direct than the old "failed to open" from inside the reader.
    //
    // Note what this costs: this probe no longer reaches the post-hand-shake
    // path, so the thread-leak contract described above now rests ENTIRELY on
    // the chroot case below. Do not delete that one as redundant — it is the
    // only remaining probe that gets past the hand-shake.
    let (_out, err, code) = run_support::run(&["-N", "-I", "/nonexistent.pcap"], Some("error"))?;
    assert_eq!(
        code,
        Some(1),
        "a missing capture file must exit 1, not {code:?}:\n{err}"
    );
    assert!(
        err.contains("does not exist"),
        "the failure must name the missing path:\n{err}"
    );

    // Post-hand-shake failure: the file opens, the capture thread is running,
    // and a later startup step fails.
    let (_out, err, code) = run_support::run(
        &["-N", "-I", FIXTURE, "--chroot", "/nonexistent-dir"],
        Some("error"),
    )?;
    assert_eq!(
        code,
        Some(1),
        "an unusable --chroot must exit 1, not {code:?}:\n{err}"
    );
    assert!(
        err.contains("Failed to chroot"),
        "the failure must name chroot as the cause:\n{err}"
    );
    Ok(())
}

/// `--token-scope metrics` mints a token the verifier treats as scrape-only,
/// and `--token-scope full` (the default) mints one that is not.
///
/// The library tests prove the verifier honors the claim and the API tests
/// prove the routes demand it; this covers the wiring in between — the CLI flag
/// reaching `auth::mint`. A flag that never reached it would mint `full` tokens
/// while the operator believed they were scoping them, which is the failure
/// worth catching: it is silent, and it fails open.
#[test]
fn token_scope_flag_mints_a_scope_the_verifier_honors() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("api.key");
    let key = b"scope-flag-signing-key-0123456789";
    secret_file::write(&key_path, key)?;

    let mint = |scope: &str| -> Result<_, TestError> {
        Ok(run(&[
            "--mint-token",
            "--token-scope",
            scope,
            "--api-signing-key-file",
            key_path.to_str().ok_or("utf-8 key path")?,
            "--token-id",
            "scope-flag",
            // A fleet-report token needs its lifetime given; the others
            // take the same one.
            "--api-token-ttl",
            "3600",
        ])?
        .trim()
        .to_string())
    };

    let verifier = TokenVerifier::new(VerifierConfig {
        signing_keys: vec![key.to_vec()],
        static_keys: vec![],
        revoked_file: None,
        audience: sipnab::auth::AUDIENCE_API.to_string(),
    });
    let now = chrono::Utc::now().timestamp();

    let scoped = mint("metrics")?;
    assert!(
        verifier.verify(&scoped, now, sipnab::auth::SCOPE_METRICS),
        "--token-scope metrics must mint a token accepted for metrics"
    );
    assert!(
        !verifier.verify(&scoped, now, sipnab::auth::SCOPE_FULL),
        "--token-scope metrics must NOT mint a token accepted for full access — \
         the flag would otherwise be decorative"
    );

    let full = mint("full")?;
    assert!(
        verifier.verify(&full, now, sipnab::auth::SCOPE_FULL),
        "--token-scope full must mint a full-access token"
    );
    assert!(
        !verifier.verify(&full, now, sipnab::auth::SCOPE_ACTIONS),
        "a full token must NOT be accepted for actions: reading must not imply \
         changing another system"
    );

    let actions = mint("actions")?;
    assert!(
        verifier.verify(&actions, now, sipnab::auth::SCOPE_ACTIONS),
        "--token-scope actions must mint a token accepted for actions"
    );
    assert!(
        verifier.verify(&actions, now, sipnab::auth::SCOPE_FULL),
        "and one that reads everything a full token can"
    );

    let audio = mint("audio")?;
    assert!(
        verifier.verify(&audio, now, sipnab::auth::SCOPE_AUDIO),
        "--token-scope audio must mint a token accepted for call audio"
    );
    assert!(
        !verifier.verify(&audio, now, sipnab::auth::SCOPE_FULL),
        "and one that reads nothing else"
    );
    for other in [&full, &actions] {
        assert!(
            !verifier.verify(other, now, sipnab::auth::SCOPE_AUDIO),
            "no other scope reaches call audio"
        );
    }

    let inventory = mint("inventory")?;
    assert!(
        verifier.verify(&inventory, now, sipnab::auth::SCOPE_INVENTORY),
        "--token-scope inventory must mint a token accepted for the inventory"
    );
    assert!(
        !verifier.verify(&inventory, now, sipnab::auth::SCOPE_FULL),
        "and one that reads nothing else"
    );
    assert!(
        verifier.verify(&full, now, sipnab::auth::SCOPE_INVENTORY),
        "a full token reads the inventory too"
    );

    // A fleet center's tokens have an audience of their own: the center
    // takes a fleet-report token, and an instance's REST API does not.
    let center = TokenVerifier::new(VerifierConfig {
        signing_keys: vec![key.to_vec()],
        static_keys: vec![],
        revoked_file: None,
        audience: sipnab::auth::AUDIENCE_FLEET.to_string(),
    });
    let report = mint("fleet-report")?;
    assert!(
        center.verify(&report, now, sipnab::auth::SCOPE_FLEET_REPORT),
        "--token-scope fleet-report must mint a token a fleet center's ingest accepts"
    );
    assert!(
        !verifier.verify(&report, now, sipnab::auth::SCOPE_FLEET_REPORT),
        "an instance's REST API must refuse a fleet center's token, the same key or not"
    );
    for other in [
        sipnab::auth::SCOPE_FULL,
        sipnab::auth::SCOPE_INVENTORY,
        sipnab::auth::SCOPE_METRICS,
    ] {
        assert!(
            !center.verify(&report, now, other),
            "a fleet-report token reads nothing, {other} included"
        );
    }
    for other in [&full, &actions, &inventory] {
        assert!(
            !verifier.verify(other, now, sipnab::auth::SCOPE_FLEET_REPORT),
            "no other scope reaches the ingest"
        );
    }
    Ok(())
}

/// `--token-audience fleet` mints a fleet center's reader: the center takes
/// it for the inventory, and an instance's REST API with the same key does
/// not. Without the flag the token is the instance's.
#[test]
fn token_audience_fleet_mints_a_reader_only_a_fleet_center_takes() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("center.key");
    let key = b"audience-flag-signing-key-0123456789";
    secret_file::write(&key_path, key)?;
    let key_file = key_path.to_str().ok_or("utf-8 key path")?;
    let mint = |more: &[&str]| -> Result<String, TestError> {
        let base = [
            "--mint-token",
            "--token-scope",
            "inventory",
            "--api-signing-key-file",
            key_file,
        ];
        Ok(run(&[&base[..], more].concat())?.trim().to_string())
    };
    let verifier = |audience: &str| {
        TokenVerifier::new(VerifierConfig {
            signing_keys: vec![key.to_vec()],
            static_keys: vec![],
            revoked_file: None,
            audience: audience.to_string(),
        })
    };
    let center = verifier(sipnab::auth::AUDIENCE_FLEET);
    let instance = verifier(sipnab::auth::AUDIENCE_API);
    let now = chrono::Utc::now().timestamp();
    let scope = sipnab::auth::SCOPE_INVENTORY;

    let fleet = mint(&["--token-audience", "fleet"])?;
    assert!(
        center.verify(&fleet, now, scope),
        "--token-audience fleet must mint a reader a fleet center takes"
    );
    assert!(
        !instance.verify(&fleet, now, scope),
        "an instance must refuse a fleet center's reader"
    );
    let plain = mint(&[])?;
    assert!(
        instance.verify(&plain, now, scope),
        "without the flag the token is the instance's"
    );
    assert!(
        !center.verify(&plain, now, scope),
        "and not of the audience fleet"
    );
    Ok(())
}

/// `--token-members` puts the patterns in the token a fleet center reads: it
/// reaches the members they match and no other. A token it would not bound,
/// and a pattern no member id matches, are refused at mint time.
#[test]
fn token_members_bounds_a_fleet_centers_reader_to_the_matching_members() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("center.key");
    let key = b"members-flag-signing-key-0123456789";
    secret_file::write(&key_path, key)?;
    let mint = |more: &[&str]| -> Result<std::process::Output, TestError> {
        Ok(std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args([
                "--mint-token",
                "--token-scope",
                "inventory",
                "--api-signing-key-file",
            ])
            .arg(&key_path)
            .args(more)
            .output()?)
    };
    let center = TokenVerifier::new(VerifierConfig {
        signing_keys: vec![key.to_vec()],
        static_keys: vec![],
        revoked_file: None,
        audience: sipnab::auth::AUDIENCE_FLEET.to_string(),
    });
    let now = chrono::Utc::now().timestamp();
    let reach = |out: std::process::Output| -> Result<_, TestError> {
        assert!(
            out.status.success(),
            "the mint succeeds: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let token = String::from_utf8(out.stdout)?;
        let accepted = center
            .verify_claims(token.trim(), now)
            .ok_or("a center accepts the token")?;
        Ok(accepted.members)
    };

    let fleet = ["--token-audience", "fleet"];
    let scoped = reach(mint(
        &[&fleet[..], &["--token-members", "edge-*,west-?"]].concat(),
    )?)?;
    for (member, reached) in [
        ("edge-a", true),
        ("west-1", true),
        ("west-10", false),
        ("core-a", false),
    ] {
        assert_eq!(
            scoped.admits(member),
            reached,
            "the patterns edge-* and west-? on {member}"
        );
    }
    assert!(
        reach(mint(&fleet)?)?.admits("core-a"),
        "without the flag the token reaches every member"
    );

    for (more, part) in [
        (
            vec!["--token-members", "edge-*"],
            "--token-members bounds a fleet center's reader",
        ),
        (
            [&fleet[..], &["--token-members", "edge/a"]].concat(),
            "--token-members: member pattern",
        ),
    ] {
        let out = mint(&more)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{more:?} is refused: {stderr}");
        assert!(stderr.contains(part), "{more:?} says why: {stderr}");
    }
    Ok(())
}

/// `--token-scope audio`, `--token-scope inventory`, `--token-scope
/// fleet-report` and `--token-scope fleet-drill` are refused for the MCP
/// surface at mint time.
///
/// MCP has no call audio routes, no inventory route, no fleet ingest and no
/// drill route, so the token could never authenticate anything there.
/// Failing at mint beats handing the operator a token that silently works
/// nowhere.
#[test]
fn rest_only_scopes_are_refused_for_the_mcp_surface() -> Result<(), TestError> {
    for scope in ["audio", "inventory", "fleet-report", "fleet-drill"] {
        rest_only_scope_is_refused_for_mcp(scope)?;
    }
    Ok(())
}

/// `--mint-token --token-scope <scope>` for the MCP surface fails, saying the
/// scope applies to the REST API only. The MCP surface has no call audio
/// routes, and it serves the inventory tool to a `read` token.
fn rest_only_scope_is_refused_for_mcp(scope: &str) -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("mcp.key");
    secret_file::write(&key_path, b"mcp-scope-signing-key-0123456789")?;
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([
            "--mint-token",
            "--token-scope",
            scope,
            "--mcp-signing-key-file",
        ])
        .arg(&key_path)
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{scope}: {stderr}");
    assert!(
        stderr.contains(&format!(
            "--token-scope {scope} applies to the REST API only"
        )),
        "{scope}: {stderr}"
    );
    Ok(())
}

/// `--json-dialogs` emits one JSON object per dialog, not per message.
///
/// The distinction is the point of the flag. `--json` is a per-message stream,
/// so a dialog-level filter like `state == 'Failed'` selects dialogs and then
/// emits every message of them — provisional responses included, which is what
/// made a bare `100 Trying` show up under a failure query. One line per call is
/// the shape an operator triaging failures actually wants.
#[test]
fn json_dialogs_emits_one_object_per_dialog() -> Result<(), TestError> {
    let out = run(&[
        "-N",
        "-I",
        "tests/pcap-samples/sip-488-codec-reject.pcapng",
        "--json-dialogs",
        "--no-cli-print",
        "--quiet",
    ])?;
    let lines: Vec<&str> = out.trim().lines().filter(|l| l.starts_with('{')).collect();
    assert!(
        !lines.is_empty(),
        "expected at least one dialog object, got:\n{out}"
    );
    let mut failed_with_a_code = 0;
    for line in &lines {
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("line is not JSON: {e}\n{line}"))?;
        assert!(v.get("call_id").is_some(), "every record names its dialog");
        assert!(v.get("state").is_some(), "every record carries its state");
        if v.get("state").and_then(serde_json::Value::as_str) == Some("Failed") {
            assert!(
                v.get("final_status_code").is_some(),
                "a failed dialog must say WHICH code failed it, or the reader is \
                 back to grepping the message stream: {line}"
            );
            failed_with_a_code += 1;
        }
    }
    assert!(
        failed_with_a_code > 0,
        "this capture contains a 488-rejected call; if none is Failed the \
         fixture or the state machine changed"
    );
    Ok(())
}

/// The post-capture JSON flags write nothing but JSON to stdout (#823).
///
/// Each used to arrive behind the default per-message text line, so
/// `sipnab -N -I x.pcap --json-dialogs | jq` failed on the first line unless
/// `--no-cli-print` was also typed. Both fixtures carry SIP, so a text line
/// would appear if the flag stopped implying `--no-cli-print`.
#[test]
fn post_capture_json_flags_write_only_json() -> Result<(), TestError> {
    const SIP: &str = "tests/pcap-samples/sip-488-codec-reject.pcapng";
    const SIP_AND_STUN: &str = "tests/fixtures/stun_sdp_mismatch.pcap";
    let cases = [
        (SIP, "--json-dialogs"),
        (SIP, "--json-analyze"),
        (SIP, "--yang-analyze"),
        (SIP_AND_STUN, "--json-stun"),
    ];
    for (input, flag) in cases {
        let out = run(&["-N", "-I", input, flag, "--quiet"])?;
        let mut values = 0;
        for value in serde_json::Deserializer::from_str(&out).into_iter::<serde_json::Value>() {
            value.map_err(|e| format!("{flag} wrote a non-JSON stdout ({e}):\n{out}"))?;
            values += 1;
        }
        assert!(values > 0, "{flag} on {input} wrote no JSON at all");
    }
    Ok(())
}

// Mints and inspects an MCP token, so it needs the surface that
// issues one. The file is gated on `api`, which does not imply `mcp`:
// under `native,tui,tls,hep,api` the mint refuses and the assertion
// reads that correct refusal as a wrong claim.
#[cfg(feature = "mcp")]
#[test]
fn token_scope_metrics_is_refused_for_the_mcp_surface() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("mcp.key");
    secret_file::write(&key_path, b"mcp-scope-signing-key-0123456789")?;

    let (_out, err, code) = run_support::run(
        &[
            "--mint-token",
            "--token-scope",
            "metrics",
            "--mcp-signing-key-file",
            key_path.to_str().ok_or("key_path is not UTF-8")?,
        ],
        Some("error"),
    )?;

    assert_ne!(code, Some(0), "minting must fail, got success:\n{err}");
    assert!(
        err.contains("/metrics"),
        "the error must say why — MCP has no metrics endpoint:\n{err}"
    );
    Ok(())
}

/// `--token-scope read` is refused for the REST API surface at mint time.
///
/// The REST API has no read-only scope — its routes are one trust domain
/// apart from `/metrics` — so a `read` API token would verify and then be
/// refused by every route. Failing at mint beats shipping a token that opens
/// nothing.
#[test]
fn token_scope_read_is_refused_for_the_api_surface() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("api.key");
    secret_file::write(&key_path, b"api-read-scope-signing-key-01234")?;

    let (_out, err, code) = run_support::run(
        &[
            "--mint-token",
            "--token-scope",
            "read",
            "--api-signing-key-file",
            key_path.to_str().ok_or("key_path is not UTF-8")?,
        ],
        Some("error"),
    )?;

    assert_ne!(code, Some(0), "minting must fail, got success:\n{err}");
    assert!(
        err.contains("MCP surface only"),
        "the error must say the scope belongs to MCP:\n{err}"
    );
    Ok(())
}

/// `--token-scope read` mints an MCP token whose claim survives verification
/// as `read` — the claim the MCP dispatch layer then enforces per tool.
///
/// Same wiring concern as the metrics case above: a flag that never reached
/// `auth::mint` would mint `full` tokens while the operator believed they
/// were confining a diagnostic agent, and that failure is silent and open.
// Mints and inspects an MCP token, so it needs the surface that
// issues one. The file is gated on `api`, which does not imply `mcp`:
// under `native,tui,tls,hep,api` the mint refuses and the assertion
// reads that correct refusal as a wrong claim.
#[cfg(feature = "mcp")]
#[test]
fn token_scope_read_mints_an_mcp_token_carrying_the_read_claim() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("mcp.key");
    let key = b"mcp-read-scope-signing-key-01234";
    secret_file::write(&key_path, key)?;

    let token = run(&[
        "--mint-token",
        "--token-scope",
        "read",
        "--mcp-signing-key-file",
        key_path.to_str().ok_or("key_path is not UTF-8")?,
        "--token-id",
        "read-scope-flag",
    ])?
    .trim()
    .to_string();

    let verifier = TokenVerifier::new(VerifierConfig {
        signing_keys: vec![key.to_vec()],
        static_keys: vec![],
        revoked_file: None,
        audience: sipnab::auth::AUDIENCE_MCP.to_string(),
    });
    let now = chrono::Utc::now().timestamp();

    assert_eq!(
        verifier.verify_claims(&token, now).map(|a| a.scope),
        Some(sipnab::auth::SCOPE_READ.to_string()),
        "--token-scope read must mint a token whose accepted claim is read"
    );
    assert!(
        !verifier.verify(&token, now, sipnab::auth::SCOPE_FULL),
        "a read token must NOT satisfy a full requirement — the flag would \
         otherwise be decorative"
    );
    Ok(())
}

/// `-I` silently beats `-d`, so sipnab must say so.
///
/// Both flags parse together and the file wins: sipnab reads it, never touches
/// the interface, and the output is byte-identical to a correct run. Someone
/// adapting a documented pcap command to watch live traffic adds `-d` and
/// leaves `-I` in place, and an agent then answers questions about a stale
/// capture with total confidence. For a diagnostic tool a confident wrong
/// answer is worse than a crash — nobody has reason to doubt it.
#[test]
fn passing_both_input_and_device_warns_that_the_file_wins() -> Result<(), TestError> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "-d",
            "eth0",
            "-I",
            "tests/fixtures/sip_call.pcap",
            "--no-cli-print",
        ])
        .output()?;

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--input") && stderr.contains("--device"),
        "expected a warning naming both flags, got:\n{stderr}"
    );
    assert!(
        stderr.contains("Drop -I"),
        "the warning must say how to fix it, not merely that it happened:\n{stderr}"
    );
    Ok(())
}

/// `--alert syslog` must enable syslog, not warn and do nothing.
///
/// This flag is declared "Alert channels (repeatable: syslog, json, exec)" and
/// every documented example passes a channel name, but it was fed to
/// `AlertRule::parse`, whose grammar is `<name>:<threshold>/<window>`. So the
/// documented invocation warned "Skipping invalid alert rule 'syslog'" and
/// enabled nothing — while `docs/examples.md` told the reader it was writing to
/// LOCAL0.
///
/// For a security path that is the worst shape of bug available: not a crash,
/// not a wrong answer, but an operator who believes alerting is on. Nothing
/// fires and nothing says so.
#[test]
fn alert_channel_names_are_accepted_not_parsed_as_rules() -> Result<(), TestError> {
    for channel in ["syslog", "json"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "-N",
                "-I",
                "tests/fixtures/sip_call.pcap",
                "--alert",
                channel,
                "--no-cli-print",
            ])
            .output()?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("Skipping invalid alert rule"),
            "--alert {channel} must be accepted as a channel; got:\n{stderr}"
        );
        assert!(
            !stderr.contains("Unknown alert channel"),
            "--alert {channel} is a documented channel and must not be rejected:\n{stderr}"
        );
    }
    Ok(())
}

/// An unrecognized channel says what the valid ones are.
///
/// Silently ignoring it would reproduce the original bug in a new place.
#[test]
fn an_unknown_alert_channel_names_the_valid_ones() -> Result<(), TestError> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "-I",
            "tests/fixtures/sip_call.pcap",
            "--alert",
            "definitely-not-a-channel",
            "--no-cli-print",
        ])
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Unknown alert channel") && stderr.contains("syslog"),
        "an unknown channel must be reported AND the valid ones listed:\n{stderr}"
    );
    Ok(())
}

/// The old rule grammar still parses, so anyone who found it in the source
/// keeps working. A value containing ':' is a rule; a bare word is a channel.
#[test]
fn alert_rule_syntax_still_parses() -> Result<(), TestError> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "-I",
            "tests/fixtures/sip_call.pcap",
            "--alert",
            // Window needs a unit suffix (s/m/h) — the grammar is
            // <name>:<threshold>/<window>[:<cooldown>].
            "scanner:10/60s",
            "--no-cli-print",
        ])
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Skipping invalid alert rule"),
        "a well-formed rule must still parse:\n{stderr}"
    );
    assert!(
        !stderr.contains("Unknown alert channel"),
        "a value with ':' is a rule, not a channel:\n{stderr}"
    );
    Ok(())
}

/// `--cores N` refuses the outputs it cannot produce instead of emitting none.
///
/// The parallel reader shards by host pair and rebuilds dialogs per shard. It
/// has no per-message stream, no capture writer and no replay clock, so asking
/// for one used to produce nothing at all and exit 0 — beside a summary line
/// that reported the messages it had just found. Measured on a real capture
/// before this refusal: `--json` gave 13,460 lines at `--cores 1` and 0 at
/// `--cores 4`; `--text-dump` gave 194,321 and 0; `-O` wrote a 100 MB file and
/// then no file at all.
///
/// An empty output that exits 0 reads as "there was nothing to report", which
/// is the one conclusion the run had already disproved. Refusing is not the
/// whole answer — these could be implemented — but it is the honest answer.
#[test]
fn cores_refuses_the_outputs_it_cannot_produce() -> Result<(), TestError> {
    for flag in ["--json", "--text-dump", "--fail2ban"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args([
                "-N",
                "--cores",
                "4",
                "-I",
                "tests/fixtures/sip_call.pcap",
                flag,
            ])
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "`--cores 4 {flag}` must refuse rather than emit nothing and exit 0"
        );
        assert!(
            out.stdout.is_empty(),
            "a refused run must not also write output for {flag}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(flag) && stderr.contains("does not do what"),
            "the refusal must name the flag it cannot honor, so the operator \
             knows which one to drop; got:\n{stderr}"
        );
    }
    Ok(())
}

/// The whole-capture views still work under `--cores`, so the refusal above is
/// specific rather than a blanket ban on combining the flags.
#[test]
fn cores_still_produces_the_whole_capture_views() -> Result<(), TestError> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([
            "-N",
            "--cores",
            "4",
            "-I",
            "tests/fixtures/sip_call.pcap",
            "--json-dialogs",
        ])
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "--json-dialogs is produced by the parallel path and must not be refused"
    );
    assert!(
        !out.stdout.is_empty(),
        "--json-dialogs under --cores must still emit dialogs"
    );
    Ok(())
}

/// `--retain-audio` works without `--mcp`, and the audit reaches the reader.
///
/// This test used to assert the opposite, and the reasoning was sound at the
/// time: the flag armed an in-memory buffer only the MCP `export_audio` tool
/// could read back, so without `--mcp` it would have retained call audio
/// nothing in the run could reach — the `--alert` defect class, a flag that
/// parses and silently does nothing.
///
/// The amplitude measurement in the media diagnosis reads the same buffers
/// now, on `--call-report` and `--json-dialogs`, so the constraint would keep
/// the one finding that needs samples behind a server nobody analyzing a pcap
/// wants to start. The `--alert` objection is answered by ASSERTING THE
/// EFFECT rather than by refusing the flag: the run must produce the
/// measurement, not merely accept the argument.
#[test]
fn retain_audio_without_mcp_produces_the_amplitude_measurement() -> Result<(), TestError> {
    let (stdout, stderr, code) = run_support::run(
        &[
            "-N",
            "-I",
            "tests/pcap-samples/sip-rtp-g711.pcap",
            "--retain-audio",
            "--json-dialogs",
            "--no-cli-print",
        ],
        Some("off"),
    )?;
    assert_eq!(
        code,
        Some(0),
        "--retain-audio without --mcp must no longer be refused: {stderr}"
    );
    let line = stdout
        .lines()
        .find(|l| l.starts_with('{') && l.contains("\"amplitude\""))
        .ok_or_else(|| {
            format!(
                "no dialog carried an amplitude object, so the flag parsed and \
                 did nothing — which is the defect the old refusal existed to \
                 prevent.\nstdout: {stdout}"
            )
        })?;
    let v: serde_json::Value = serde_json::from_str(line)?;
    let amplitude = &v["diagnosis"]["amplitude"];
    assert!(
        amplitude["streams_measured"].as_u64().unwrap_or(0) >= 1,
        "the object is there but nothing was measured: {amplitude}"
    );
    // The threshold travels with the finding, on this surface too.
    assert!(
        amplitude["streams"][0]["report"]["floor_dbfs"].is_number(),
        "the floor that decided the finding is missing: {amplitude}"
    );
    Ok(())
}

/// A capture big enough to rotate several times at `--split filesize:1`
/// (1 MB), so a retention bound has older files to remove.
const BIG_FIXTURE: &str = "tests/pcap-samples/sipp-branch-scenario.pcapng";

/// Every file the run wrote into its output directory, sorted by name.
///
/// # Arguments
/// * `dir` — the directory the run was pointed at.
///
/// # Returns
/// The file names in `dir`, sorted.
fn split_family(dir: &std::path::Path) -> Result<Vec<String>, TestError> {
    let mut names: Vec<String> = std::fs::read_dir(dir)?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;

    names.sort();
    Ok(names)
}

/// `--split` with no `--split-keep` writes every rotation and deletes none of
/// them.
///
/// This is the property a future refactor is most likely to break, and the
/// one whose failure destroys evidence: a capture is very often the only copy
/// there will ever be, so an operator who never asked for a ring buffer keeps
/// every file the run produced.
#[test]
fn split_without_a_bound_keeps_every_file() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("out.pcap");
    let (_stdout, stderr, code) = run_support::run(
        &[
            "-N",
            "--no-cli-print",
            "-I",
            BIG_FIXTURE,
            "-O",
            out.to_str().ok_or("out is not UTF-8")?,
            "--split",
            "filesize:1",
        ],
        Some("info"),
    )?;
    assert_eq!(code, Some(0), "run failed: {stderr}");

    let family = split_family(dir.path())?;
    assert!(
        family.len() >= 4,
        "the fixture must rotate at least three times for this to prove \
         anything; got {family:?}"
    );
    let expected: Vec<String> = std::iter::once("out.pcap".to_string())
        .chain((1..family.len()).map(|n| format!("out_{n:05}.pcap")))
        .collect();
    assert_eq!(
        family, expected,
        "every rotation survives when no bound was asked for"
    );
    assert!(
        !stderr.contains("deleted by --split-keep"),
        "an unbounded run must not report a deletion: {stderr}"
    );
    Ok(())
}

/// SPLIT-KEEP-WITHOUT-SPLIT: `--split-keep N` without `--split` is refused
/// with exit 2 and a message naming `--split`, before any output is created.
/// It did nothing before: no file rotates, so there is nothing to delete, and
/// nothing said so.
#[test]
fn split_keep_without_split_is_refused_before_any_output() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("out.pcap");
    let (_stdout, stderr, code) = run_support::run(
        &[
            "-N",
            "--no-cli-print",
            "-I",
            FIXTURE,
            "-O",
            out.to_str().ok_or("out is not UTF-8")?,
            "--split-keep",
            "2",
        ],
        None,
    )?;
    assert_eq!(code, Some(2), "a usage error: {stderr}");
    assert!(
        stderr.contains("--split-keep 2 needs --split"),
        "the message names the flag it needs: {stderr}"
    );
    assert!(!out.exists(), "a refused run writes no output");
    Ok(())
}

/// `--split-keep 0` alone still runs: 0 already means "off".
#[test]
fn split_keep_zero_without_split_still_runs() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("out.pcap");
    let (_stdout, stderr, code) = run_support::run(
        &[
            "-N",
            "--no-cli-print",
            "-I",
            FIXTURE,
            "-O",
            out.to_str().ok_or("out is not UTF-8")?,
            "--split-keep",
            "0",
        ],
        None,
    )?;
    assert_eq!(code, Some(0), "0 is off and accepted alone: {stderr}");
    assert!(out.exists(), "the run wrote its output");
    Ok(())
}

/// `--split-keep 2` leaves exactly the two newest files and reports what it
/// removed.
///
/// The count it reports is checked against the disk rather than taken on
/// trust: the run created `deleted + 2` files, so the survivors must be the
/// last two sequence numbers of that set. A bound that kept the right NUMBER
/// of files while deleting the wrong ones fails here.
#[test]
fn split_keep_leaves_the_newest_files_and_reports_the_deletions() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("out.pcap");
    let (_stdout, stderr, code) = run_support::run(
        &[
            "-N",
            "--no-cli-print",
            "-I",
            BIG_FIXTURE,
            "-O",
            out.to_str().ok_or("out is not UTF-8")?,
            "--split",
            "filesize:1",
            "--split-keep",
            "2",
        ],
        Some("info"),
    )?;
    assert_eq!(code, Some(0), "run failed: {stderr}");

    let deleted: usize = stderr
        .split_once(" older split file(s) deleted by --split-keep")
        .and_then(|(before, _)| before.rsplit(' ').next())
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("the run must say what it deleted: {stderr}"))?;
    assert!(
        deleted >= 2,
        "the fixture must produce more than two files, or the bound proves \
         nothing; deleted {deleted}"
    );

    // `deleted + 2` files were created, numbered 0 (`out.pcap`) upward, so the
    // survivors are the last two of that run.
    assert_eq!(
        split_family(dir.path())?,
        vec![
            format!("out_{deleted:05}.pcap"),
            format!("out_{:05}.pcap", deleted + 1),
        ],
        "the survivors are the newest two files the run wrote"
    );
    Ok(())
}

/// `--evidence-out` publishes one JSON line per source-naming finding, and
/// nothing at all without the flag.
///
/// The evidence path is how a firewall learns what sipnab saw, so the flag
/// has to be driven end to end and not merely parsed: an operator who pipes
/// it into `tfps_ctl ingest` is trusting these bytes.
#[test]
fn evidence_out_writes_a_line_per_finding_and_nothing_without_the_flag() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("evidence.jsonl");
    let target = path.to_string_lossy().to_string();

    // A capture with no scanner in it still exercises the whole path: the
    // sink opens, the run completes, and an empty file is the honest answer.
    run(&[
        "-N",
        "-I",
        FIXTURE,
        "--kill-scanner",
        "--evidence-out",
        &target,
    ])?;
    assert!(path.exists(), "the sink is opened when the run starts");

    // Standard output carries the same lines when the target is `-`, and a
    // run without the flag carries none of them.
    let with = run(&["-N", "-I", FIXTURE, "--kill-scanner", "--evidence-out", "-"])?;
    let without = run(&["-N", "-I", FIXTURE, "--kill-scanner"])?;
    let evidence = |s: &str| s.lines().filter(|l| l.contains("\"src_ip\"")).count();
    assert_eq!(evidence(&without), 0, "no flag, no evidence: {without}");
    assert!(
        evidence(&with) >= evidence(&without),
        "the flag never publishes less than its absence"
    );
    Ok(())
}

/// A path sipnab cannot write is refused before the first packet, not after
/// the first finding an hour later.
#[test]
fn evidence_out_refuses_an_unwritable_path_at_startup() -> Result<(), TestError> {
    let (_, stderr, code) = run_support::run(
        &[
            "-N",
            "-I",
            FIXTURE,
            "--evidence-out",
            "/nonexistent-dir/evidence.jsonl",
        ],
        Some("error"),
    )?;
    assert_eq!(code, Some(2), "an unwritable sink is an argument error");
    assert!(
        stderr.contains("--evidence-out"),
        "the message names the flag and the path: {stderr}"
    );
    Ok(())
}

/// sngrep and sipgrep take a match expression before the capture filter;
/// sipnab takes only the filter. `sipnab -I call.pcap INVITE` fails to
/// compile `INVITE` as BPF, and the error says how to match SIP text instead.
#[test]
fn a_positional_filter_that_does_not_compile_points_at_dash_e() -> Result<(), TestError> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([
            "--no-config",
            "-N",
            "-I",
            "tests/fixtures/sip_call.pcap",
            "INVITE",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "INVITE is not a BPF filter:\n{err}");
    assert!(
        err.contains("-e '<pattern>'"),
        "the error must point at -e:\n{err}"
    );
    Ok(())
}

/// The same bad filter from --bpf-file names no match expression: that
/// operator wrote a filter file, not a sngrep command line.
#[test]
fn a_bpf_file_that_does_not_compile_gets_no_match_expression_hint() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let f = dir.path().join("f.bpf");
    std::fs::write(&f, "INVITE\n")?;
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([
            "--no-config",
            "-N",
            "-I",
            "tests/fixtures/sip_call.pcap",
            "--bpf-file",
            f.to_str().ok_or("f is not UTF-8")?,
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(!err.contains("-e '<pattern>'"), "{err}");
    Ok(())
}

/// `sipnab call.pcap`, as sngrep users type it, names a file where sipnab
/// expects a capture filter. It is refused before any capture opens.
#[test]
fn a_lone_file_argument_asks_for_dash_i() -> Result<(), TestError> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["--no-config", "-N", "tests/fixtures/sip_call.pcap"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("-I tests/fixtures/sip_call.pcap"), "{err}");
    Ok(())
}

/// An `-O` file sipnab cannot create fails the run before any packet is read.
///
/// The writer opens `-O` on the first packet, after the privilege drop. A run
/// dropped to `nobody` with an `-O` in a directory only root could write read
/// packets for seven seconds and then exited 1. The capture here holds no
/// packets at all, so a run that still opened `-O` lazily would never reach
/// the open and would exit 0 with no file and no word: only a check made at
/// startup can refuse it. A missing directory stands in for the permission
/// refusal, because it refuses the open for every user, root included.
#[test]
fn an_unwritable_output_file_fails_the_run_before_the_first_packet() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    // A classic pcap header with no records: little-endian magic, version 2.4,
    // zone 0, sigfigs 0, snaplen 65535, link type 1 (Ethernet).
    let mut header = Vec::with_capacity(24);
    header.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes());
    header.extend_from_slice(&2_u16.to_le_bytes());
    header.extend_from_slice(&4_u16.to_le_bytes());
    header.extend_from_slice(&0_i32.to_le_bytes());
    header.extend_from_slice(&0_u32.to_le_bytes());
    header.extend_from_slice(&65_535_u32.to_le_bytes());
    header.extend_from_slice(&1_u32.to_le_bytes());
    let input = dir.path().join("empty.pcap");
    std::fs::write(&input, &header)?;
    let out = dir.path().join("missing").join("out.pcap");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "--no-cli-print",
            "-I",
            input.to_str().ok_or("utf-8 temp path")?,
            "-O",
            out.to_str().ok_or("utf-8 temp path")?,
        ])
        .env("NO_COLOR", "1")
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "an -O file that cannot be created is an I/O error, exit 1:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("Failed to create output file '{}'", out.display())),
        "the refusal names the file:\n{stderr}"
    );
    Ok(())
}

include!("support/child_lifetime.rs");
