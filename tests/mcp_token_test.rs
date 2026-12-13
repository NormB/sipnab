// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! End-to-end HTTP MCP signed-token auth tests.
//!
//! Spawns `sipnab --mcp --mcp-transport http` configured with an HMAC signing
//! key (and optionally a revocation file), then issues HTTP JSON-RPC requests
//! to prove the fail-closed negatives over the real network surface: valid →
//! 200, expired → 401, revoked → 401, plus the static `--mcp-token`
//! backward-compat path. Tokens are minted in-process via `sipnab::auth::mint`
//! (same key the server is started with). Mirrors `tests/mcp_http_test.rs`.
#![cfg(all(unix, feature = "mcp-http"))]

#[path = "support/secret_file.rs"]
mod secret_file;

use mcp::TestError;

#[path = "support/mcp.rs"]
mod mcp;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

use mcp::{initialize_status, shutdown, spawn_http_loopback as spawn_http};

/// A long, deterministic signing key shared between the spawned server and
/// in-test minting.
const SIGNING_KEY: &str = "e2e-mcp-signing-key-0123456789abcdef";

/// Current UTC time as a Unix timestamp, used to build token `exp` claims.
///
/// # Returns
/// Seconds since the Unix epoch.
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A token minted with the server's signing key gets 200 on `initialize`; a missing token gets 401.
#[test]
fn valid_signed_token_initialize_succeeds() -> Result<(), TestError> {
    let (child, addr) =
        spawn_http(&["--mcp-signing-key", SIGNING_KEY])?.ok_or("server should start")?;
    let token = sipnab::auth::mint(
        SIGNING_KEY.as_bytes(),
        "id",
        now() + 3600,
        sipnab::auth::AUDIENCE_MCP,
        sipnab::auth::SCOPE_FULL,
    );
    assert_eq!(
        initialize_status(&addr, Some(&token))?,
        200,
        "valid token should be 200"
    );
    // Missing token → 401.
    assert_eq!(initialize_status(&addr, None)?, 401, "missing token → 401");
    shutdown(child);
    Ok(())
}

/// A correctly-signed token whose `exp` is already past gets 401.
#[test]
fn expired_signed_token_is_rejected() -> Result<(), TestError> {
    let (child, addr) =
        spawn_http(&["--mcp-signing-key", SIGNING_KEY])?.ok_or("server should start")?;
    let token = sipnab::auth::mint(
        SIGNING_KEY.as_bytes(),
        "id",
        now() - 1,
        sipnab::auth::AUDIENCE_MCP,
        sipnab::auth::SCOPE_FULL,
    );
    assert_eq!(
        initialize_status(&addr, Some(&token))?,
        401,
        "expired token should be 401"
    );
    shutdown(child);
    Ok(())
}

/// A token minted under a different signing key gets 401.
#[test]
fn forged_wrong_key_token_is_rejected() -> Result<(), TestError> {
    let (child, addr) =
        spawn_http(&["--mcp-signing-key", SIGNING_KEY])?.ok_or("server should start")?;
    let token = sipnab::auth::mint(
        b"a-different-key",
        "id",
        now() + 3600,
        sipnab::auth::AUDIENCE_MCP,
        sipnab::auth::SCOPE_FULL,
    );
    assert_eq!(
        initialize_status(&addr, Some(&token))?,
        401,
        "forged token should be 401"
    );
    shutdown(child);
    Ok(())
}

/// With `--mcp-revoked-file`, a denylisted token id gets 401 while a fresh id gets 200.
#[test]
fn revoked_id_is_rejected_via_denylist_file() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let revoked_path = dir.path().join("revoked.txt");
    std::fs::write(&revoked_path, "revoked-mcp-jti\n")?;

    let (child, addr) = spawn_http(&[
        "--mcp-signing-key",
        SIGNING_KEY,
        "--mcp-revoked-file",
        revoked_path.to_str().ok_or("revoked_path is not UTF-8")?,
    ])?
    .ok_or("server should start")?;

    let revoked = sipnab::auth::mint(
        SIGNING_KEY.as_bytes(),
        "revoked-mcp-jti",
        now() + 3600,
        sipnab::auth::AUDIENCE_MCP,
        sipnab::auth::SCOPE_FULL,
    );
    assert_eq!(
        initialize_status(&addr, Some(&revoked))?,
        401,
        "revoked id should be 401"
    );

    let fresh = sipnab::auth::mint(
        SIGNING_KEY.as_bytes(),
        "fresh-mcp-jti",
        now() + 3600,
        sipnab::auth::AUDIENCE_MCP,
        sipnab::auth::SCOPE_FULL,
    );
    assert_eq!(
        initialize_status(&addr, Some(&fresh))?,
        200,
        "non-revoked id should be 200"
    );
    shutdown(child);
    Ok(())
}

/// With two `--mcp-signing-key` flags, tokens minted under either key get 200.
#[test]
fn rotation_accepts_tokens_from_either_key() -> Result<(), TestError> {
    let key2 = "second-mcp-rotation-key-abcdef0123";
    let (child, addr) = spawn_http(&["--mcp-signing-key", SIGNING_KEY, "--mcp-signing-key", key2])?
        .ok_or("server should start")?;
    let t1 = sipnab::auth::mint(
        SIGNING_KEY.as_bytes(),
        "id1",
        now() + 3600,
        sipnab::auth::AUDIENCE_MCP,
        sipnab::auth::SCOPE_FULL,
    );
    let t2 = sipnab::auth::mint(
        key2.as_bytes(),
        "id2",
        now() + 3600,
        sipnab::auth::AUDIENCE_MCP,
        sipnab::auth::SCOPE_FULL,
    );
    assert_eq!(initialize_status(&addr, Some(&t1))?, 200, "key1 token");
    assert_eq!(initialize_status(&addr, Some(&t2))?, 200, "key2 token");
    shutdown(child);
    Ok(())
}

/// The legacy static `--mcp-token` path: correct secret 200, wrong secret 401.
#[test]
fn static_mcp_token_backward_compat() -> Result<(), TestError> {
    let (child, addr) =
        spawn_http(&["--mcp-token", "legacy-mcp-secret"])?.ok_or("server should start")?;
    assert_eq!(
        initialize_status(&addr, Some("legacy-mcp-secret"))?,
        200,
        "correct static token → 200"
    );
    assert_eq!(
        initialize_status(&addr, Some("wrong-secret"))?,
        401,
        "wrong static token → 401"
    );
    shutdown(child);
    Ok(())
}

/// `--mint-token --mcp-signing-key` prints an `s1.` token that verifies under the same key via the library `TokenVerifier`.
#[test]
fn mint_token_cli_mode_produces_verifiable_token() -> Result<(), TestError> {
    // Drive the --mint-token CLI mode and verify the printed token under the
    // same key via the library verifier.
    let binary = env!("CARGO_BIN_EXE_sipnab");
    let out = Command::new(binary)
        .args([
            "--mint-token",
            "--mcp-signing-key",
            SIGNING_KEY,
            "--token-id",
            "cli-minted",
            "--mcp-token-ttl",
            "3600",
        ])
        .output()?;
    assert!(out.status.success(), "mint-token should exit 0");
    let token = String::from_utf8(out.stdout)?.trim().to_string();
    assert!(token.starts_with("s2."), "minted token: {token}");

    // Minted from --mcp-signing-key, so it is bound to the mcp audience.
    let verifier = sipnab::auth::TokenVerifier::new(sipnab::auth::VerifierConfig {
        signing_keys: vec![SIGNING_KEY.as_bytes().to_vec()],
        audience: sipnab::auth::AUDIENCE_MCP.to_string(),
        ..Default::default()
    });
    assert!(
        verifier.verify(&token, now(), sipnab::auth::SCOPE_FULL),
        "CLI-minted token should verify under same key"
    );
    Ok(())
}

// M6 burn-down: --mcp-token-file (static token loaded from a file).
/// A trimmed static token loaded from `--mcp-token-file` gets 200; wrong or missing tokens get 401.
#[test]
fn static_mcp_token_file_backward_compat() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mcp.token");
    secret_file::write(&path, "file-static-mcp-secret\n")?;

    let (child, addr) = spawn_http(&[
        "--mcp-token-file",
        path.to_str().ok_or("path is not UTF-8")?,
    ])?
    .ok_or("server should start")?;
    // The file's token (trimmed) authenticates; wrong/missing → 401.
    assert_eq!(
        initialize_status(&addr, Some("file-static-mcp-secret"))?,
        200,
        "token from --mcp-token-file → 200"
    );
    assert_eq!(
        initialize_status(&addr, Some("wrong"))?,
        401,
        "wrong token → 401"
    );
    assert_eq!(initialize_status(&addr, None)?, 401, "missing token → 401");
    shutdown(child);
    Ok(())
}

/// POST `initialize` with an explicit `Host` header (to exercise the DNS-rebind
/// allowlist), connecting to `addr` regardless of the header value.
fn initialize_status_with_host(
    addr: &str,
    host_header: &str,
    bearer: Option<&str>,
) -> Result<u16, TestError> {
    Ok(initialize_with_host(addr, host_header, bearer)?.0)
}

/// [`initialize_status_with_host`], returning the body too.
fn initialize_with_host(
    addr: &str,
    host_header: &str,
    bearer: Option<&str>,
) -> Result<(u16, String), TestError> {
    let (host, port_str) = addr.rsplit_once(':').ok_or("host:port")?;
    let port: u16 = port_str.parse()?;
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}
    });
    let body_str = serde_json::to_string(&body)?;
    let mut stream = TcpStream::connect((host, port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        body_str.len(),
    );
    if let Some(b) = bearer {
        req.push_str(&format!("Authorization: Bearer {b}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body_str);
    stream.write_all(req.as_bytes())?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    let text = String::from_utf8_lossy(&resp);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body))
}

// M6 burn-down: --mcp-allowed-host extends rmcp's Host-header allowlist.
/// `--mcp-allowed-host custom.example` makes that Host header pass DNS-rebind protection (200) while an unlisted Host is rejected.
#[test]
fn mcp_allowed_host_controls_host_header() -> Result<(), TestError> {
    let (child, addr) = spawn_http(&[
        "--mcp-signing-key",
        SIGNING_KEY,
        "--mcp-allowed-host",
        "custom.example",
    ])?
    .ok_or("server should start")?;
    let token = sipnab::auth::mint(
        SIGNING_KEY.as_bytes(),
        "host-test",
        now() + 3600,
        sipnab::auth::AUDIENCE_MCP,
        sipnab::auth::SCOPE_FULL,
    );

    // The configured Host is accepted (and auth passes) → 200.
    assert_eq!(
        initialize_status_with_host(&addr, "custom.example", Some(&token))?,
        200,
        "Host added via --mcp-allowed-host must be accepted"
    );
    // A Host that is neither loopback nor allow-listed is rejected with 403,
    // naming the host and the flag that would list it.
    let (status, body) = initialize_with_host(&addr, "blocked.invalid", Some(&token))?;
    assert_eq!(
        status, 403,
        "a non-allowlisted Host must be rejected by DNS-rebind protection: {body}"
    );
    assert!(
        body.contains("blocked.invalid") && body.contains("--mcp-allowed-host"),
        "the refusal names the host and the flag: {body}"
    );
    // Without a token too: the Host check runs before authentication, so a
    // rebound page learns nothing about the credential it lacks.
    assert_eq!(
        initialize_status_with_host(&addr, "blocked.invalid", None)?,
        403,
        "a rebound Host is refused before authentication"
    );
    shutdown(child);
    Ok(())
}
