// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

#![cfg(all(unix, feature = "mcp-http"))]
//! Phase 8.2 — end-to-end HTTP MCP integration test.
//!
//! Spawns `sipnab --mcp --mcp-transport http --mcp-bind 127.0.0.1:0` against
//! a fixture pcap, then issues HTTP JSON-RPC requests to verify:
//! - non-loopback bind without token is refused
//! - missing/invalid bearer token returns 401
//! - valid token round-trips initialize → tools/list

#[path = "support/mcp.rs"]
mod mcp;

use mcp::{post_initialize_with_media_types, post_json, shutdown, spawn_http};

use mcp::TestError;

/// Binding `0.0.0.0` without `--mcp-token` refuses to start (decision D18) —
/// `spawn_http` observes the refusal and returns `None`.
#[test]
fn http_mcp_non_loopback_without_token_refuses_to_start() -> Result<(), TestError> {
    let result = spawn_http(&["--mcp-bind", "0.0.0.0:0"])?;
    assert!(
        result.is_none(),
        "non-loopback bind without --mcp-token must refuse to start (D18)"
    );
    Ok(())
}

/// On loopback with no token configured, an unauthenticated JSON-RPC
/// `initialize` POST returns 200.
#[test]
fn http_mcp_loopback_no_auth_initialize_succeeds() -> Result<(), TestError> {
    let (child, addr) = match spawn_http(&["--mcp-bind", "127.0.0.1:0"])? {
        Some(p) => p,
        None => return Err("failed to start MCP HTTP server".into()),
    };
    let url = format!("http://{addr}/mcp");

    // Send an initialize request with no auth header — loopback + no token
    // configured = no auth required.
    let payload = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}
    });
    let resp = post_json(&url, None, &payload)?;
    assert_eq!(
        resp.status, 200,
        "initialize should succeed; body: {}",
        resp.body
    );

    shutdown(child);
    Ok(())
}

/// A request that declares a body past the documented 2 MiB gets its 413
/// before it sends any of it.
#[test]
fn http_mcp_refuses_a_body_past_two_mebibytes() -> Result<(), TestError> {
    use std::io::{Read as _, Write as _};
    let (child, addr) =
        spawn_http(&["--mcp-bind", "127.0.0.1:0"])?.ok_or("the server did not start")?;
    let mut sock = std::net::TcpStream::connect(&addr)?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    write!(
        sock,
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n",
        2 * 1024 * 1024 + 1
    )?;
    let mut status = [0u8; 12];
    sock.read_exact(&mut status)?;
    assert_eq!(
        std::str::from_utf8(&status)?,
        "HTTP/1.1 413",
        "one byte past the limit"
    );
    shutdown(child);
    Ok(())
}

/// With `--mcp-token` set: missing and wrong bearer tokens get 401, the
/// correct token gets 200 on `initialize`.
#[test]
fn http_mcp_with_token_rejects_missing_and_wrong_tokens() -> Result<(), TestError> {
    let token = "supersecret-test-token";
    let (child, addr) = match spawn_http(&["--mcp-bind", "127.0.0.1:0", "--mcp-token", token])? {
        Some(p) => p,
        None => return Err("failed to start MCP HTTP server with token".into()),
    };
    let url = format!("http://{addr}/mcp");

    let payload = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}
    });

    // No auth header → 401
    let resp = post_json(&url, None, &payload)?;
    assert_eq!(resp.status, 401, "missing token must be 401");

    // Wrong token → 401
    let resp = post_json(&url, Some("wrong-token-value"), &payload)?;
    assert_eq!(resp.status, 401, "wrong token must be 401");

    // Right token → 200
    let resp = post_json(&url, Some(token), &payload)?;
    assert_eq!(
        resp.status, 200,
        "correct token must succeed; body: {}",
        resp.body
    );

    shutdown(child);
    Ok(())
}

// ── RFC 9728 / RFC 6750 discovery ───────────────────────────────────────
//
// Two deliverables, asserted against the specifications rather than against
// this implementation:
//
// * RFC 9110 §15.5.2 — "The server generating a 401 response MUST send a
//   WWW-Authenticate header field containing at least one challenge".
// * RFC 6750 §3 — the challenge's auth-scheme "MUST be Bearer" and "MUST be
//   followed by one or more auth-param values"; §3.1 — a request that "lacks
//   any authentication information" SHOULD NOT carry an error code, while an
//   invalid/expired token is `error="invalid_token"`.
// * RFC 9728 §5.1 — `resource_metadata` names "the URL of the protected
//   resource metadata"; §3.1 — that URL inserts `/.well-known/
//   oauth-protected-resource` between the host and path components of the
//   resource identifier; §3.2 — the response is `200` `application/json`;
//   §3.3 — the `resource` value "MUST be identical to the URL that the client
//   used to make the request to the resource server".

/// The public resource identifier the discovery tests configure. Deliberately
/// an `https` URL on a hostname this process does not bind: the identifier is
/// what a client reaches through a TLS-terminating proxy, and deriving it from
/// the listening socket would be wrong for every hosted deployment.
const RESOURCE_URL: &str = "https://sipnab.example.com/mcp";

/// The metadata URL RFC 9728 §3.1 derives from [`RESOURCE_URL`] — spelled out
/// rather than computed, so a test cannot agree with a broken derivation by
/// repeating it.
const METADATA_URL: &str = "https://sipnab.example.com/.well-known/oauth-protected-resource/mcp";

/// Pull one `name="value"` auth-param out of a `WWW-Authenticate` challenge.
///
/// Deliberately naive: RFC 9110 permits unquoted `token` values, but this
/// server emits quoted-string values for every parameter, and a helper that
/// silently accepted both would let an unquoted (and, for a URL containing a
/// comma or a space, unparsable) value pass the assertions.
fn auth_param<'a>(challenge: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let start = challenge.find(&needle)? + needle.len();
    let rest = &challenge[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// A 401 from a token-protected server carries a `Bearer` challenge, and —
/// because the request presented no credentials at all — no error code.
///
/// The before-state this replaces was a bodyless `401` with NO
/// `WWW-Authenticate` whatsoever, which RFC 9110 §15.5.2 forbids outright and
/// which leaves a client unable to tell "present a bearer token" from "this
/// server is broken".
#[test]
fn an_unauthenticated_401_carries_a_bearer_challenge_without_an_error_code() -> Result<(), TestError>
{
    let token = "supersecret-test-token";
    let (child, addr) = spawn_http(&["--mcp-bind", "127.0.0.1:0", "--mcp-token", token])?
        .ok_or("failed to start MCP HTTP server with token")?;
    let url = format!("http://{addr}/mcp");

    let resp = post_json(&url, None, &mcp::initialize_payload())?;
    assert_eq!(resp.status, 401, "missing token must stay 401");
    assert_eq!(
        resp.header_count("WWW-Authenticate"),
        1,
        "RFC 9110 §15.5.2: a 401 MUST send exactly one WWW-Authenticate here; \
         got headers {:?}",
        resp.headers
    );
    let challenge = resp.header("WWW-Authenticate").ok_or("challenge present")?;
    assert!(
        challenge.starts_with("Bearer "),
        "RFC 6750 §3: the auth-scheme MUST be Bearer and MUST be followed by \
         at least one auth-param; got {challenge:?}"
    );
    assert_eq!(
        auth_param(challenge, "realm"),
        Some("sipnab"),
        "the challenge must name a protection space; got {challenge:?}"
    );
    assert!(
        !challenge.contains("error="),
        "RFC 6750 §3.1: a request that lacks any authentication information \
         SHOULD NOT be answered with an error code; got {challenge:?}"
    );

    shutdown(child);
    Ok(())
}

/// A token that was presented and failed verification is `invalid_token`.
///
/// The distinction is the whole value of the header to an operator: "you sent
/// nothing" and "the thing you sent is expired, revoked or forged" are
/// different problems and were previously the same empty 401.
#[test]
fn a_rejected_token_401_names_the_rfc6750_invalid_token_error() -> Result<(), TestError> {
    let token = "supersecret-test-token";
    let (child, addr) = spawn_http(&["--mcp-bind", "127.0.0.1:0", "--mcp-token", token])?
        .ok_or("failed to start MCP HTTP server with token")?;
    let url = format!("http://{addr}/mcp");

    let resp = post_json(&url, Some("wrong-token-value"), &mcp::initialize_payload())?;
    assert_eq!(resp.status, 401, "wrong token must stay 401");
    let challenge = resp.header("WWW-Authenticate").ok_or("challenge present")?;
    assert_eq!(
        auth_param(challenge, "error"),
        Some("invalid_token"),
        "RFC 6750 §3.1: a token that failed verification is invalid_token; \
         got {challenge:?}"
    );

    shutdown(child);
    Ok(())
}

/// With a resource identifier configured, the challenge points at the metadata
/// document and the document is there, unauthenticated, in the shape RFC 9728
/// §3.2 requires.
#[test]
fn the_challenge_points_at_an_rfc9728_metadata_document() -> Result<(), TestError> {
    let token = "supersecret-test-token";
    let (child, addr) = spawn_http(&[
        "--mcp-bind",
        "127.0.0.1:0",
        "--mcp-token",
        token,
        "--mcp-resource-url",
        RESOURCE_URL,
    ])?
    .ok_or("failed to start MCP HTTP server with a resource URL")?;

    let resp = post_json(
        &format!("http://{addr}/mcp"),
        None,
        &mcp::initialize_payload(),
    )?;
    let challenge = resp.header("WWW-Authenticate").ok_or("challenge present")?;
    assert_eq!(
        auth_param(challenge, "resource_metadata"),
        Some(METADATA_URL),
        "RFC 9728 §5.1 + §3.1: the challenge must carry the well-known URL \
         formed by inserting /.well-known/oauth-protected-resource between the \
         host and path components of {RESOURCE_URL}; got {challenge:?}"
    );

    // The client now fetches that document. It reaches this process on the
    // loopback socket rather than through the proxy the identifier names, so
    // the path is what is replayed — which is exactly the part §3.1 specifies.
    let doc = mcp::get(
        &format!("http://{addr}/.well-known/oauth-protected-resource/mcp"),
        None,
    )?;
    assert_eq!(
        doc.status, 200,
        "RFC 9728 §3.2: a successful response MUST use 200 OK; body {}",
        doc.body
    );
    assert!(
        doc.header("content-type")
            .is_some_and(|c| c.starts_with("application/json")),
        "RFC 9728 §3.2: the response MUST use the application/json content \
         type; got {:?}",
        doc.header("content-type")
    );
    let v: serde_json::Value = serde_json::from_str(&doc.body)?;
    assert_eq!(
        v["resource"], RESOURCE_URL,
        "RFC 9728 §3.3: the resource value MUST be identical to the URL the \
         client used to reach the resource server; got {}",
        doc.body
    );
    assert_eq!(
        v["bearer_methods_supported"],
        serde_json::json!(["header"]),
        "the only method this server accepts a token by is the Authorization \
         header; got {}",
        doc.body
    );
    let scopes = v["scopes_supported"]
        .as_array()
        .ok_or_else(|| format!("scopes_supported must be a JSON array; got {}", doc.body))?;
    assert!(
        scopes.iter().any(|s| s == "full") && scopes.iter().any(|s| s == "read"),
        "scopes_supported must list the scopes this surface understands; got {}",
        doc.body
    );
    assert!(
        v.get("authorization_servers").is_none(),
        "sipnab issues and validates no OAuth tokens, so advertising an \
         authorization server would send a client on a journey that ends in \
         another 401; got {}",
        doc.body
    );

    shutdown(child);
    Ok(())
}

/// The metadata document is public by design, so what it does NOT contain is
/// the assertion worth having: not the token, not the signing key, not the
/// bind address, not the Host allowlist, not the capture.
#[test]
fn the_metadata_document_discloses_no_credentials_or_internals() -> Result<(), TestError> {
    let token = "supersecret-test-token";
    let signing_key = "metadata-leak-probe-signing-key";
    let (child, addr) = spawn_http(&[
        "--mcp-bind",
        "127.0.0.1:0",
        "--mcp-token",
        token,
        "--mcp-signing-key",
        signing_key,
        "--mcp-allowed-host",
        "internal-capture-host.corp",
        "--mcp-resource-url",
        RESOURCE_URL,
    ])?
    .ok_or("failed to start MCP HTTP server for the disclosure probe")?;

    let doc = mcp::get(
        &format!("http://{addr}/.well-known/oauth-protected-resource/mcp"),
        None,
    )?;
    assert_eq!(
        doc.status, 200,
        "metadata must be served; body {}",
        doc.body
    );
    for secret in [
        token,
        signing_key,
        "internal-capture-host.corp",
        addr.as_str(),
        "sip_call.pcap",
    ] {
        assert!(
            !doc.body.contains(secret),
            "the unauthenticated metadata document leaks {secret:?}: {}",
            doc.body
        );
    }

    shutdown(child);
    Ok(())
}

/// Mounting an unauthenticated route must not unmount the guard on the routes
/// that had one.
///
/// The failure this exists for is a one-line ordering mistake: axum's
/// `route_layer` applies only to routes declared BEFORE it, so registering the
/// well-known route in the wrong place silently drops the bearer guard from
/// every route registered alongside it. Nothing about the 200 that would
/// follow looks wrong.
#[test]
fn the_metadata_route_does_not_unauthenticate_the_mcp_surface() -> Result<(), TestError> {
    let token = "supersecret-test-token";
    let (child, addr) = spawn_http(&[
        "--mcp-bind",
        "127.0.0.1:0",
        "--mcp-token",
        token,
        "--mcp-resource-url",
        RESOURCE_URL,
    ])?
    .ok_or("failed to start MCP HTTP server with a resource URL")?;

    assert_eq!(
        post_json(
            &format!("http://{addr}/mcp"),
            None,
            &mcp::initialize_payload()
        )?
        .status,
        401,
        "/mcp must still require the bearer token"
    );
    assert_eq!(
        mcp::get(&format!("http://{addr}/health"), None)?.status,
        401,
        "/health must still require the bearer token"
    );
    assert_eq!(
        post_json(
            &format!("http://{addr}/mcp"),
            Some(token),
            &mcp::initialize_payload()
        )?
        .status,
        200,
        "the configured token must still be accepted"
    );

    shutdown(child);
    Ok(())
}

/// A resource identifier with no path component publishes at the bare
/// well-known path, and the identifier keeps no terminating slash.
///
/// RFC 9728 §3.1 spells both halves out: the request for
/// `https://resource.example.com` is `GET /.well-known/oauth-protected-resource`,
/// and "any terminating slash (/) following the host component MUST be removed
/// before inserting /.well-known/".
#[test]
fn a_resource_identifier_without_a_path_publishes_at_the_bare_well_known_path()
-> Result<(), TestError> {
    let token = "supersecret-test-token";
    let (child, addr) = spawn_http(&[
        "--mcp-bind",
        "127.0.0.1:0",
        "--mcp-token",
        token,
        "--mcp-resource-url",
        "https://sipnab.example.com/",
    ])?
    .ok_or("failed to start MCP HTTP server with a path-less resource URL")?;

    let challenge_resp = post_json(
        &format!("http://{addr}/mcp"),
        None,
        &mcp::initialize_payload(),
    )?;
    let challenge = challenge_resp
        .header("WWW-Authenticate")
        .ok_or("challenge present")?;
    assert_eq!(
        auth_param(challenge, "resource_metadata"),
        Some("https://sipnab.example.com/.well-known/oauth-protected-resource"),
        "RFC 9728 §3.1: with no path component the well-known URL carries no \
         suffix; got {challenge:?}"
    );

    let doc = mcp::get(
        &format!("http://{addr}/.well-known/oauth-protected-resource"),
        None,
    )?;
    assert_eq!(
        doc.status, 200,
        "metadata must be served; body {}",
        doc.body
    );
    let v: serde_json::Value = serde_json::from_str(&doc.body)?;
    assert_eq!(
        v["resource"], "https://sipnab.example.com",
        "the terminating slash MUST be removed from the resource identifier; \
         got {}",
        doc.body
    );

    shutdown(child);
    Ok(())
}

/// Without a resource identifier there is nothing to publish, so no well-known
/// route is mounted — but the challenge still appears, because RFC 9110's
/// requirement does not depend on RFC 9728 being configured.
///
/// Guessing the identifier from the listening socket or the `Host` header is
/// what this refuses to do: `tests/security_test.rs` H2 already establishes
/// that a forwarded header is not trusted here, and a guessed scheme produces
/// a document a conformant client MUST reject under §3.3.
#[test]
fn without_a_resource_url_the_challenge_stands_alone_and_nothing_is_published()
-> Result<(), TestError> {
    let token = "supersecret-test-token";
    let (child, addr) = spawn_http(&["--mcp-bind", "127.0.0.1:0", "--mcp-token", token])?
        .ok_or("failed to start MCP HTTP server with token")?;

    let resp = post_json(
        &format!("http://{addr}/mcp"),
        None,
        &mcp::initialize_payload(),
    )?;
    let challenge = resp.header("WWW-Authenticate").ok_or("challenge present")?;
    assert!(
        auth_param(challenge, "resource_metadata").is_none(),
        "an unconfigured resource identifier must not be guessed; got \
         {challenge:?}"
    );
    assert_eq!(
        mcp::get(
            &format!("http://{addr}/.well-known/oauth-protected-resource"),
            None
        )?
        .status,
        404,
        "nothing is published when no resource identifier is configured"
    );

    shutdown(child);
    Ok(())
}

// ── Accept and Content-Type on POST /mcp ───────────────────────────
//
// rmcp 3.9.0 (#1382) replaced substring tests on the media-type headers with
// a parse of each entry: the media type must match exactly, ignoring case,
// an entry weighted `q=0` does not count, and every `Accept` line is read.
// These tests pin what sipnab's `/mcp` endpoint answers, so a later rmcp
// that changes the rule again fails here, not at a client.

/// The two media types MCP's Streamable HTTP transport requires a client to
/// accept on a POST.
const CANONICAL_ACCEPT: &str = "application/json, text/event-stream";

/// Start a loopback server with no token, run `check` against its address,
/// and stop the server whatever `check` returned.
fn with_loopback_server(
    check: impl FnOnce(&str) -> Result<(), TestError>,
) -> Result<(), TestError> {
    let (child, addr) =
        spawn_http(&["--mcp-bind", "127.0.0.1:0"])?.ok_or("failed to start MCP HTTP server")?;
    let result = check(&addr);
    shutdown(child);
    result
}

/// An `Accept` entry weighted `q=0` is a refusal of that media type (RFC 9110
/// section 12.4.2), so a client that lists `text/event-stream;q=0` does not
/// accept the event stream and gets 406.
#[test]
fn an_accept_entry_weighted_zero_does_not_count_and_the_post_gets_406() -> Result<(), TestError> {
    with_loopback_server(|addr| {
        let resp = post_initialize_with_media_types(
            addr,
            &["application/json, text/event-stream;q=0"],
            "application/json",
        )?;
        assert_eq!(
            resp.status, 406,
            "text/event-stream;q=0 refuses the event stream; body: {}",
            resp.body
        );
        Ok(())
    })
}

/// A media type that only contains `text/event-stream` as a prefix is a
/// different media type, so the POST gets 406.
#[test]
fn an_accept_media_type_that_only_starts_with_event_stream_gets_406() -> Result<(), TestError> {
    with_loopback_server(|addr| {
        let resp = post_initialize_with_media_types(
            addr,
            &["application/json, text/event-stream-v2"],
            "application/json",
        )?;
        assert_eq!(
            resp.status, 406,
            "text/event-stream-v2 is not text/event-stream; body: {}",
            resp.body
        );
        Ok(())
    })
}

/// RFC 9110 section 5.3 lets a client split a list header over several lines.
/// `Accept: application/json` and `Accept: text/event-stream` on separate
/// lines accept both media types, so `initialize` succeeds.
#[test]
fn accept_split_over_two_header_lines_is_read_as_one_list() -> Result<(), TestError> {
    with_loopback_server(|addr| {
        let resp = post_initialize_with_media_types(
            addr,
            &["application/json", "text/event-stream"],
            "application/json",
        )?;
        assert_eq!(
            resp.status, 200,
            "two Accept lines together accept both media types; body: {}",
            resp.body
        );
        Ok(())
    })
}

/// Media types are case-insensitive (RFC 9110 section 8.3.1) and may carry
/// parameters, so `Application/JSON; charset=utf-8` is JSON and `initialize`
/// succeeds.
#[test]
fn content_type_matches_without_regard_to_case_and_with_parameters() -> Result<(), TestError> {
    with_loopback_server(|addr| {
        let resp = post_initialize_with_media_types(
            addr,
            &[CANONICAL_ACCEPT],
            "Application/JSON; charset=utf-8",
        )?;
        assert_eq!(
            resp.status, 200,
            "Application/JSON; charset=utf-8 is application/json; body: {}",
            resp.body
        );
        Ok(())
    })
}

/// A `Content-Type` that only starts with `application/json` names a
/// different media type (`application/json-seq` is RFC 7464), so the body is
/// not read as JSON-RPC and the POST gets 415.
#[test]
fn a_content_type_that_only_starts_with_application_json_gets_415() -> Result<(), TestError> {
    with_loopback_server(|addr| {
        let resp =
            post_initialize_with_media_types(addr, &[CANONICAL_ACCEPT], "application/json-seq")?;
        assert_eq!(
            resp.status, 415,
            "application/json-seq is not application/json; body: {}",
            resp.body
        );
        Ok(())
    })
}

/// The control for the five tests above: the canonical headers sent through
/// the same helper get 200, so a refusal above comes from the header under
/// test and not from the helper.
#[test]
fn the_canonical_media_type_headers_through_the_same_helper_get_200() -> Result<(), TestError> {
    with_loopback_server(|addr| {
        let resp = post_initialize_with_media_types(addr, &[CANONICAL_ACCEPT], "application/json")?;
        assert_eq!(
            resp.status, 200,
            "the canonical pair is accepted; body: {}",
            resp.body
        );
        Ok(())
    })
}

// ── Teardown on every exit path ─────────────────────────────────────

/// Whether `pid` names a process that is still running (not reaped and not
/// a zombie), read from `ps`, which Linux and macOS both have.
///
/// `ps` prints nothing for a process that is gone. A zombie's state starts
/// with `Z`, and Linux's `X` is a process being torn down.
fn is_running(pid: u32) -> bool {
    std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .is_ok_and(|out| {
            let stat = String::from_utf8_lossy(&out.stdout);
            let stat = stat.trim();
            !stat.is_empty() && !stat.starts_with(['Z', 'X'])
        })
}

/// A server that `spawn_http` started is stopped when a panic unwinds out of
/// the test holding it, not only when the test reaches `shutdown`.
///
/// A failing assertion used to unwind past `shutdown(child)` and leave the
/// server running, reparented to PID 1. Each leaked server also kept every
/// file descriptor the test binary inherited, so on 2026-11-09 five of them
/// held the host's shared test-queue lock after their test run had ended.
#[test]
fn a_panic_in_the_test_still_stops_the_spawned_server() -> Result<(), TestError> {
    let (server, _addr) =
        spawn_http(&["--mcp-bind", "127.0.0.1:0"])?.ok_or("failed to start MCP HTTP server")?;
    let pid = server.id();
    assert!(is_running(pid), "the server runs before the panic");

    // The unwind runs on a thread of its own, which `join` reports as an
    // error, so it cannot end this test. `resume_unwind` starts it without
    // the panic hook, so a passing run prints no panic message.
    let unwound = std::thread::spawn(move || {
        let _held = server;
        std::panic::resume_unwind(Box::new("an assertion in the test failed"));
    })
    .join();
    assert!(unwound.is_err(), "the thread unwound");

    let leaked = is_running(pid);
    if leaked {
        // Stop it here so a red run leaks nothing. The handle was dropped
        // unreaped, so the pid is still this process's child and cannot have
        // been reused.
        let raw = libc::pid_t::try_from(pid)?;
        // SAFETY: kill(2) and waitpid(2) on an unreaped child of this
        // process; neither touches memory this code owns.
        unsafe {
            libc::kill(raw, libc::SIGKILL);
            libc::waitpid(raw, std::ptr::null_mut(), 0);
        }
    }
    assert!(!leaked, "the server outlived the panic that ended its test");
    Ok(())
}

/// A flag that writes its answer to stdout runs beside MCP over HTTP: the
/// JSON-RPC wire is a socket, so the stdio transport's refusal ("--mcp uses
/// stdout for the JSON-RPC wire") does not apply. The server comes up and
/// answers `initialize`.
#[test]
fn http_mcp_runs_beside_a_stdout_writing_flag() -> Result<(), TestError> {
    let (child, addr) =
        mcp::spawn_http_loopback(&["--json"])?.ok_or("MCP over HTTP with --json must start")?;
    let status = mcp::initialize_status(&addr, None);
    shutdown(child);
    assert_eq!(status?, 200, "the server must answer initialize");
    Ok(())
}

/// The stdio transport still refuses the same flag, exit 2, naming it.
#[test]
fn stdio_mcp_refuses_a_stdout_writing_flag_with_exit_2() -> Result<(), TestError> {
    let pcap = mcp::fixture("sip_call.pcap");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["--mcp", "-I"])
        .arg(&pcap)
        .arg("--json")
        .stdin(std::process::Stdio::null())
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("--mcp uses stdout for the JSON-RPC wire") && stderr.contains("--json"),
        "{stderr}"
    );
    Ok(())
}
