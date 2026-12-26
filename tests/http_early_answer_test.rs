// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

#![cfg(all(unix, feature = "api", feature = "mcp-http", feature = "metrics"))]
//! An answer sent before the request body is read, on every sipnab HTTP
//! listener, plain and over TLS: the REST API, its console, MCP over HTTP,
//! the fleet center (`sipnab fleet serve`) and the metrics endpoint.
//!
//! The client is the one a Python `requests` session is: it writes the head
//! and the body in separate writes, reads the answer, and reuses the
//! connection for its next request unless the answer says
//! `Connection: close`. Each test sends a request the listener refuses
//! before it reads the body (a missing token, a foreign `Host`, a method the
//! route does not take, a body over the limit and so on), then follows the
//! one safe rule in `support/early_answer.rs`: the answer says
//! `Connection: close` and the connection ends cleanly (a FIN, and
//! `close_notify` over TLS), or it does not, and the second request on the
//! same connection is answered as it should be.
//!
//! The success tests hold the other side: a request whose body the server
//! reads, and a refusal without a body, keep the connection open for the
//! next request, so the fix does not close connections it need not close.
//!
//! One test holds what the same serve loop does to a client that never ends
//! its request's headers: each listener closes the connection.
//!
//! The servers run as real processes; the client connects to loopback only.

#[path = "support/early_answer.rs"]
mod early_answer;

#[path = "support/tls_pki.rs"]
mod tls_pki;

#[path = "support/server.rs"]
mod api_server;

#[path = "support/mcp.rs"]
mod mcp_support;

#[path = "support/fleet_center.rs"]
mod fleet_support;

#[path = "support/headless_metrics.rs"]
mod headless_metrics;

use early_answer::{After, Body, Request, Wire, assert_safe, refuse_then_reuse};
use std::time::Duration;

type TestError = Box<dyn std::error::Error>;

/// The REST API's static key.
const API_KEY: &str = "early-answer-api-key";

/// The MCP bearer token.
const MCP_TOKEN: &str = "early-answer-mcp-token";

/// The metrics endpoint's Basic credentials, `user:password`.
const METRICS_AUTH: &str = "scraper:early-answer-pass";

/// The fleet center's signing key.
const FLEET_KEY: &str = "early-answer-fleet-center-signing-key-0123456789";

/// The body size vcon-server's reproduction used: larger than one read,
/// so the server cannot have it buffered when it answers.
const BODY: usize = 100 * 1024;

/// The bound on each read and write of the client.
fn timeout() -> Duration {
    Duration::from_secs(20)
}

/// A listener under test.
#[derive(Clone, Copy, Debug)]
enum Listener {
    /// `--api` with `--api-key`.
    Api,
    /// `--api --api-console` with `--api-key`.
    Console,
    /// `--api` with `--api-key` and a rate of one request per peer.
    ApiRateLimited,
    /// `--mcp --mcp-transport http` with `--mcp-token`.
    Mcp,
    /// `sipnab fleet serve`.
    Fleet,
    /// `--metrics` with `--metrics-auth`.
    Metrics,
}

/// A running listener: the process guard, the files it reads, its address
/// and how to reach it.
struct Served {
    /// Stops the process when dropped.
    _guard: Box<dyn std::any::Any>,
    /// The TLS files, removed when dropped.
    _pki: Option<tls_pki::TestPki>,
    /// The fleet center's key files, removed when dropped.
    _dir: Option<tempfile::TempDir>,
    /// `host:port`.
    addr: String,
    /// Plain or TLS.
    wire: Wire,
}

/// Kills a headless metrics run when dropped.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A file in `dir` holding `text`, mode 0600.
fn private_file(dir: &std::path::Path, name: &str, text: &str) -> Result<String, TestError> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    std::fs::write(&path, text)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(path.to_string_lossy().into_owned())
}

/// Start `listener`, over TLS when `tls` is set.
fn serve(listener: Listener, tls: bool) -> Result<Served, TestError> {
    let pki = if tls {
        Some(tls_pki::test_pki("early-answer")?)
    } else {
        None
    };
    let wire = pki
        .as_ref()
        .map_or(Wire::Plain, |p| Wire::Tls(p.ca.clone()));
    let tls_args = |cert: &'static str, key: &'static str| -> Vec<String> {
        pki.as_ref()
            .map(|p| p.args(cert, key).map(String::from).to_vec())
            .unwrap_or_default()
    };
    let mut dir = None;
    let (guard, addr): (Box<dyn std::any::Any>, String) = match listener {
        Listener::Api | Listener::Console | Listener::ApiRateLimited => {
            let mut args = vec!["--api-key".to_string(), API_KEY.to_string()];
            if matches!(listener, Listener::Console) {
                args.push("--api-console".to_string());
            }
            if matches!(listener, Listener::ApiRateLimited) {
                args.extend(["--api-rate-limit-per-peer".to_string(), "1".to_string()]);
            }
            args.extend(tls_args("--api-tls-cert", "--api-tls-key"));
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let srv = api_server::ApiServer::spawn_unsettled(&refs)?;
            let addr = srv.addr.clone();
            (Box::new(srv), addr)
        }
        Listener::Mcp => {
            let mut args = vec![
                "--mcp-bind".to_string(),
                "127.0.0.1:0".to_string(),
                "--mcp-token".to_string(),
                MCP_TOKEN.to_string(),
            ];
            args.extend(tls_args("--mcp-tls-cert", "--mcp-tls-key"));
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let (srv, addr) =
                mcp_support::spawn_http(&refs)?.ok_or("the MCP HTTP server starts")?;
            (Box::new(srv), addr)
        }
        Listener::Fleet => {
            let keys = tempfile::tempdir()?;
            let signing = private_file(keys.path(), "center.signing", FLEET_KEY)?;
            let store_key = fleet_support::store_key_file(keys.path())?;
            let store = keys.path().join("center.store");
            let mut args = vec![
                "--listen".to_string(),
                "127.0.0.1:0".to_string(),
                "--store".to_string(),
                store.to_string_lossy().into_owned(),
                "--store-key-file".to_string(),
                store_key.to_string_lossy().into_owned(),
                "--signing-key-file".to_string(),
                signing,
            ];
            args.extend(tls_args("--tls-cert", "--tls-key"));
            if !tls {
                args.push("--plain-http".to_string());
            }
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let center = fleet_support::Center::start(&refs)?;
            let addr = center.addr.clone();
            dir = Some(keys);
            (Box::new(center), addr)
        }
        Listener::Metrics => {
            let mut args = vec!["--metrics-auth".to_string(), METRICS_AUTH.to_string()];
            args.extend(tls_args("--metrics-tls-cert", "--metrics-tls-key"));
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let run = headless_metrics::HeadlessMetrics::spawn(
                std::path::Path::new(env!("CARGO_BIN_EXE_sipnab")),
                &refs,
                Duration::from_secs(30),
            )?;
            let addr = run.addr.clone();
            let headless_metrics::HeadlessMetrics { child, .. } = run;
            (Box::new(KillOnDrop(child)), addr)
        }
    };
    Ok(Served {
        _guard: guard,
        _pki: pki,
        _dir: dir,
        addr,
        wire,
    })
}

/// `Authorization` for the REST API.
fn api_auth() -> String {
    format!("Bearer {API_KEY}")
}

/// `Authorization` for MCP.
fn mcp_auth() -> String {
    format!("Bearer {MCP_TOKEN}")
}

/// `Authorization` for the fleet center: a token of `scope` signed with
/// [`FLEET_KEY`]. The center checks the token before it reads a body, so a
/// request that should reach the body carries one.
fn fleet_auth(scope: &str) -> String {
    let token = sipnab::auth::mint(
        FLEET_KEY.as_bytes(),
        "edge-a",
        chrono::Utc::now().timestamp() + 3600,
        sipnab::auth::AUDIENCE_API,
        scope,
    );
    format!("Bearer {token}")
}

/// `Authorization` for the metrics endpoint.
fn metrics_auth() -> String {
    use base64::Engine as _;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(METRICS_AUTH)
    )
}

/// The request each listener answers on a reused connection, and its status.
fn follow_up(listener: Listener) -> (Request, u16) {
    match listener {
        Listener::Api | Listener::Console | Listener::ApiRateLimited => {
            (Request::new("GET /health", Body::None), 200)
        }
        Listener::Mcp => (
            Request::new("GET /health", Body::None).header("Authorization", &mcp_auth()),
            200,
        ),
        // The members list without a token: a 401 is its right answer.
        Listener::Fleet => (Request::new("GET /v1/fleet/members", Body::None), 401),
        Listener::Metrics => (
            Request::new("GET /metrics", Body::None).header("Authorization", &metrics_auth()),
            200,
        ),
    }
}

/// Serve `listener`, send `first`, and hold the one safe rule with the
/// first answer's status `status`.
fn check(listener: Listener, tls: bool, first: Request, status: u16) -> Result<(), TestError> {
    let served = serve(listener, tls)?;
    if matches!(listener, Listener::ApiRateLimited) {
        spend_the_rate(&served)?;
    }
    let (second, second_status) = follow_up(listener);
    let what = format!("{listener:?} tls={tls} {}", first.line);
    let outcome = refuse_then_reuse(&served.addr, &served.wire, &first, &second, timeout())?;
    assert_safe(&what, outcome, status, second_status)?;
    Ok(())
}

/// Use the one request a rate-limited API allows this peer, on a
/// connection of its own.
fn spend_the_rate(served: &Served) -> Result<(), TestError> {
    let spend = Request::new("GET /v1/stats", Body::None).header("Authorization", &api_auth());
    let (second, _) = follow_up(Listener::Api);
    let outcome = refuse_then_reuse(&served.addr, &served.wire, &spend, &second, timeout())?;
    let first = outcome
        .first
        .map_err(|e| format!("the spending request: {e}"))?;
    assert_eq!(first.status, 200, "the first request is within the rate");
    Ok(())
}

/// Serve `listener`, send `first`, and require that the answer keeps the
/// connection open (no `Connection: close`) and that the second request on
/// it is answered: the success side, where nothing needs closing.
fn check_kept(listener: Listener, tls: bool, first: Request, status: u16) -> Result<(), TestError> {
    let served = serve(listener, tls)?;
    let (second, second_status) = follow_up(listener);
    let what = format!("{listener:?} tls={tls} {}", first.line);
    let outcome = refuse_then_reuse(&served.addr, &served.wire, &first, &second, timeout())?;
    let first_answer = outcome
        .first
        .map_err(|e| format!("{what}: no first answer: {e}"))?;
    assert_eq!(
        first_answer.status, status,
        "{what}: first answer\n{}",
        first_answer.head
    );
    assert!(
        !first_answer.says_close(),
        "{what}: a request whose body was read, or that had none, must keep the \
         connection:\n{}",
        first_answer.head
    );
    match outcome.after {
        Some(After::Answered(r)) => assert_eq!(
            r.status, second_status,
            "{what}: the second request on the kept connection\n{}",
            r.head
        ),
        other => return Err(format!("{what}: the kept connection failed: {other:?}").into()),
    }
    Ok(())
}

/// Serve `listener`, send `first` whose body is too large to drain, and
/// require only that the answer arrives with `status` and says
/// `Connection: close`: the server may not read a body of any size to
/// close cleanly, but it must tell the client not to reuse the connection.
fn check_says_close(
    listener: Listener,
    tls: bool,
    first: Request,
    status: u16,
) -> Result<(), TestError> {
    let served = serve(listener, tls)?;
    let (second, _) = follow_up(listener);
    let what = format!("{listener:?} tls={tls} {}", first.line);
    let outcome = refuse_then_reuse(&served.addr, &served.wire, &first, &second, timeout())?;
    let answer = outcome
        .first
        .map_err(|e| format!("{what}: no first answer: {e}"))?;
    assert_eq!(answer.status, status, "{what}:\n{}", answer.head);
    assert!(
        answer.says_close(),
        "{what}: an answer that leaves the body unread must say Connection: close:\n{}",
        answer.head
    );
    Ok(())
}

/// `POST /v1/persistence` with a JSON body of `body` and no token.
fn api_post_without_token(body: Body) -> Request {
    Request::new("POST /v1/persistence", body).header("Content-Type", "application/json")
}

/// `POST /v1/persistence` with the token and a JSON content type.
fn api_post_with_token(body: Body) -> Request {
    api_post_without_token(body).header("Authorization", &api_auth())
}

// ── Failure: the REST API refuses before it reads the body ──────────────

/// `401`: no token.
#[test]
fn api_plain_no_token() -> Result<(), TestError> {
    check(
        Listener::Api,
        false,
        api_post_without_token(Body::Length(BODY)),
        401,
    )
}

/// `401`: no token, over TLS.
#[test]
fn api_tls_no_token() -> Result<(), TestError> {
    check(
        Listener::Api,
        true,
        api_post_without_token(Body::Length(BODY)),
        401,
    )
}

/// `401`: a wrong token.
#[test]
fn api_plain_wrong_token() -> Result<(), TestError> {
    let req = api_post_without_token(Body::Length(BODY)).header("Authorization", "Bearer wrong");
    check(Listener::Api, false, req, 401)
}

/// `401`: a wrong token, over TLS.
#[test]
fn api_tls_wrong_token() -> Result<(), TestError> {
    let req = api_post_without_token(Body::Length(BODY)).header("Authorization", "Bearer wrong");
    check(Listener::Api, true, req, 401)
}

/// `403`: a `Host` not on the allowlist.
#[test]
fn api_plain_foreign_host() -> Result<(), TestError> {
    let req = api_post_with_token(Body::Length(BODY)).header("Host", "rebound.example.com");
    check(Listener::Api, false, req, 403)
}

/// `403`: a `Host` not on the allowlist, over TLS.
#[test]
fn api_tls_foreign_host() -> Result<(), TestError> {
    let req = api_post_with_token(Body::Length(BODY)).header("Host", "rebound.example.com");
    check(Listener::Api, true, req, 403)
}

/// `405`: a body sent to a route that takes only `GET`.
#[test]
fn api_plain_method_not_allowed() -> Result<(), TestError> {
    let req =
        Request::new("POST /v1/stats", Body::Length(BODY)).header("Authorization", &api_auth());
    check(Listener::Api, false, req, 405)
}

/// `405`, over TLS.
#[test]
fn api_tls_method_not_allowed() -> Result<(), TestError> {
    let req =
        Request::new("POST /v1/stats", Body::Length(BODY)).header("Authorization", &api_auth());
    check(Listener::Api, true, req, 405)
}

/// `404`: a body sent to a path no route serves.
#[test]
fn api_plain_unknown_path() -> Result<(), TestError> {
    let req = Request::new("POST /v1/no-such-route", Body::Length(BODY))
        .header("Authorization", &api_auth());
    check(Listener::Api, false, req, 404)
}

/// `404`, over TLS.
#[test]
fn api_tls_unknown_path() -> Result<(), TestError> {
    let req = Request::new("POST /v1/no-such-route", Body::Length(BODY))
        .header("Authorization", &api_auth());
    check(Listener::Api, true, req, 404)
}

/// `400`: a body that is not declared JSON, refused before it is read.
#[test]
fn api_plain_wrong_content_type() -> Result<(), TestError> {
    let req = Request::new("POST /v1/persistence", Body::Length(BODY))
        .header("Authorization", &api_auth())
        .header("Content-Type", "text/plain");
    check(Listener::Api, false, req, 400)
}

/// `400` for the content type, over TLS.
#[test]
fn api_tls_wrong_content_type() -> Result<(), TestError> {
    let req = Request::new("POST /v1/persistence", Body::Length(BODY))
        .header("Authorization", &api_auth())
        .header("Content-Type", "text/plain");
    check(Listener::Api, true, req, 400)
}

/// `400`: a password in the URL, refused before any route.
#[test]
fn api_plain_password_in_url() -> Result<(), TestError> {
    let req = Request::new("POST /v1/persistence?password=example", Body::Length(BODY))
        .header("Authorization", &api_auth())
        .header("Content-Type", "application/json");
    check(Listener::Api, false, req, 400)
}

/// `400` for a password in the URL, over TLS.
#[test]
fn api_tls_password_in_url() -> Result<(), TestError> {
    let req = Request::new("POST /v1/persistence?password=example", Body::Length(BODY))
        .header("Authorization", &api_auth())
        .header("Content-Type", "application/json");
    check(Listener::Api, true, req, 400)
}

/// `413`: a declared body over the 1 MiB limit, refused by its length.
#[test]
fn api_plain_body_over_the_limit() -> Result<(), TestError> {
    check(
        Listener::Api,
        false,
        api_post_with_token(Body::Length(1024 * 1024 + 1)),
        413,
    )
}

/// `413`, over TLS.
#[test]
fn api_tls_body_over_the_limit() -> Result<(), TestError> {
    check(
        Listener::Api,
        true,
        api_post_with_token(Body::Length(1024 * 1024 + 1)),
        413,
    )
}

/// `503`: over the per-peer rate, refused before the body is read.
#[test]
fn api_plain_over_the_rate() -> Result<(), TestError> {
    check(
        Listener::ApiRateLimited,
        false,
        api_post_with_token(Body::Length(BODY)),
        503,
    )
}

/// `503` for the rate, over TLS.
#[test]
fn api_tls_over_the_rate() -> Result<(), TestError> {
    check(
        Listener::ApiRateLimited,
        true,
        api_post_with_token(Body::Length(BODY)),
        503,
    )
}

// ── Failure: the console ─────────────────────────────────────────────────

/// `405`: a body sent to a console page.
#[test]
fn console_plain_method_not_allowed() -> Result<(), TestError> {
    check(
        Listener::Console,
        false,
        Request::new("POST /console/console.js", Body::Length(BODY)),
        405,
    )
}

/// `405` on the console, over TLS.
#[test]
fn console_tls_method_not_allowed() -> Result<(), TestError> {
    check(
        Listener::Console,
        true,
        Request::new("POST /console/console.js", Body::Length(BODY)),
        405,
    )
}

/// `403`: a console page asked for under a foreign `Host`.
#[test]
fn console_plain_foreign_host() -> Result<(), TestError> {
    let req =
        Request::new("POST /console/", Body::Length(BODY)).header("Host", "rebound.example.com");
    check(Listener::Console, false, req, 403)
}

/// `403` on the console, over TLS.
#[test]
fn console_tls_foreign_host() -> Result<(), TestError> {
    let req =
        Request::new("POST /console/", Body::Length(BODY)).header("Host", "rebound.example.com");
    check(Listener::Console, true, req, 403)
}

// ── Failure: MCP over HTTP ───────────────────────────────────────────────

/// `POST /mcp` with a JSON body of `body`.
fn mcp_post(body: Body) -> Request {
    Request::new("POST /mcp", body)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
}

/// `401`: no token.
#[test]
fn mcp_plain_no_token() -> Result<(), TestError> {
    check(Listener::Mcp, false, mcp_post(Body::Length(BODY)), 401)
}

/// `401`: no token, over TLS.
#[test]
fn mcp_tls_no_token() -> Result<(), TestError> {
    check(Listener::Mcp, true, mcp_post(Body::Length(BODY)), 401)
}

/// `401`: a wrong token.
#[test]
fn mcp_plain_wrong_token() -> Result<(), TestError> {
    check(
        Listener::Mcp,
        false,
        mcp_post(Body::Length(BODY)).header("Authorization", "Bearer wrong"),
        401,
    )
}

/// `401`: a wrong token, over TLS.
#[test]
fn mcp_tls_wrong_token() -> Result<(), TestError> {
    check(
        Listener::Mcp,
        true,
        mcp_post(Body::Length(BODY)).header("Authorization", "Bearer wrong"),
        401,
    )
}

/// `403`: a `Host` not on the allowlist.
#[test]
fn mcp_plain_foreign_host() -> Result<(), TestError> {
    let req = mcp_post(Body::Length(BODY))
        .header("Authorization", &mcp_auth())
        .header("Host", "rebound.example.com");
    check(Listener::Mcp, false, req, 403)
}

/// `403` on MCP, over TLS.
#[test]
fn mcp_tls_foreign_host() -> Result<(), TestError> {
    let req = mcp_post(Body::Length(BODY))
        .header("Authorization", &mcp_auth())
        .header("Host", "rebound.example.com");
    check(Listener::Mcp, true, req, 403)
}

/// `405`: a body sent to `/health`, which takes only `GET`.
#[test]
fn mcp_plain_method_not_allowed() -> Result<(), TestError> {
    let req = Request::new("POST /health", Body::Length(BODY)).header("Authorization", &mcp_auth());
    check(Listener::Mcp, false, req, 405)
}

/// `405` on MCP, over TLS.
#[test]
fn mcp_tls_method_not_allowed() -> Result<(), TestError> {
    let req = Request::new("POST /health", Body::Length(BODY)).header("Authorization", &mcp_auth());
    check(Listener::Mcp, true, req, 405)
}

// ── Failure: the fleet center ────────────────────────────────────────────

/// `413`: a member's declared batch over the 4 MiB ingest limit.
#[test]
fn fleet_plain_body_over_the_limit() -> Result<(), TestError> {
    let req = Request::new("POST /v1/fleet/ingest", Body::Length(4 * 1024 * 1024 + 1))
        .header("Content-Type", "application/x-ndjson")
        .header(
            "Authorization",
            &fleet_auth(sipnab::auth::SCOPE_FLEET_REPORT),
        );
    check(Listener::Fleet, false, req, 413)
}

/// `413` on the fleet center, over TLS.
#[test]
fn fleet_tls_body_over_the_limit() -> Result<(), TestError> {
    let req = Request::new("POST /v1/fleet/ingest", Body::Length(4 * 1024 * 1024 + 1))
        .header("Content-Type", "application/x-ndjson")
        .header(
            "Authorization",
            &fleet_auth(sipnab::auth::SCOPE_FLEET_REPORT),
        );
    check(Listener::Fleet, true, req, 413)
}

/// `401` before the body: an ingest without a token is refused from its
/// headers, the body unread.
#[test]
fn fleet_plain_no_token() -> Result<(), TestError> {
    let req = Request::new("POST /v1/fleet/ingest", Body::Length(BODY))
        .header("Content-Type", "application/x-ndjson");
    check(Listener::Fleet, false, req, 401)
}

/// `401` before the body on the fleet center, over TLS.
#[test]
fn fleet_tls_no_token() -> Result<(), TestError> {
    let req = Request::new("POST /v1/fleet/ingest", Body::Length(BODY))
        .header("Content-Type", "application/x-ndjson");
    check(Listener::Fleet, true, req, 401)
}

/// `405`: a reader's body sent to the members list.
#[test]
fn fleet_plain_method_not_allowed() -> Result<(), TestError> {
    check(
        Listener::Fleet,
        false,
        Request::new("POST /v1/fleet/members", Body::Length(BODY))
            .header("Authorization", &fleet_auth(sipnab::auth::SCOPE_INVENTORY)),
        405,
    )
}

/// `405` on the fleet center, over TLS.
#[test]
fn fleet_tls_method_not_allowed() -> Result<(), TestError> {
    check(
        Listener::Fleet,
        true,
        Request::new("POST /v1/fleet/members", Body::Length(BODY))
            .header("Authorization", &fleet_auth(sipnab::auth::SCOPE_INVENTORY)),
        405,
    )
}

/// `403`: a `Host` not on the allowlist.
#[test]
fn fleet_plain_foreign_host() -> Result<(), TestError> {
    let req = Request::new("POST /v1/fleet/ingest", Body::Length(BODY))
        .header("Host", "rebound.example.com");
    check(Listener::Fleet, false, req, 403)
}

/// `403` on the fleet center, over TLS.
#[test]
fn fleet_tls_foreign_host() -> Result<(), TestError> {
    let req = Request::new("POST /v1/fleet/ingest", Body::Length(BODY))
        .header("Host", "rebound.example.com");
    check(Listener::Fleet, true, req, 403)
}

// ── Failure: the metrics endpoint (one request per connection) ──────────

/// `401`: no credentials, with a body the endpoint never reads.
#[test]
fn metrics_plain_no_credentials() -> Result<(), TestError> {
    check(
        Listener::Metrics,
        false,
        Request::new("POST /metrics", Body::Length(BODY)),
        401,
    )
}

/// `401` on the metrics endpoint, over TLS.
#[test]
fn metrics_tls_no_credentials() -> Result<(), TestError> {
    check(
        Listener::Metrics,
        true,
        Request::new("POST /metrics", Body::Length(BODY)),
        401,
    )
}

/// `404`: another path, with credentials and a body.
#[test]
fn metrics_plain_unknown_path() -> Result<(), TestError> {
    let req =
        Request::new("POST /other", Body::Length(BODY)).header("Authorization", &metrics_auth());
    check(Listener::Metrics, false, req, 404)
}

/// `404` on the metrics endpoint, over TLS.
#[test]
fn metrics_tls_unknown_path() -> Result<(), TestError> {
    let req =
        Request::new("POST /other", Body::Length(BODY)).header("Authorization", &metrics_auth());
    check(Listener::Metrics, true, req, 404)
}

// ── Success: a read body, or no body, keeps the connection ──────────────

/// A JSON body the API reads and accepts: the connection stays open.
#[test]
fn api_plain_a_read_body_keeps_the_connection() -> Result<(), TestError> {
    let req = Request::new("POST /v1/persistence", Body::None)
        .header("Authorization", &api_auth())
        .header("Content-Type", "application/json");
    check_kept(
        Listener::Api,
        false,
        with_json(req, r#"{"enabled": false}"#),
        200,
    )
}

/// The same over TLS.
#[test]
fn api_tls_a_read_body_keeps_the_connection() -> Result<(), TestError> {
    let req = Request::new("POST /v1/persistence", Body::None)
        .header("Authorization", &api_auth())
        .header("Content-Type", "application/json");
    check_kept(
        Listener::Api,
        true,
        with_json(req, r#"{"enabled": false}"#),
        200,
    )
}

/// A refusal of a request without a body keeps the connection.
#[test]
fn api_plain_a_bodiless_refusal_keeps_the_connection() -> Result<(), TestError> {
    check_kept(
        Listener::Api,
        false,
        Request::new("GET /v1/stats", Body::None),
        401,
    )
}

/// The same over TLS.
#[test]
fn api_tls_a_bodiless_refusal_keeps_the_connection() -> Result<(), TestError> {
    check_kept(
        Listener::Api,
        true,
        Request::new("GET /v1/stats", Body::None),
        401,
    )
}

/// An authorized `GET` keeps the connection.
#[test]
fn api_plain_an_answered_get_keeps_the_connection() -> Result<(), TestError> {
    let req = Request::new("GET /v1/stats", Body::None).header("Authorization", &api_auth());
    check_kept(Listener::Api, false, req, 200)
}

/// The same over TLS.
#[test]
fn api_tls_an_answered_get_keeps_the_connection() -> Result<(), TestError> {
    let req = Request::new("GET /v1/stats", Body::None).header("Authorization", &api_auth());
    check_kept(Listener::Api, true, req, 200)
}

/// A console page keeps the connection.
#[test]
fn console_plain_a_page_keeps_the_connection() -> Result<(), TestError> {
    check_kept(
        Listener::Console,
        false,
        Request::new("GET /console/console.js", Body::None),
        200,
    )
}

/// MCP's `/health` refused without a token keeps the connection.
#[test]
fn mcp_plain_a_bodiless_refusal_keeps_the_connection() -> Result<(), TestError> {
    check_kept(
        Listener::Mcp,
        false,
        Request::new("GET /health", Body::None),
        401,
    )
}

/// The same over TLS.
#[test]
fn mcp_tls_a_bodiless_refusal_keeps_the_connection() -> Result<(), TestError> {
    check_kept(
        Listener::Mcp,
        true,
        Request::new("GET /health", Body::None),
        401,
    )
}

/// An MCP `initialize`, whose body is read, keeps the connection.
#[test]
fn mcp_plain_initialize_keeps_the_connection() -> Result<(), TestError> {
    let req = mcp_post(Body::None).header("Authorization", &mcp_auth());
    let body = mcp_support::initialize_payload().to_string();
    check_kept(Listener::Mcp, false, with_json(req, &body), 200)
}

/// A member's ingest whose body is read and refused (`400`, not a record)
/// keeps the connection.
#[test]
fn fleet_plain_a_read_body_keeps_the_connection() -> Result<(), TestError> {
    let req = Request::new("POST /v1/fleet/ingest", Body::None)
        .header("Content-Type", "application/x-ndjson")
        .header(
            "Authorization",
            &fleet_auth(sipnab::auth::SCOPE_FLEET_REPORT),
        );
    check_kept(Listener::Fleet, false, with_json(req, "{}\n"), 400)
}

/// The same over TLS.
#[test]
fn fleet_tls_a_read_body_keeps_the_connection() -> Result<(), TestError> {
    let req = Request::new("POST /v1/fleet/ingest", Body::None)
        .header("Content-Type", "application/x-ndjson")
        .header(
            "Authorization",
            &fleet_auth(sipnab::auth::SCOPE_FLEET_REPORT),
        );
    check_kept(Listener::Fleet, true, with_json(req, "{}\n"), 400)
}

/// A scrape of the metrics endpoint is answered and the connection ends
/// cleanly, as its one-request design says.
#[test]
fn metrics_plain_a_scrape_closes_cleanly() -> Result<(), TestError> {
    let req = Request::new("GET /metrics", Body::None).header("Authorization", &metrics_auth());
    check(Listener::Metrics, false, req, 200)
}

/// The same over TLS: `close_notify`, then the end of the stream.
#[test]
fn metrics_tls_a_scrape_closes_cleanly() -> Result<(), TestError> {
    let req = Request::new("GET /metrics", Body::None).header("Authorization", &metrics_auth());
    check(Listener::Metrics, true, req, 200)
}

/// `req` carrying `json` as its body, head and body in one write. The
/// support client writes a filler body, so a JSON body goes through the
/// fixed-content path of [`early_answer::Request::with_body`].
fn with_json(req: Request, json: &str) -> Request {
    req.with_body(json.as_bytes())
}

// ── Failure: a request that never ends ───────────────────────────────────

/// The REST API, MCP and the fleet center each close a connection whose
/// headers never end. The three wait at the same time, for the real limit of
/// 30 seconds: this holds that each listener has it, and the tests of
/// `http_serve` hold how it works.
#[test]
fn a_client_that_never_ends_its_headers_is_closed_by_each_listener() -> Result<(), TestError> {
    use std::io::{ErrorKind, Read as _, Write as _};
    /// A close before this has another cause than the limit.
    const EARLIEST: Duration = Duration::from_secs(15);
    /// Reached only when the listener has no limit.
    const LATEST: Duration = Duration::from_secs(90);
    let mut clients = Vec::new();
    for listener in [Listener::Api, Listener::Mcp, Listener::Fleet] {
        let served = serve(listener, false)?;
        let mut sock = std::net::TcpStream::connect(&served.addr)?;
        sock.set_read_timeout(Some(LATEST))?;
        sock.write_all(b"GET /health HTTP/1.1\r\nHost:")?;
        clients.push((listener, served, sock, std::time::Instant::now()));
    }
    for (listener, _served, mut sock, sent) in clients {
        let mut raw = Vec::new();
        match sock.read_to_end(&mut raw) {
            Ok(_) => {}
            // A close with bytes unread is a reset.
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
            Err(e) => return Err(format!("{listener:?} kept the connection: {e}").into()),
        }
        let waited = sent.elapsed();
        assert!(
            waited >= EARLIEST,
            "{listener:?} closed after {waited:?}, before the limit"
        );
        let answer = String::from_utf8_lossy(&raw);
        assert!(
            !answer.contains(" 200 "),
            "{listener:?} answered a request that never ended: {answer}"
        );
    }
    Ok(())
}

// ── Edge: how the body arrives ───────────────────────────────────────────

/// A refusal with `Content-Length: 0` has nothing unread, and keeps the
/// connection.
#[test]
fn api_plain_an_empty_body_keeps_the_connection() -> Result<(), TestError> {
    check_kept(
        Listener::Api,
        false,
        api_post_without_token(Body::Length(0)),
        401,
    )
}

/// The same over TLS.
#[test]
fn api_tls_an_empty_body_keeps_the_connection() -> Result<(), TestError> {
    check_kept(
        Listener::Api,
        true,
        api_post_without_token(Body::Length(0)),
        401,
    )
}

/// A one-byte body, sent apart from the head.
#[test]
fn api_plain_a_one_byte_body() -> Result<(), TestError> {
    check(
        Listener::Api,
        false,
        api_post_without_token(Body::Length(1)),
        401,
    )
}

/// A one-byte body, over TLS.
#[test]
fn api_tls_a_one_byte_body() -> Result<(), TestError> {
    check(
        Listener::Api,
        true,
        api_post_without_token(Body::Length(1)),
        401,
    )
}

/// A small body in the same write as the head.
#[test]
fn api_plain_a_body_in_the_head_write() -> Result<(), TestError> {
    check(
        Listener::Api,
        false,
        api_post_without_token(Body::LengthOneWrite(512)),
        401,
    )
}

/// The same over TLS.
#[test]
fn api_tls_a_body_in_the_head_write() -> Result<(), TestError> {
    check(
        Listener::Api,
        true,
        api_post_without_token(Body::LengthOneWrite(512)),
        401,
    )
}

/// A chunked body.
#[test]
fn api_plain_a_chunked_body() -> Result<(), TestError> {
    check(
        Listener::Api,
        false,
        api_post_without_token(Body::Chunked(BODY)),
        401,
    )
}

/// A chunked body, over TLS.
#[test]
fn api_tls_a_chunked_body() -> Result<(), TestError> {
    check(
        Listener::Api,
        true,
        api_post_without_token(Body::Chunked(BODY)),
        401,
    )
}

/// `Expect: 100-continue`: the refusal comes before the body is sent.
#[test]
fn api_plain_expect_continue() -> Result<(), TestError> {
    check(
        Listener::Api,
        false,
        api_post_without_token(Body::ExpectContinue(BODY)),
        401,
    )
}

/// The same over TLS.
#[test]
fn api_tls_expect_continue() -> Result<(), TestError> {
    check(
        Listener::Api,
        true,
        api_post_without_token(Body::ExpectContinue(BODY)),
        401,
    )
}

/// A body just under the 1 MiB limit, refused for its token.
#[test]
fn api_plain_a_body_at_the_limit() -> Result<(), TestError> {
    check(
        Listener::Api,
        false,
        api_post_without_token(Body::Length(1024 * 1024)),
        401,
    )
}

/// The same over TLS.
#[test]
fn api_tls_a_body_at_the_limit() -> Result<(), TestError> {
    check(
        Listener::Api,
        true,
        api_post_without_token(Body::Length(1024 * 1024)),
        401,
    )
}

/// A declared body far over the drain bound, of which a little more than
/// the route's 1 MiB limit is sent: the route reads to its limit and refuses
/// the rest, which is not read. The answer must still arrive and say
/// `Connection: close`.
#[test]
fn api_plain_a_huge_declared_body_says_close() -> Result<(), TestError> {
    let body = Body::Partial {
        declared: 64 * 1024 * 1024,
        sent: 1024 * 1024 + 64 * 1024,
    };
    check_says_close(Listener::Api, false, api_post_with_token(body), 413)
}

/// The same over TLS.
#[test]
fn api_tls_a_huge_declared_body_says_close() -> Result<(), TestError> {
    let body = Body::Partial {
        declared: 64 * 1024 * 1024,
        sent: 1024 * 1024 + 64 * 1024,
    };
    check_says_close(Listener::Api, true, api_post_with_token(body), 413)
}

/// A chunked body sent to MCP without a token.
#[test]
fn mcp_plain_a_chunked_body() -> Result<(), TestError> {
    check(Listener::Mcp, false, mcp_post(Body::Chunked(BODY)), 401)
}

/// A chunked body a reader sent to the fleet center's members list.
#[test]
fn fleet_plain_a_chunked_body() -> Result<(), TestError> {
    check(
        Listener::Fleet,
        false,
        Request::new("POST /v1/fleet/members", Body::Chunked(BODY))
            .header("Authorization", &fleet_auth(sipnab::auth::SCOPE_INVENTORY)),
        405,
    )
}
