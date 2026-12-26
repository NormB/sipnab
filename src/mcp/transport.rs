// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Transports for the MCP server.
//!
//! Stdio mode wires the JSON-RPC stream over `stdin`/`stdout`. HTTP mode
//! mounts an axum service at `/mcp` and accepts Streamable-HTTP requests;
//! both modes share the same `SipnabMcp` server.
//!
//! # Stdio invariant (Gotcha 1)
//!
//! `stdout` is the protocol wire. Any `println!`/`eprintln!` or stray
//! non-tracing logging in this process would corrupt the protocol stream.
//! The tracing-subscriber initializer in `app::bootstrap::init_logging`
//! (`with_writer(stderr)`) is the project-wide guarantee; the
//! `tests/parse_path_test.rs` JSON determinism check picks up regressions.
//!
//! # HTTP transport security (Gotcha 2)
//!
//! - Default bind is `127.0.0.1:8731` (D18 localhost-default).
//! - Non-loopback bind without bearer token is refused.
//! - Bearer tokens verified via `auth::TokenVerifier` (signed `s1.` tokens
//!   with expiry/rotation/revocation, plus constant-time static-secret
//!   fallback).
//! - An address that keeps presenting bad tokens is locked out with a
//!   doubling backoff (`super::login_throttle`).
//!
//! # Discovery (RFC 9728 / RFC 6750)
//!
//! Every `401` carries a `WWW-Authenticate: Bearer` challenge, and — when
//! `--mcp-resource-url` names the public URL — a `resource_metadata` parameter
//! pointing at an OAuth 2.0 protected-resource metadata document served
//! unauthenticated at the well-known path.
//!
//! Discovery only. sipnab neither issues nor validates OAuth access tokens: it
//! verifies its own HMAC and static bearer tokens exactly as it always has, and
//! the metadata document deliberately advertises no `authorization_servers`,
//! because a client that followed one would come back holding a token this
//! server cannot accept.

use super::server::SipnabMcp;
use rmcp::ServiceExt;

/// Run an MCP server over stdio. Returns when the client disconnects.
///
/// # Arguments
///
/// * `server` — the fully-configured tool server to expose.
///
/// # Errors
///
/// Propagates rmcp transport errors from the initial handshake
/// (`serve`) or from the serving task (`waiting`).
///
/// # Side effects
///
/// Takes over the process's `stdin`/`stdout` as the JSON-RPC wire and
/// reads/writes them until the client closes stdin — nothing else in the
/// process may print to stdout while this runs.
///
/// # Shutdown
///
/// This function handles no signals, deliberately: it returns when the
/// transport ends, and the caller (`app::servers::Prepared::run`) then sets
/// `mcp_stdio_done`. Process exit is the batch loop's job, because the MCP
/// server shares the process with a capture that also has to be stopped.
///
/// That split is worth stating because it hid a leak. This function returning
/// was treated as "the process will now exit", and for a file capture it did:
/// the source drains, the packet loop ends, and the keep-alive loop sees the
/// flag. Under a LIVE capture the packet loop never ends on its own, so the
/// flag was set and nothing ever read it — every disconnected client left a
/// process behind, still capturing. The packet loop now checks the same flag
/// and requests shutdown; see `app::batch::run`.
pub async fn serve_stdio(server: SipnabMcp) -> anyhow::Result<()> {
    // Standard output is the protocol wire. When it cannot be written,
    // tokio's stdout (std's underneath) reports every reply as written, and
    // the client waits for answers that never come: refuse instead.
    if let Some(why) = crate::output::stdout::unwritable() {
        let e = crate::output::stdout::refusal(why);
        crate::output::stdout::say_failed(&e);
        return Err(e.into());
    }
    // A confirmed `shutdown_server` stops the process only once its reply is
    // on stdout; see `super::stop`.
    let stop = super::stop::StopAfterReply::new(crate::signals::request_shutdown);
    let server = server.with_stop_after_reply(stop.clone());
    let transport = super::stop::StopAfterReplyTransport::new(
        rmcp::transport::async_rw::AsyncRwTransport::new_server(
            tokio::io::stdin(),
            tokio::io::stdout(),
        ),
        stop,
    );
    let service = server.serve(transport).await?;
    service.waiting().await?;
    Ok(())
}

/// Streamable-HTTP transport: axum router, bearer-token guard middleware,
/// and the `bind_http` / `serve_http` entry points re-exported at the module
/// root.
#[cfg(feature = "mcp-http")]
mod http {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use axum::Router;
    use axum::extract::Request;
    use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
    use axum::middleware::{self, Next};
    use axum::response::{IntoResponse, Response};
    use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService,
    };

    use super::SipnabMcp;
    use crate::auth::{TokenVerifier, VerifierConfig};
    use crate::host_allowlist::HostAllowlist;
    use crate::mcp::login_throttle::LoginThrottle;

    /// The well-known URI path suffix [RFC 9728 section 3](https://www.rfc-editor.org/rfc/rfc9728.html#section-3) registers for OAuth 2.0
    /// protected-resource metadata, with its leading `/.well-known/`.
    ///
    /// Not configurable. [RFC 9728 section 3](https://www.rfc-editor.org/rfc/rfc9728.html#section-3) permits an application to register its own suffix,
    /// but also says the default "is the right choice for general-purpose OAuth
    /// protected resources", and a client that has to be told which suffix to
    /// try has learned nothing discovery did not already owe it.
    const WELL_KNOWN_PREFIX: &str = "/.well-known/oauth-protected-resource";

    /// The protection space named in every challenge ([RFC 9110 section 11.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-11.5)).
    ///
    /// A constant, and deliberately uninformative: the realm is echoed to an
    /// unauthenticated caller, so it names the program and nothing about the
    /// deployment, the capture, or the credential.
    const REALM: &str = "sipnab";

    /// [RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1) error code for a credential that was presented and failed
    /// verification — expired, revoked, forged, or minted for the other
    /// audience. One code for all of them on purpose: telling an attacker
    /// *which* turns the challenge into an oracle.
    const ERROR_INVALID_TOKEN: &str = "invalid_token";

    /// Human-readable companion to [`ERROR_INVALID_TOKEN`] ([RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1)
    /// `error_description`, US-ASCII). Constant, so it can carry no detail
    /// about the presented token.
    const ERROR_DESCRIPTION: &str = "The access token is invalid or has expired";

    /// The public identity of this MCP server, as an OAuth 2.0 protected
    /// resource (RFC 9728).
    ///
    /// Built once at startup from `--mcp-resource-url` so a malformed value is
    /// a startup failure rather than a per-request surprise, and so the derived
    /// strings — the well-known path, the absolute metadata URL, the
    /// `WWW-Authenticate` parameter — are computed from the identifier exactly
    /// once. They are three renderings of one fact, and deriving each at its
    /// own call site is how they would come to disagree.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ProtectedResource {
        /// RFC 9728 `resource`: the normalized resource identifier, with any
        /// terminating slash removed per [RFC 9728 section 3.1](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1).
        resource: String,
        /// Path the metadata document is published at, e.g.
        /// `/.well-known/oauth-protected-resource/mcp`.
        path: String,
        /// Absolute URL of that document — the `resource_metadata` value
        /// [RFC 9728 section 5.1](https://www.rfc-editor.org/rfc/rfc9728.html#section-5.1) puts in the challenge.
        metadata_url: String,
    }

    impl ProtectedResource {
        /// Validate a public URL and derive the RFC 9728 identifiers from it.
        ///
        /// # Arguments
        ///
        /// * `raw` — the `--mcp-resource-url` value: the absolute URL clients
        ///   reach this server at, e.g. `https://sipnab.example.com/mcp`.
        ///
        /// # Errors
        ///
        /// Rejects anything that is not an absolute `http`/`https` URL, and
        /// anything carrying userinfo, a query, or a fragment — none of which
        /// a resource identifier has any use for, and each of which would make
        /// the derived well-known path ambiguous. The path is held to an
        /// unreserved-character charset for the same reason: the derived route
        /// is registered verbatim with axum, whose path syntax gives `{`, `}`
        /// and `*` their own meaning.
        ///
        /// Also rejects a value whose challenge parameter would not be a legal
        /// header value. That check cannot fire given the rules above, which is
        /// exactly why it is here rather than assumed: it fails at startup if
        /// one of them is ever loosened.
        pub fn parse(raw: &str) -> anyhow::Result<Self> {
            // Checked before parsing rather than after: `http::Uri` treats a
            // fragment as part of the path, so `https://h/mcp#x` would
            // otherwise reach the charset check and be reported as a bad path
            // character instead of as the thing it is.
            if raw.contains('#') {
                anyhow::bail!(
                    "--mcp-resource-url {raw:?}: a resource identifier carries \
                     no fragment"
                );
            }
            let uri: Uri = raw
                .parse()
                .map_err(|e| anyhow::anyhow!("--mcp-resource-url {raw:?}: {e}"))?;
            let Some(scheme) = uri.scheme_str() else {
                anyhow::bail!(
                    "--mcp-resource-url {raw:?}: must be an absolute URL \
                     including the scheme, e.g. https://sipnab.example.com/mcp"
                );
            };
            if !matches!(scheme, "http" | "https") {
                anyhow::bail!("--mcp-resource-url {raw:?}: scheme must be http or https");
            }
            let Some(authority) = uri.authority() else {
                anyhow::bail!("--mcp-resource-url {raw:?}: must name a host");
            };
            if authority.as_str().contains('@') {
                anyhow::bail!(
                    "--mcp-resource-url {raw:?}: a resource identifier carries \
                     no credentials"
                );
            }
            if uri.query().is_some() {
                anyhow::bail!("--mcp-resource-url {raw:?}: a resource identifier carries no query");
            }
            // RFC 9728 §3.1: "any terminating slash (/) following the host
            // component MUST be removed before inserting /.well-known/".
            let path = uri.path().trim_end_matches('/');
            let ok = path.is_empty()
                || path.split('/').skip(1).all(|seg| {
                    !seg.is_empty()
                        && seg
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
                });
            if !ok {
                anyhow::bail!(
                    "--mcp-resource-url {raw:?}: path segments must be \
                     non-empty and use only letters, digits, '-', '.' and '_'"
                );
            }
            let origin = format!("{scheme}://{}", authority.as_str().to_ascii_lowercase());
            let resource = format!("{origin}{path}");
            let metadata_path = format!("{WELL_KNOWN_PREFIX}{path}");
            let metadata_url = format!("{origin}{metadata_path}");
            let probe = Self {
                resource,
                path: metadata_path,
                metadata_url,
            };
            HeaderValue::from_str(&probe.challenge_with(None)).map_err(|e| {
                anyhow::anyhow!("--mcp-resource-url {raw:?}: unusable in a challenge header: {e}")
            })?;
            Ok(probe)
        }

        /// The metadata document [RFC 9728 section 2](https://www.rfc-editor.org/rfc/rfc9728.html#section-2) describes, as JSON.
        ///
        /// Served unauthenticated, so the interesting question is what it
        /// leaves out. It names no bind address, no `Host` allowlist, no token,
        /// no signing-key material, no capture and no version — nothing an
        /// unauthenticated caller could not already state itself, except the
        /// scope names, which [RFC 9728 section 7.2](https://www.rfc-editor.org/rfc/rfc9728.html#section-7.2) exists to permit ("the list of scopes the
        /// resource server is willing to disclose that it supports").
        ///
        /// `authorization_servers` is absent, and its absence is a decision
        /// rather than an omission: [RFC 9728 section 2](https://www.rfc-editor.org/rfc/rfc9728.html#section-2) makes the field OPTIONAL precisely for
        /// resources whose authorization servers "will not be enumerable", and
        /// sipnab has none — it validates its own bearer tokens, so a client
        /// sent to fetch one elsewhere would return holding a credential this
        /// server rejects.
        fn document(&self) -> serde_json::Value {
            serde_json::json!({
                "resource": self.resource,
                "resource_name": "sipnab MCP server",
                "scopes_supported": [
                    crate::auth::SCOPE_FULL,
                    crate::auth::SCOPE_READ,
                    crate::auth::SCOPE_ACTIONS,
                    crate::auth::SCOPE_ADMIN
                ],
                "bearer_methods_supported": ["header"],
                "resource_documentation": "https://sipnab.com/docs/mcp-deploy/",
            })
        }

        /// The `WWW-Authenticate` value for this resource, with an optional
        /// RFC 6750 error code.
        fn challenge_with(&self, error: Option<&str>) -> String {
            format!(
                "{}, resource_metadata=\"{}\"",
                bare_challenge(error),
                self.metadata_url
            )
        }
    }

    /// The `WWW-Authenticate` value used when no resource identifier is
    /// configured.
    ///
    /// Still a complete challenge: [RFC 9110 section 15.5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2) makes the header mandatory
    /// on any 401, and [RFC 6750 section 3](https://www.rfc-editor.org/rfc/rfc6750.html#section-3) requires the `Bearer` scheme to be "followed
    /// by one or more auth-param values" — so `realm` is emitted even when
    /// there is nothing to discover. [RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1) is why `error` is optional
    /// here rather than always present: a request that "lacks any
    /// authentication information" SHOULD NOT be answered with an error code.
    fn bare_challenge(error: Option<&str>) -> String {
        match error {
            Some(code) => {
                format!(
                    "Bearer realm=\"{REALM}\", error=\"{code}\", \
                     error_description=\"{ERROR_DESCRIPTION}\""
                )
            }
            None => format!("Bearer realm=\"{REALM}\""),
        }
    }

    /// HTTP-server context passed through axum middleware.
    #[derive(Clone)]
    struct McpHttpState {
        /// Bearer-token verifier (signed tokens + static secrets + revocation).
        /// When unconfigured (no signing keys, no static secret) auth is
        /// disabled — only allowed when bind is loopback.
        verifier: Arc<TokenVerifier>,
        /// Public identity published for discovery, when `--mcp-resource-url`
        /// supplied one. `None` narrows the challenge to `realm` and mounts no
        /// well-known route.
        resource: Option<Arc<ProtectedResource>>,
        /// Failed bearer logins by client address, and the lockouts they
        /// earn. Consulted only while a verifier is configured.
        throttle: Arc<LoginThrottle>,
    }

    impl McpHttpState {
        /// A `401` carrying the challenge this deployment can honestly make.
        ///
        /// Built here rather than at the two rejection sites so that the reject
        /// paths cannot drift apart: whichever one fires, the response differs
        /// only in the RFC 6750 error code.
        fn unauthorized(&self, error: Option<&str>) -> Response {
            let value = match &self.resource {
                Some(r) => r.challenge_with(error),
                None => bare_challenge(error),
            };
            // Infallible for every value this builds — `REALM`, the error
            // constants and a `ProtectedResource` are all validated ASCII — and
            // a challenge that could not be rendered must still leave a 401
            // rather than fall through to the handler.
            let mut resp = StatusCode::UNAUTHORIZED.into_response();
            if let Ok(header) = HeaderValue::from_str(&value) {
                resp.headers_mut()
                    .insert(axum::http::header::WWW_AUTHENTICATE, header);
            }
            resp
        }
    }

    /// The `429` a locked-out client gets, with `Retry-After` in whole
    /// seconds, rounded up so a client that waits that long is let in.
    fn locked_out(wait: std::time::Duration) -> Response {
        let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed logins from this address; retry later\n",
        )
            .into_response();
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, HeaderValue::from(secs));
        resp
    }

    /// How the auth layer admitted this request — stamped into the request's
    /// extensions so the audit line in `call_tool` can attribute the call and
    /// the per-tool scope check can enforce it.
    ///
    /// The rmcp HTTP service folds the request's `http::request::Parts` into
    /// the per-request MCP `Extensions`, which is the only channel from this
    /// middleware to the tool dispatch layer. Without this stamp the audit
    /// log could name the socket but not whether a credential was presented —
    /// and "came from 10.0.0.9" and "proved it holds the token" are different
    /// claims. The distinction is recorded HERE because after this middleware
    /// returns, nothing downstream can re-derive it: the Authorization header
    /// is gone by design (never forwarded into tool code).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum McpAuth {
        /// A bearer token was presented and verified. `scope` is the claim
        /// the token carried ([`crate::auth::SCOPE_FULL`] when the payload
        /// omits it, and always `full` for static secrets, which carry no
        /// claims). Carried here because dispatch enforces it per TOOL — the
        /// middleware cannot, since the tool name is inside a JSON-RPC body
        /// it does not parse.
        BearerVerified {
            /// The verified token's scope claim.
            scope: String,
            /// The verified token's `id` claim, so the audit line can name
            /// WHICH credential made the call rather than only that one
            /// verified. `None` for a static shared secret, which carries no
            /// claims and so has no id — recorded as absent, never as a
            /// blank id that would read like a real one.
            ///
            /// Stamped here for the same reason `scope` is: after this
            /// middleware returns, the `Authorization` header is gone by
            /// design and nothing downstream can re-derive it.
            token_id: Option<String>,
        },
        /// No verifier is configured (loopback-only mode): the request was
        /// admitted without credentials. This is implicitly FULL access — the
        /// boundary there is network position (only a local process can reach
        /// the socket), and narrowing it would break every existing loopback
        /// deployment that has no tokens configured at all.
        Unauthenticated,
    }

    /// Bearer-token guard. On loopback with no auth configured the request
    /// passes; otherwise the `Authorization: Bearer` header is required and
    /// verified (signed token or static secret, constant-time).
    ///
    /// The guard admits ANY valid token for the MCP audience regardless of
    /// its scope, and stamps the accepted scope into the request. Scope is
    /// enforced per tool at dispatch (`call_tool`), not here: a read-scoped
    /// agent must still be able to initialize and list tools, and the tool
    /// name lives inside a JSON-RPC body this middleware never parses.
    ///
    /// # Arguments
    ///
    /// * `state` — shared verifier state installed on the router.
    /// * `headers` — request headers searched for `Authorization: Bearer`.
    /// * `request` / `next` — the guarded request and the rest of the
    ///   middleware chain.
    ///
    /// # Returns
    ///
    /// The downstream response on success; `401 UNAUTHORIZED` when a token
    /// is required but missing, malformed, expired, or revoked.
    ///
    /// Every rejection carries a `WWW-Authenticate` challenge, and the two
    /// rejections are told apart the way [RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1) tells them apart: a
    /// request with no bearer credentials at all "lacks any authentication
    /// information" and SHOULD NOT be answered with an error code, while one
    /// that presented a token which failed verification is `invalid_token`.
    /// Both are still `401`, and both still admit nothing.
    ///
    /// A client address that keeps presenting tokens that fail is locked out
    /// ([`crate::mcp::login_throttle`]): while it is, every request from it
    /// gets `429` with `Retry-After`, before the credential is read. A
    /// request with no credential is not counted as a failure.
    async fn auth_layer(
        axum::extract::State(state): axum::extract::State<McpHttpState>,
        headers: HeaderMap,
        mut request: axum::extract::Request,
        next: Next,
    ) -> Response {
        let auth = if state.verifier.is_unconfigured() {
            McpAuth::Unauthenticated
        } else {
            // The socket's address, never a forwarding header a client
            // writes. Both serve paths stamp it; without it the request is
            // still verified, only not counted.
            let peer = request
                .extensions()
                .get::<axum::extract::ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0.ip());
            let now = std::time::Instant::now();
            if let Some(wait) = peer.and_then(|ip| state.throttle.locked_for(ip, now)) {
                return locked_out(wait);
            }
            let Some(provided) = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
            else {
                return state.unauthorized(None);
            };
            let Some(accepted) = state
                .verifier
                .verify_claims(provided, chrono::Utc::now().timestamp())
            else {
                if let Some(lock) = peer.and_then(|ip| state.throttle.record_failure(ip, now)) {
                    // The throttle counts an IPv6 client as its /64; say so.
                    let counted = match lock.peer {
                        std::net::IpAddr::V4(v4) => v4.to_string(),
                        std::net::IpAddr::V6(v6) => format!("{v6}/64"),
                    };
                    if lock.shared {
                        tracing::warn!(
                            "MCP HTTP locked out every address it does not track, {} among \
                             them, for {}s after {} failed bearer logins: more addresses are \
                             failing than [limits] max_tracked_peers holds",
                            counted,
                            lock.duration.as_secs(),
                            lock.failures
                        );
                    } else {
                        tracing::warn!(
                            "MCP HTTP locked out {} for {}s after {} failed bearer logins",
                            counted,
                            lock.duration.as_secs(),
                            lock.failures
                        );
                    }
                }
                return state.unauthorized(Some(ERROR_INVALID_TOKEN));
            };
            if let Some(ip) = peer {
                state.throttle.record_success(ip);
            }
            McpAuth::BearerVerified {
                scope: accepted.scope,
                token_id: accepted.id,
            }
        };
        // Stamped AFTER the reject paths: a request that reaches the tools
        // always carries exactly one admission record, and a rejected one
        // never does.
        request.extensions_mut().insert(auth);
        next.run(request).await
    }

    /// Refuse a request whose `Host` is not on `hosts`, in the plain-text
    /// shape rmcp's own check answered with (`403`, or `400` for a missing or
    /// malformed `Host`), naming `--mcp-allowed-host`.
    async fn host_layer(hosts: &HostAllowlist, req: Request, next: Next) -> Response {
        let verdict = hosts.check(
            req.headers()
                .get(axum::http::header::HOST)
                .map(HeaderValue::as_bytes),
            req.uri()
                .authority()
                .map(axum::http::uri::Authority::as_str),
        );
        match verdict {
            Ok(()) => next.run(req).await,
            Err(rejection) => {
                tracing::warn!(
                    "MCP HTTP refused a request by its Host header \
                     (possible DNS rebinding): {rejection:?}"
                );
                (
                    StatusCode::from_u16(rejection.status()).unwrap_or(StatusCode::FORBIDDEN),
                    rejection.message("--mcp-allowed-host"),
                )
                    .into_response()
            }
        }
    }

    /// The HTTPS configuration `--mcp-tls-cert` / `--mcp-tls-key` ask for, or
    /// `None` for plain HTTP.
    ///
    /// Called when the run starts, before anything listens, so a bad file is
    /// a startup error naming it rather than a line logged from the server
    /// thread. The files are read by `crate::tls_files::server_config`, the
    /// reader the REST API, the metrics endpoint and the HEP listener use.
    ///
    /// # Errors
    ///
    /// Only one of the two flags; an unreadable file; no certificate; no
    /// private key; a key every user can read; or a key that is not the
    /// certificate's. Also client-certificate settings that contradict each
    /// other or need TLS that is not configured (`--mcp-tls-client-ca`,
    /// `--mcp-tls-client-auth`), or a client CA file that cannot be read,
    /// holds no certificate, or any user can write. Each names the file or
    /// flag at fault.
    ///
    /// # Side effects
    ///
    /// Reads and stats both files.
    pub fn mcp_tls_config(
        first_file: Option<&str>,
        second_file: Option<&str>,
        client_auth: &crate::config::ClientCertAuth,
    ) -> anyhow::Result<Option<Arc<rustls::ServerConfig>>> {
        if let Some(problem) =
            crate::cli::tls_pair_problem(crate::cli::MCP_TLS_FLAGS, first_file, second_file)
        {
            anyhow::bail!(problem);
        }
        if let Err(problem) = crate::cli::client_auth_problem(
            crate::cli::MCP_CLIENT_AUTH_LABELS,
            client_auth,
            first_file.is_some() && second_file.is_some(),
        ) {
            anyhow::bail!(problem);
        }
        let (Some(chain), Some(pem)) = (first_file, second_file) else {
            return Ok(None);
        };
        crate::tls_listener::https_config(
            (std::path::Path::new(chain), std::path::Path::new(pem)),
            crate::cli::MCP_TLS_FLAGS,
            client_auth,
            "MCP TLS",
        )
        .map(Some)
    }

    /// Apply the bind policy and bind the MCP HTTP listener, on the caller's
    /// thread.
    ///
    /// Separate from [`serve_http`] so a refused or busy bind is a startup
    /// error the operator reads before anything else starts. Bound inside the
    /// servers thread, it was logged from there, and with MCP over HTTP now
    /// serving beside the TUI that log line is never seen: the operator gets
    /// a TUI with no MCP and no reason. The REST API binds the same way, in
    /// `crate::output::api::prepare_listener`.
    ///
    /// # Arguments
    ///
    /// * `bind` — socket address to listen on (default `127.0.0.1:8731`).
    /// * `auth_config` — the bearer guard's configuration; unconfigured auth
    ///   is accepted only on a loopback bind.
    /// * `serves_tls` — whether [`serve_http`] will be handed a TLS
    ///   configuration.
    /// * `plain_http` — the plain HTTP the listener may serve without one.
    ///
    /// # Errors
    ///
    /// The bind is non-loopback with no auth configured, or with neither TLS
    /// nor `plain_http` allowing it, or the listener cannot bind or be made
    /// non-blocking. The message names the address.
    ///
    /// # Side effects
    ///
    /// Binds a TCP listener; logs a warning when it serves plain HTTP.
    pub fn bind_http(
        bind: SocketAddr,
        auth_config: &VerifierConfig,
        serves_tls: bool,
        plain_http: crate::plain_http::PlainHttp,
    ) -> anyhow::Result<std::net::TcpListener> {
        refuse_unsafe_bind(bind, auth_config, serves_tls, plain_http)?;
        let listener = std::net::TcpListener::bind(bind)
            .map_err(|e| anyhow::anyhow!("MCP HTTP cannot bind {bind}: {e}"))?;
        // tokio's `from_std` requires the listener to be non-blocking already.
        listener.set_nonblocking(true).map_err(|e| {
            anyhow::anyhow!("MCP HTTP cannot configure the listener on {bind}: {e}")
        })?;
        Ok(listener)
    }

    /// Run an MCP server over Streamable HTTP on a listener from
    /// [`bind_http`]: mounts `/mcp` plus `/health`, applies the bearer-token
    /// guard middleware, and serves until the process-wide shutdown flag
    /// trips.
    ///
    /// # Arguments
    ///
    /// * `server` — the tool server; cloned per HTTP session.
    /// * `listener` — the bound, non-blocking listener from [`bind_http`].
    /// * `auth_config` — signing keys / static secrets for the bearer guard.
    /// * `extra_allowed_hosts` — `--mcp-allowed-host` additions to the
    ///   Host-header allowlist ([`crate::host_allowlist`]: loopback names and
    ///   the bound address by default); a literal `*` disables the check.
    /// * `resource` — the validated `--mcp-resource-url`, when one was given.
    ///   `Some` mounts the RFC 9728 metadata document and adds
    ///   `resource_metadata` to every challenge; `None` leaves both off.
    /// * `tls` — from [`mcp_tls_config`]: `Some` serves HTTPS only on the
    ///   listener, as the REST API does; `None` serves plain HTTP.
    /// * `max_tracked_peers` — `[limits] max_tracked_peers`: how many client
    ///   addresses the failed-login lockout tracks.
    ///
    /// # Errors
    ///
    /// Fails when the listener cannot join the tokio runtime.
    ///
    /// # Side effects
    ///
    /// Owns the listener, serves HTTP until shutdown within the limits of
    /// [`crate::http_serve::Door`], logs the bound address and Host
    /// allowlist, and polls the process-wide shutdown flag every 200 ms.
    pub async fn serve_http(
        server: SipnabMcp,
        listener: std::net::TcpListener,
        auth_config: VerifierConfig,
        extra_allowed_hosts: Vec<String>,
        resource: Option<ProtectedResource>,
        tls: Option<Arc<rustls::ServerConfig>>,
        max_tracked_peers: usize,
    ) -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let actual = listener.local_addr()?;

        let state = McpHttpState {
            verifier: Arc::new(TokenVerifier::new(auth_config)),
            resource: resource.map(Arc::new),
            throttle: Arc::new(LoginThrottle::new(max_tracked_peers)),
        };
        // The bound address: the allowlist reads only its IP, which is the
        // one `--mcp-bind` named.
        let hosts = host_allowlist(actual, &extra_allowed_hosts);
        let mcp_router = mcp_router(server, state, hosts)?;

        if tls.is_some() {
            tracing::info!(
                "MCP HTTP serves HTTPS only ({}, ALPN http/1.1)",
                crate::tls_files::served_versions(crate::tls_files::active_rules())
            );
        }
        tracing::info!("MCP HTTP server listening on {actual}");
        crate::http_serve::serve(
            crate::http_serve::Door::of(crate::listener_drops::Listener::Mcp, 0),
            listener,
            tls,
            mcp_router,
            shutdown_requested(),
        )
        .await;
        Ok(())
    }

    /// Refuse a bind the server must not start on, and warn about one it may
    /// start on but should not be left on.
    ///
    /// # Errors
    ///
    /// The bind is non-loopback and no authentication is configured, or it
    /// has neither TLS nor `plain_http` allowing it.
    ///
    /// # Side effects
    ///
    /// Logs a warning when the listener serves plain HTTP.
    fn refuse_unsafe_bind(
        bind: SocketAddr,
        auth_config: &VerifierConfig,
        serves_tls: bool,
        plain_http: crate::plain_http::PlainHttp,
    ) -> anyhow::Result<()> {
        // Refuse a non-loopback bind without authentication.
        if !bind.ip().is_loopback() && auth_config.is_unconfigured() {
            anyhow::bail!(
                "MCP HTTP refuses to start: --mcp-bind {bind} is non-loopback \
                 but no --mcp-token / --mcp-token-file / SIPNAB_MCP_TOKEN / \
                 --mcp-signing-key / --mcp-signing-key-file / \
                 SIPNAB_MCP_SIGNING_KEY was supplied. Bind 127.0.0.1, or supply \
                 one of them."
            );
        }
        plain_http
            .check(crate::plain_http::HttpListener::Mcp, bind, serves_tls)
            .map_err(anyhow::Error::msg)
    }

    /// The Host-header allowlist for `bind` plus the operator's additions,
    /// logged as it takes effect.
    fn host_allowlist(bind: SocketAddr, extra_allowed_hosts: &[String]) -> Arc<HostAllowlist> {
        // The Host allowlist is sipnab's own (crate::host_allowlist), shared
        // with the REST API so the two servers answer DNS rebinding with one
        // rule. rmcp's copy is switched off (see `mcp_router`) because it
        // does not know the bound address, and a request it would refuse is
        // refused by the layer below before it gets here.
        let hosts = Arc::new(HostAllowlist::new(bind, extra_allowed_hosts));
        if hosts.is_disabled() {
            tracing::warn!(
                "MCP HTTP host-header check disabled via --mcp-allowed-host '*' \
                 — pair this with a network-level source-IP allowlist."
            );
        } else {
            tracing::info!("MCP HTTP allowed Host headers: {:?}", hosts.describe());
        }
        hosts
    }

    /// The whole MCP HTTP router: `/mcp` and `/health` behind the bearer
    /// guard, the protected-resource metadata document outside it, and the
    /// Host check around everything. The guard also bounds the request body.
    ///
    /// # Errors
    ///
    /// The protected-resource metadata document does not serialize to JSON.
    fn mcp_router(
        server: SipnabMcp,
        state: McpHttpState,
        hosts: Arc<HostAllowlist>,
    ) -> anyhow::Result<Router> {
        // rmcp's Host allowlist is switched off -- an empty list is rmcp's
        // "allow all" -- because sipnab's own runs as the outermost layer.
        let mut http_config = StreamableHttpServerConfig::default();
        http_config.allowed_hosts.clear();
        // The body `read_whole_body` hands it is within the bound already;
        // said here as well so the two cannot differ.
        http_config.max_request_body_bytes = MAX_BODY_BYTES;

        let mcp_service: StreamableHttpService<SipnabMcp, LocalSessionManager> =
            StreamableHttpService::new(
                move || Ok(server.clone()),
                Arc::new(LocalSessionManager::default()),
                http_config,
            );

        let mcp_router = Router::new()
            .nest_service("/mcp", mcp_service)
            .route("/health", axum::routing::get(|| async { "ok" }))
            // Inside the guard: only an admitted client's body is read.
            .route_layer(middleware::from_fn(|req: Request, next: Next| {
                read_whole_body(BODY_READ_TIMEOUT, req, next)
            }))
            .route_layer(middleware::from_fn_with_state(state.clone(), auth_layer));

        // The metadata document is UNAUTHENTICATED by design — a client fetches
        // it precisely because it does not yet hold a credential (RFC 9728 §5,
        // steps 2-4). That is why it is registered HERE and not above: axum
        // applies `route_layer` only to routes declared before the call, so
        // this line's POSITION is the whole of the exemption. Moving it up
        // would put the bearer guard back in front of the one document whose
        // purpose is to be readable without one; moving `route_layer` down
        // would strip the guard from `/mcp` and `/health` instead, and both
        // mistakes look like working code.
        let mcp_router = match &state.resource {
            Some(r) => with_resource_metadata(mcp_router, r)?,
            None => mcp_router,
        };

        Ok(mcp_router
            // Outermost: a request from a rebound name is refused before the
            // bearer guard, so it learns nothing about the credential it
            // lacks, and before any route, the metadata document included.
            .layer(middleware::from_fn(move |req: Request, next: Next| {
                let hosts = Arc::clone(&hosts);
                async move { host_layer(&hosts, req, next).await }
            }))
            .with_state(state))
    }

    /// The largest JSON-RPC request the endpoint reads. The longest ones
    /// carry a vCon document or a list of Call-IDs, far below this.
    const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

    /// How long a client may take to send a request's body: what the REST
    /// API gives a whole request.
    const BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    /// Read the request's body within [`MAX_BODY_BYTES`] and `limit`, then
    /// hand the request on: `413` for a longer body, before any of it is read
    /// when `Content-Length` says so, and `408` for one that does not arrive.
    ///
    /// The body only, never the answer: the streamable HTTP transport keeps
    /// answers open for server-sent events.
    async fn read_whole_body(limit: std::time::Duration, req: Request, next: Next) -> Response {
        let (parts, body) = req.into_parts();
        let declared = parts
            .headers
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| crate::early_answer::content_length(v.as_bytes()));
        if declared.is_some_and(|n| n > MAX_BODY_BYTES as u64) {
            return too_large();
        }
        match tokio::time::timeout(limit, axum::body::to_bytes(body, MAX_BODY_BYTES)).await {
            Ok(Ok(bytes)) => {
                next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
                    .await
            }
            // Past the bound, or a client that went away, which reads no
            // answer.
            Ok(Err(_)) => too_large(),
            Err(_) => (
                StatusCode::REQUEST_TIMEOUT,
                "The request body did not arrive in time.\n",
            )
                .into_response(),
        }
    }

    /// The answer to a body longer than [`MAX_BODY_BYTES`].
    fn too_large() -> Response {
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("The request body is longer than {MAX_BODY_BYTES} bytes.\n"),
        )
            .into_response()
    }

    /// Mount the RFC 9728 protected-resource metadata document for `r` on
    /// `router`. The caller decides where in the router it goes, because the
    /// position is what keeps it outside the bearer guard.
    ///
    /// # Errors
    ///
    /// The document does not serialize to JSON.
    fn with_resource_metadata(
        router: Router<McpHttpState>,
        r: &ProtectedResource,
    ) -> anyhow::Result<Router<McpHttpState>> {
        // Serialized once. The document is a constant for the lifetime of
        // the process — every field comes from startup configuration — so
        // re-rendering it per request would only add a way for two
        // responses to differ.
        let body = serde_json::to_string(&r.document())
            .map_err(|e| anyhow::anyhow!("protected-resource metadata is not JSON: {e}"))?;
        tracing::info!(
            "MCP HTTP publishing OAuth protected-resource metadata for {} at {}",
            r.resource,
            r.path
        );
        Ok(router.route(
            &r.path,
            axum::routing::get(move || {
                let body = body.clone();
                // RFC 9728 §3.2: "a JSON object using the application/json
                // content type".
                async move {
                    (
                        [(
                            axum::http::header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        )],
                        body,
                    )
                }
            }),
        ))
    }

    /// Resolve once the project-wide shutdown flag is set, polling it every
    /// 200 ms.
    async fn shutdown_requested() {
        // Poll the project-wide shutdown flag.
        while !crate::signals::shutdown_requested() {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }

    /// Middleware-level tests for `auth_layer`: what gets admitted, what gets
    /// 401, and — the part dispatch depends on — exactly what admission
    /// record is stamped into the request. Driven with `oneshot` requests
    /// against a probe route that echoes the stamp back, so the assertions
    /// are on the record downstream code actually receives, not on the
    /// middleware's internals.
    #[cfg(test)]
    mod tests {
        use super::*;
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        /// Any error a test can return; `?` converts into it.
        type TestError = Box<dyn std::error::Error>;

        /// A body sent in this many halves of [`MAX_BODY_BYTES`]; `None` is
        /// one that never arrives.
        struct Halves(Option<usize>);

        impl futures_core::Stream for Halves {
            type Item = Result<Vec<u8>, std::io::Error>;
            fn poll_next(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                use std::task::Poll;
                match self.0 {
                    None => Poll::Pending,
                    Some(0) => Poll::Ready(None),
                    Some(left) => {
                        self.0 = Some(left - 1);
                        Poll::Ready(Some(Ok(vec![b' '; MAX_BODY_BYTES / 2])))
                    }
                }
            }
        }

        /// The body is read within its size and its time, whatever the
        /// request says of it, and handed on whole.
        #[tokio::test]
        async fn a_request_body_is_bounded_in_size_and_time() -> Result<(), TestError> {
            let router = Router::new()
                .fallback(|body: axum::body::Bytes| async move { body.len().to_string() })
                .layer(middleware::from_fn(|req: Request<Body>, next: Next| {
                    read_whole_body(std::time::Duration::from_millis(100), req, next)
                }));
            for (what, length, halves, status) in [
                ("at the limit", None, Some(2), StatusCode::OK),
                (
                    "chunked, past it",
                    None,
                    Some(3),
                    StatusCode::PAYLOAD_TOO_LARGE,
                ),
                (
                    "declared, past it",
                    Some(MAX_BODY_BYTES + 1),
                    None,
                    StatusCode::PAYLOAD_TOO_LARGE,
                ),
                ("never sent", Some(10), None, StatusCode::REQUEST_TIMEOUT),
            ] {
                let body = Body::from_stream(Halves(halves));
                let mut request = Request::builder().method("POST").uri("/");
                if let Some(length) = length {
                    request = request.header("content-length", length);
                }
                let answer = router.clone().oneshot(request.body(body)?).await?;
                assert_eq!(answer.status(), status, "{what}");
            }
            Ok(())
        }

        /// A library caller of `mcp_tls_config` gets the same refusal of
        /// client-certificate settings the startup check gives the binary.
        #[test]
        fn mcp_tls_config_refuses_a_mode_without_a_client_ca() {
            let setting = crate::config::ClientCertAuth {
                ca: None,
                mode: Some(crate::config::ClientAuthMode::Required),
            };
            let err = mcp_tls_config(None, None, &setting)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(
                err.starts_with("--mcp-tls-client-auth required needs --mcp-tls-client-ca"),
                "{err}"
            );
        }

        /// The reported case: an unreadable `--mcp-tls-key` is refused with
        /// the flag, the path and the operating system's reason in the
        /// message itself, not only in an error chain a plain `{}` drops.
        #[test]
        fn mcp_tls_config_names_the_flag_path_and_reason_for_an_unreadable_key()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let (cert, _) = crate::tls_files::self_signed_pair(dir.path())?;
            let absent = dir.path().join("absent.key");
            let err = mcp_tls_config(
                cert.to_str(),
                absent.to_str(),
                &crate::config::ClientCertAuth::default(),
            )
            .err()
            .ok_or("an unreadable key must be refused")?
            .to_string();
            assert!(err.contains("--mcp-tls-key"), "names the flag: {err}");
            assert!(
                err.contains(&*absent.to_string_lossy()),
                "names the path: {err}"
            );
            assert!(err.contains("No such file or directory"), "says why: {err}");
            Ok(())
        }

        /// The certificate is named by its own flag, not the key's.
        #[test]
        fn mcp_tls_config_names_the_cert_flag_for_an_unreadable_cert() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let (_, key) = crate::tls_files::self_signed_pair(dir.path())?;
            let absent = dir.path().join("absent.pem");
            let err = mcp_tls_config(
                absent.to_str(),
                key.to_str(),
                &crate::config::ClientCertAuth::default(),
            )
            .err()
            .ok_or("an unreadable certificate must be refused")?
            .to_string();
            assert!(err.starts_with("--mcp-tls-cert: "), "names the flag: {err}");
            assert!(
                err.contains(&*absent.to_string_lossy()),
                "names the path: {err}"
            );
            assert!(err.contains("No such file or directory"), "says why: {err}");
            Ok(())
        }

        /// Test signing key shared between minting and the router's verifier.
        ///
        /// Minted at runtime rather than pasted -- see
        /// `crate::test_material` for why a literal here is a security alert
        /// on the default branch.
        fn key() -> &'static [u8] {
            crate::test_material::key_bytes("mcp-transport-signing")
        }

        /// Echo the stamped admission record, so tests assert on what a
        /// downstream consumer would actually see.
        ///
        /// A token id renders as a third segment, and a credential that has
        /// none renders as two — the same rule the audit line follows, so a
        /// build that stamped a blank id could not pass by looking absent.
        async fn probe(axum::Extension(auth): axum::Extension<McpAuth>) -> String {
            match auth {
                McpAuth::BearerVerified {
                    scope,
                    token_id: Some(id),
                } => format!("bearer:{scope}:{id}"),
                McpAuth::BearerVerified {
                    scope,
                    token_id: None,
                } => format!("bearer:{scope}"),
                McpAuth::Unauthenticated => "unauthenticated".to_string(),
            }
        }

        /// A probe router behind `auth_layer` with the given verifier config
        /// and no published resource identifier.
        fn router(config: VerifierConfig) -> Router {
            router_with(config, None)
        }

        /// A probe router behind `auth_layer` with an optional published
        /// resource identifier, so the challenge can be inspected both ways.
        fn router_with(config: VerifierConfig, resource: Option<ProtectedResource>) -> Router {
            let state = McpHttpState {
                verifier: Arc::new(TokenVerifier::new(config)),
                resource: resource.map(Arc::new),
                throttle: Arc::new(LoginThrottle::new(16)),
            };
            Router::new()
                .route("/probe", axum::routing::get(probe))
                .route_layer(middleware::from_fn_with_state(state.clone(), auth_layer))
                .with_state(state)
        }

        /// The `WWW-Authenticate` value of a response, or `""` when absent.
        ///
        /// Absent renders as the empty string rather than panicking so a
        /// failing assertion reports what the challenge WAS — "expected
        /// `Bearer …`, got `\"\"`" locates a missing header, where a panic
        /// inside the helper only says the helper ran.
        fn challenge_of(resp: &Response) -> String {
            resp.headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        }

        /// A GET /probe request with an optional bearer token.
        fn probe_request(bearer: Option<&str>) -> Result<Request<Body>, TestError> {
            let mut builder = Request::builder().uri("/probe");
            if let Some(token) = bearer {
                builder =
                    builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
            }
            Ok(builder
                .body(Body::empty())
                .map_err(|e| format!("build request: {e:?}"))?)
        }

        /// Collect a response body into a UTF-8 string.
        async fn body_string(resp: Response) -> Result<String, TestError> {
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| format!("collect body: {e:?}"))?
                .to_bytes();
            Ok(String::from_utf8(bytes.to_vec()).map_err(|e| format!("utf8: {e:?}"))?)
        }

        /// A `read`-scoped token is ADMITTED and stamped with its scope AND
        /// the id it was minted with.
        ///
        /// This is the middleware half of per-tool scoping: the old guard
        /// demanded `full` from every request, so a read token could not even
        /// initialize. Admission and authorization are now different layers —
        /// the middleware proves the credential, dispatch decides per tool.
        ///
        /// The id rides along because this is the last place it exists: the
        /// `Authorization` header is never forwarded past this layer, so a
        /// stamp that drops the id leaves the audit record unable to say which
        /// credential made the call.
        #[tokio::test]
        async fn a_read_scoped_token_is_admitted_and_stamped_with_its_scope_and_id()
        -> Result<(), TestError> {
            let app = router(VerifierConfig {
                signing_keys: vec![key().to_vec()],
                audience: crate::auth::AUDIENCE_MCP.to_string(),
                ..Default::default()
            });
            let token = crate::auth::mint(
                key(),
                "agent",
                chrono::Utc::now().timestamp() + 3600,
                crate::auth::AUDIENCE_MCP,
                crate::auth::SCOPE_READ,
            );
            let resp = app
                .oneshot(probe_request(Some(&token))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(body_string(resp).await?, "bearer:read:agent");
            Ok(())
        }

        /// A full token (which omits the scope claim) and a static secret
        /// (which cannot carry one) both stamp `full` — and they differ on the
        /// id: the token names itself, the static secret has none to name.
        #[tokio::test]
        async fn full_tokens_and_static_secrets_stamp_full() -> Result<(), TestError> {
            let app = router(VerifierConfig {
                signing_keys: vec![key().to_vec()],
                static_keys: vec!["legacy-static".to_string()],
                audience: crate::auth::AUDIENCE_MCP.to_string(),
                ..Default::default()
            });
            let token = crate::auth::mint(
                key(),
                "ops",
                chrono::Utc::now().timestamp() + 3600,
                crate::auth::AUDIENCE_MCP,
                crate::auth::SCOPE_FULL,
            );
            let resp = app
                .clone()
                .oneshot(probe_request(Some(&token))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(body_string(resp).await?, "bearer:full:ops");

            let resp = app
                .oneshot(probe_request(Some("legacy-static"))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                body_string(resp).await?,
                "bearer:full",
                "a static secret carries no claims, so it stamps no id — the \
                 absence is the record, not a blank one"
            );
            Ok(())
        }

        /// A non-loopback bind with no authentication is refused with the two
        /// ways out — a loopback bind, or a token or signing key — and no
        /// reference to an internal planning document.
        #[test]
        fn an_unauthenticated_public_bind_is_refused_with_its_remedies() -> Result<(), TestError> {
            let bind: SocketAddr = "0.0.0.0:8812".parse()?;
            let Err(refusal) = refuse_unsafe_bind(
                bind,
                &VerifierConfig::default(),
                false,
                crate::plain_http::PlainHttp::default(),
            ) else {
                return Err("an unauthenticated 0.0.0.0 bind was accepted".into());
            };
            let text = refusal.to_string();
            for wanted in [
                "--mcp-bind 0.0.0.0:8812",
                "127.0.0.1",
                "--mcp-token",
                "--mcp-signing-key",
            ] {
                assert!(text.contains(wanted), "missing {wanted:?}: {text}");
            }
            for internal in ["D18", "plan"] {
                assert!(!text.contains(internal), "names {internal:?}: {text}");
            }
            Ok(())
        }

        /// With a verifier configured, a missing or invalid token is 401 and
        /// the probe never runs — no admission record is ever stamped on a
        /// rejected request.
        #[tokio::test]
        async fn missing_or_invalid_tokens_are_rejected_before_the_stamp() -> Result<(), TestError>
        {
            let app = router(VerifierConfig {
                signing_keys: vec![key().to_vec()],
                audience: crate::auth::AUDIENCE_MCP.to_string(),
                ..Default::default()
            });
            let resp = app
                .clone()
                .oneshot(probe_request(None)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

            let resp = app
                .oneshot(probe_request(Some("not-a-real-token"))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            Ok(())
        }

        /// A GET /probe from `peer`, as the serve loop stamps the socket
        /// address, with an optional bearer token.
        fn probe_from(peer: [u8; 4], bearer: Option<&str>) -> Result<Request<Body>, TestError> {
            let mut req = probe_request(bearer)?;
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(SocketAddr::from((peer, 40000))));
            Ok(req)
        }

        /// Past its free failed logins an address is locked out: even a good
        /// token from it gets `429` with `Retry-After`, while another address
        /// with the same token is admitted. Requests with no credential never
        /// count, so a client's discovery round trip cannot lock it out.
        #[tokio::test]
        async fn repeated_bad_tokens_lock_the_address_out() -> Result<(), TestError> {
            use crate::mcp::login_throttle::FREE_FAILURES;
            let app = router(guarded());
            let good = crate::auth::mint(
                key(),
                "agent",
                chrono::Utc::now().timestamp() + 3600,
                crate::auth::AUDIENCE_MCP,
                crate::auth::SCOPE_FULL,
            );
            let attacker = [192, 0, 2, 66];
            for _ in 0..3 * FREE_FAILURES {
                let resp = app
                    .clone()
                    .oneshot(probe_from(attacker, None)?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no credential");
            }
            for _ in 0..=FREE_FAILURES {
                let resp = app
                    .clone()
                    .oneshot(probe_from(attacker, Some("guess"))?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "a counted guess");
            }
            let resp = app
                .clone()
                .oneshot(probe_from(attacker, Some(&good))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                resp.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "a locked-out address is refused even with a good token"
            );
            assert_eq!(
                resp.headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some("1"),
                "the first lockout is one second"
            );
            let resp = app
                .oneshot(probe_from([192, 0, 2, 7], Some(&good))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "another address is not locked"
            );
            Ok(())
        }

        /// A good login clears the address's failures, so a client that
        /// mistyped its token a few times keeps all its free failures.
        #[tokio::test]
        async fn a_good_login_resets_the_failure_count() -> Result<(), TestError> {
            use crate::mcp::login_throttle::FREE_FAILURES;
            let app = router(guarded());
            let good = crate::auth::mint(
                key(),
                "agent",
                chrono::Utc::now().timestamp() + 3600,
                crate::auth::AUDIENCE_MCP,
                crate::auth::SCOPE_FULL,
            );
            let client = [192, 0, 2, 9];
            for round in 0..3 {
                for _ in 0..FREE_FAILURES {
                    let resp = app
                        .clone()
                        .oneshot(probe_from(client, Some("typo"))?)
                        .await
                        .map_err(|e| format!("oneshot: {e:?}"))?;
                    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "round {round}");
                }
                let resp = app
                    .clone()
                    .oneshot(probe_from(client, Some(&good))?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                assert_eq!(resp.status(), StatusCode::OK, "round {round}");
            }
            Ok(())
        }

        /// With no verifier configured (loopback-only mode), the request is
        /// admitted and stamped `Unauthenticated` — which dispatch treats as
        /// full access, because the boundary there is network position.
        #[tokio::test]
        async fn unconfigured_verifier_stamps_unauthenticated() -> Result<(), TestError> {
            let app = router(VerifierConfig::default());
            let resp = app
                .oneshot(probe_request(None)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(body_string(resp).await?, "unauthenticated");
            Ok(())
        }

        /// A verifier config that requires a token, for the challenge tests.
        fn guarded() -> VerifierConfig {
            VerifierConfig {
                signing_keys: vec![key().to_vec()],
                audience: crate::auth::AUDIENCE_MCP.to_string(),
                ..Default::default()
            }
        }

        /// [RFC 9728 section 3.1](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1)'s two worked examples, verbatim.
        ///
        /// The spec gives the answers, so this asserts against THEM rather
        /// than against the derivation: `https://resource.example.com` is
        /// queried at `GET /.well-known/oauth-protected-resource` and
        /// `https://resource.example.com/resource1` at
        /// `GET /.well-known/oauth-protected-resource/resource1`.
        #[test]
        fn the_rfc9728_worked_examples_derive_the_paths_the_rfc_prints() -> Result<(), TestError> {
            let bare = ProtectedResource::parse("https://resource.example.com")
                .map_err(|e| format!("parse: {e:?}"))?;
            assert_eq!(bare.path, "/.well-known/oauth-protected-resource");
            assert_eq!(bare.resource, "https://resource.example.com");
            assert_eq!(
                bare.metadata_url,
                "https://resource.example.com/.well-known/oauth-protected-resource"
            );

            let with_path = ProtectedResource::parse("https://resource.example.com/resource1")
                .map_err(|e| format!("parse: {e:?}"))?;
            assert_eq!(
                with_path.path,
                "/.well-known/oauth-protected-resource/resource1"
            );
            assert_eq!(with_path.resource, "https://resource.example.com/resource1");
            Ok(())
        }

        /// [RFC 9728 section 3.1](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1): "any terminating slash (/) following the host component MUST
        /// be removed before inserting /.well-known/". Both the identifier and
        /// the derived path have to lose it, and a slash after a real path
        /// segment is the case that would otherwise leave an empty segment in
        /// the middle of the route.
        #[test]
        fn a_terminating_slash_is_removed_before_the_well_known_insert() -> Result<(), TestError> {
            for (raw, resource, path) in [
                (
                    "https://resource.example.com/",
                    "https://resource.example.com",
                    "/.well-known/oauth-protected-resource",
                ),
                (
                    "https://resource.example.com/mcp/",
                    "https://resource.example.com/mcp",
                    "/.well-known/oauth-protected-resource/mcp",
                ),
            ] {
                let r = ProtectedResource::parse(raw).map_err(|e| format!("{raw}: {e}"))?;
                assert_eq!(r.resource, resource, "{raw}");
                assert_eq!(r.path, path, "{raw}");
            }
            Ok(())
        }

        /// The scheme and host are normalized to lowercase, so the identifier
        /// this server publishes is the canonical form a client compares
        /// against ([RFC 9728 section 6](https://www.rfc-editor.org/rfc/rfc9728.html#section-6) string operations; the MCP canonical-URI rules
        /// say the same).
        #[test]
        fn the_identifier_is_normalized_to_lowercase_scheme_and_host() -> Result<(), TestError> {
            let r = ProtectedResource::parse("HTTPS://Resource.Example.COM:8443/MCP")
                .map_err(|e| format!("parse mixed case: {e:?}"))?;
            assert_eq!(r.resource, "https://resource.example.com:8443/MCP");
            assert_eq!(r.path, "/.well-known/oauth-protected-resource/MCP");
            Ok(())
        }

        /// Every value that cannot become a resource identifier is a startup
        /// error, one message per reason.
        ///
        /// The path charset is in here because the derived path is registered
        /// with axum verbatim: `{` and `*` are axum route syntax, so a value
        /// carrying them would silently become a wildcard route rather than a
        /// document.
        #[test]
        fn a_value_that_cannot_be_a_resource_identifier_is_rejected() -> Result<(), TestError> {
            for raw in [
                "sipnab.example.com/mcp",           // no scheme
                "/mcp",                             // relative
                "ftp://sipnab.example.com/mcp",     // wrong scheme
                "https://user:pw@sipnab.test/mcp",  // userinfo
                "https://sipnab.test/mcp?tenant=1", // query
                "https://sipnab.test/mcp#frag",     // fragment
                "https://sipnab.test/{tenant}",     // axum route syntax
                "https://sipnab.test/a//b",         // empty segment
                "https://sipnab.test/a b",          // space
            ] {
                assert!(
                    ProtectedResource::parse(raw).is_err(),
                    "{raw:?} must be rejected as a resource identifier"
                );
            }
            Ok(())
        }

        /// The published document carries what [RFC 9728 section 2](https://www.rfc-editor.org/rfc/rfc9728.html#section-2) asks of it and
        /// nothing that would betray the deployment.
        ///
        /// `resource` is REQUIRED; `scopes_supported` is RECOMMENDED and is
        /// read from the `auth` scope constants rather than spelled again here,
        /// so a renamed scope cannot leave the document advertising the old
        /// name. `authorization_servers` is absent on purpose — see
        /// [`ProtectedResource::document`].
        #[test]
        fn the_document_carries_the_required_fields_and_no_authorization_server()
        -> Result<(), TestError> {
            let doc = ProtectedResource::parse("https://sipnab.example.com/mcp")
                .map_err(|e| format!("parse: {e:?}"))?
                .document();
            assert_eq!(doc["resource"], "https://sipnab.example.com/mcp");
            assert_eq!(
                doc["scopes_supported"],
                serde_json::json!([
                    crate::auth::SCOPE_FULL,
                    crate::auth::SCOPE_READ,
                    crate::auth::SCOPE_ACTIONS,
                    crate::auth::SCOPE_ADMIN
                ])
            );
            assert_eq!(
                doc["bearer_methods_supported"],
                serde_json::json!(["header"])
            );
            assert!(
                doc.get("authorization_servers").is_none(),
                "sipnab validates no OAuth tokens, so it advertises no \
                 authorization server: {doc}"
            );
            assert!(
                doc.get("jwks_uri").is_none() && doc.get("signed_metadata").is_none(),
                "nothing here is keyed or signed: {doc}"
            );
            Ok(())
        }

        /// The challenge on a request that presented nothing, with and without
        /// a published identifier.
        ///
        /// [RFC 6750 section 3](https://www.rfc-editor.org/rfc/rfc6750.html#section-3) requires at least one auth-param, which is why `realm`
        /// survives the unconfigured case; [RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1) is why neither carries an
        /// error code.
        #[tokio::test]
        async fn a_credential_less_request_is_challenged_without_an_error_code()
        -> Result<(), TestError> {
            let app = router(guarded());
            let resp = app
                .oneshot(probe_request(None)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(challenge_of(&resp), "Bearer realm=\"sipnab\"");

            let app = router_with(
                guarded(),
                Some(
                    ProtectedResource::parse("https://sipnab.example.com/mcp")
                        .map_err(|e| format!("parse: {e:?}"))?,
                ),
            );
            let resp = app
                .oneshot(probe_request(None)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                challenge_of(&resp),
                "Bearer realm=\"sipnab\", resource_metadata=\"https://sipnab.example.com/.well-known/oauth-protected-resource/mcp\""
            );
            Ok(())
        }

        /// A presented-but-rejected credential is `invalid_token`, and the
        /// description says nothing about WHY.
        ///
        /// An expired token, a revoked one, a forgery and one minted for the
        /// REST API audience must be indistinguishable from the outside: the
        /// challenge is the one thing an attacker gets back for free, and a
        /// challenge that differentiated them would answer "is this id known?"
        /// and "has this key ever signed?" for anyone who asked.
        #[tokio::test]
        async fn every_rejected_credential_gets_the_same_invalid_token_challenge()
        -> Result<(), TestError> {
            let app = router(guarded());
            let now = chrono::Utc::now().timestamp();
            let expired = crate::auth::mint(
                key(),
                "old",
                now - 1,
                crate::auth::AUDIENCE_MCP,
                crate::auth::SCOPE_FULL,
            );
            let wrong_audience = crate::auth::mint(
                key(),
                "api-side",
                now + 3600,
                crate::auth::AUDIENCE_API,
                crate::auth::SCOPE_FULL,
            );
            let forged = crate::auth::mint(
                crate::test_material::key_bytes("mcp-transport-forged"),
                "forged",
                now + 3600,
                crate::auth::AUDIENCE_MCP,
                crate::auth::SCOPE_FULL,
            );
            for token in ["not-a-token", &expired, &wrong_audience, &forged] {
                let resp = app
                    .clone()
                    .oneshot(probe_request(Some(token))?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{token}");
                assert_eq!(
                    challenge_of(&resp),
                    "Bearer realm=\"sipnab\", error=\"invalid_token\", \
                     error_description=\"The access token is invalid or has expired\"",
                    "{token}: every rejection must look identical"
                );
            }
            Ok(())
        }

        /// An `Authorization` header in some other scheme is "lacks any
        /// authentication information", not a bad token.
        ///
        /// [RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1) puts an unsupported authentication method in the same
        /// bucket as no credentials at all, and it matters here because a
        /// `Basic` header is what a browser or a misconfigured proxy sends —
        /// answering it with `invalid_token` would tell the operator to go look
        /// at a token that was never presented.
        #[tokio::test]
        async fn a_non_bearer_authorization_header_is_challenged_as_credential_less()
        -> Result<(), TestError> {
            let app = router(guarded());
            let request = Request::builder()
                .uri("/probe")
                .header(axum::http::header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
                .body(Body::empty())
                .map_err(|e| format!("build request: {e:?}"))?;
            let resp = app
                .oneshot(request)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(challenge_of(&resp), "Bearer realm=\"sipnab\"");
            Ok(())
        }

        /// Publishing a document does not add a challenge to a response that
        /// was never a rejection: an admitted request stays clean.
        #[tokio::test]
        async fn an_admitted_request_carries_no_challenge() -> Result<(), TestError> {
            let app = router_with(
                guarded(),
                Some(
                    ProtectedResource::parse("https://sipnab.example.com/mcp")
                        .map_err(|e| format!("parse: {e:?}"))?,
                ),
            );
            let token = crate::auth::mint(
                key(),
                "agent",
                chrono::Utc::now().timestamp() + 3600,
                crate::auth::AUDIENCE_MCP,
                crate::auth::SCOPE_READ,
            );
            let resp = app
                .oneshot(probe_request(Some(&token))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(challenge_of(&resp), "");
            Ok(())
        }
    }
}

#[cfg(feature = "mcp-http")]
pub(crate) use http::McpAuth;
#[cfg(feature = "mcp-http")]
pub use http::{ProtectedResource, bind_http, mcp_tls_config, serve_http};
