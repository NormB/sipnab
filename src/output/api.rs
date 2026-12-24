// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! REST API daemon mode for sipnab.
//!
//! Provides a read-only REST API over active SIP dialogs and RTP streams.
//! Feature-gated behind `--features api`, which pulls in `axum` and `tokio`.
//!
//! # Endpoints
//!
//! | Method | Path                            | Description                     |
//! |--------|----------------------------------|--------------------------------|
//! | GET    | `/health`                       | Health check                    |
//! | GET    | `/v1/dialogs`                   | List dialogs (paginated)        |
//! | GET    | `/v1/dialogs/:call_id`          | Get single dialog               |
//! | GET    | `/v1/dialogs/:call_id/report`   | Get dialog call report          |
//! | GET    | `/v1/dialogs/:call_id/vcon`     | Export dialog as vCon (`vcon`)  |
//! | GET    | `/v1/streams`                   | List RTP streams (paginated)    |
//! | GET    | `/v1/streams/:id`               | Get single RTP stream           |
//! | GET    | `/v1/stats`                     | Aggregate statistics            |
//! | GET    | `/metrics`                      | Prometheus metrics (if enabled) |
//!
//! # Authentication
//!
//! If a static `--api-key` and/or one or more HMAC signing keys
//! (`--api-signing-key`/`--api-signing-key-file`) are configured, all
//! endpoints (except `/health`) require `Authorization: Bearer <token>`.
//! Bearer values may be self-describing signed `s2.` tokens (with expiry,
//! signing-key rotation, and revocation via `--api-revoked-file`) or the
//! static API key. Missing or invalid credentials return 401. See
//! `crate::auth`.
//!
//! # Rate Limiting
//!
//! Requests are rate-limited to 100 per second per source IP. Excess
//! requests return 503 Service Unavailable.

#[cfg(test)]
mod audio_stream_tests;
mod console;

use crate::host_allowlist::HostAllowlist;
use crate::tls_listener::TlsListener;
#[cfg(test)]
use crate::tls_listener::is_connection_error;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json};
use axum::routing::get;
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::output;
use crate::output::api_body::{BodyRefusal, ClosedBody, ClosedObject, Field, Kind};
use crate::output::prometheus::{self, PrometheusMetrics};
use crate::rtp::diagnosis::{
    AsymmetryThresholds, CaptureMedia, MediaContext, diagnose_asymmetry, diagnose_media,
};
use crate::rtp::quality;
use crate::rtp::stream_store::StreamStore;
use crate::sip::dialog::DialogState;
use crate::sip::dialog_store::DialogStore;

// ── Shared application state ────────────────────────────────────────

/// An RFC 9457 `application/problem+json` error body.
///
/// sipnab's REST errors used to be a bare [`StatusCode`] with NO body at all,
/// so a client received a number and nothing else — not which resource, not
/// which of the several reasons a 400 has, and nothing stable to branch on.
///
/// RFC 9457 is the registered way to say more. `type` is a URI naming the
/// problem KIND, and it is the field a client should switch on; `title` is a
/// short human-readable summary of that kind; `status` repeats the HTTP code
/// so the body survives being logged apart from its response; `detail` is
/// about THIS occurrence.
///
/// One vCon store this project probes answers exactly this shape live while
/// its own OpenAPI document advertises `{"error": "..."}`, which is a useful
/// warning in both directions: a client must not trust a documented error
/// shape it has not seen, and a server should not document one it does not
/// send.
///
/// No `instance` member. RFC 9457 makes it optional, and it would be a URI
/// identifying this specific occurrence — sipnab has no such identifier to
/// give, and inventing one that resolves to nothing is worse than omitting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// HTTP status, and the value of the body's `status` member.
    pub status: StatusCode,
    /// What went wrong THIS time, or `None` to send the kind's title alone.
    pub detail: Option<String>,
    /// Seconds for a `Retry-After` header (RFC 9110), when waiting helps.
    pub retry_after: Option<u64>,
}

impl Problem {
    /// The base for every `type` URI sipnab sends.
    ///
    /// A relative URI would resolve against the request, so two deployments
    /// would give one problem kind two identities and a client could not
    /// compare them.
    pub const TYPE_BASE: &'static str = "https://sipnab.com/problems/";

    /// A problem carrying only its kind.
    #[must_use]
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            detail: None,
            retry_after: None,
        }
    }

    /// A problem that also says what happened this time.
    #[must_use]
    pub fn detailed(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: Some(detail.into()),
            retry_after: None,
        }
    }

    /// This problem, telling the client how many seconds to wait.
    #[must_use]
    pub fn retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }

    /// The slug in this problem's `type` URI.
    ///
    /// Derived from the status rather than free text, so one kind of failure
    /// has one URI across every handler. A client branching on `type` is the
    /// whole point, and two handlers spelling the same problem differently
    /// would defeat it.
    #[must_use]
    pub fn slug(&self) -> &'static str {
        match self.status {
            StatusCode::BAD_REQUEST => "bad-request",
            StatusCode::UNAUTHORIZED => "unauthorized",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::NOT_FOUND => "not-found",
            StatusCode::CONFLICT => "conflict",
            StatusCode::UNPROCESSABLE_ENTITY => "unprocessable",
            StatusCode::TOO_MANY_REQUESTS => "rate-limited",
            StatusCode::REQUEST_TIMEOUT => "request-timeout",
            StatusCode::PAYLOAD_TOO_LARGE => "payload-too-large",
            StatusCode::BAD_GATEWAY => "bad-gateway",
            StatusCode::SERVICE_UNAVAILABLE => "unavailable",
            StatusCode::INTERNAL_SERVER_ERROR => "internal",
            _ => "error",
        }
    }
}

/// A route's query parameters, refused as a [`Problem`].
///
/// axum's own extractor answers a value of the wrong type (`?limit=abc`) with
/// `text/plain`, and every other refusal here is a problem document, so a
/// client that parses one would fail on the one mistake it makes itself.
struct Query<T>(T);

impl<T, S> axum::extract::FromRequestParts<S> for Query<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Problem> {
        axum::extract::Query::<T>::try_from_uri(&parts.uri)
            .map(|axum::extract::Query(params)| Self(params))
            .map_err(|refused| Problem::detailed(StatusCode::BAD_REQUEST, refused.body_text()))
    }
}

impl From<StatusCode> for Problem {
    fn from(status: StatusCode) -> Self {
        Self::new(status)
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> axum::response::Response {
        let title = self
            .status
            .canonical_reason()
            .unwrap_or("Error")
            .to_string();
        let mut body = json!({
            "type": format!("{}{}", Self::TYPE_BASE, self.slug()),
            "title": title,
            "status": self.status.as_u16(),
        });
        if let Some(detail) = self.detail {
            body["detail"] = Value::String(detail);
        }
        let mut response = (self.status, Json(body)).into_response();
        // RFC 9457 §3: the media type is what tells a generic client this body
        // is a problem rather than the resource it asked for. `Json` sets
        // application/json, so this replaces it.
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/problem+json"),
        );
        if let Some(seconds) = self.retry_after {
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(seconds),
            );
        }
        response
    }
}

/// What a relay-statistics REST handler needs to answer (ST5).
///
/// Carried together, and each half is a distinct refusal when absent: no `addr`
/// is `not_configured` (the operator named no relay), an `addr` with no
/// `permit` is `not_permitted` (a file-backed run, or `--api-allow-relay-query`
/// off). Both `None` -- the default -- is a server with no relay access, which
/// is every test in this module and every run that did not opt in. The handler
/// builds a fresh `ControlClient` from `addr` per request, exactly as the CLI's
/// one-shot path does, so nothing long-lived holds a socket open.
#[derive(Clone, Default)]
pub struct RelayRestConfig {
    /// The relay to ask, chosen by the composition root and named by nothing
    /// here -- a trait object, so this layer stays free of any implementation.
    /// `None` when the run configured no relay, which reads as `not_configured`.
    pub relay: Option<std::sync::Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>>,
    /// Proof this run may transmit: present only when the run is live AND
    /// `--api-allow-relay-query` is set. Its absence beside a present `relay` is
    /// exactly `not_permitted`.
    pub permit: Option<crate::security::transmit_guard::TransmitPermit>,
    /// The newest reading this run's `--relay-stats-interval` poll obtained,
    /// read by `GET /v1/relay/stats/polled`. Reading it transmits nothing, so
    /// it needs neither `relay` nor `permit`. `None` reads as `not_polling`.
    pub polled: Option<std::sync::Arc<crate::output::relay_polled::PolledStore>>,
    /// The run's engine rule, when one is configured: which engine to ask
    /// about one call, chosen from its SDP. `None` asks `relay` everything,
    /// as before engine selection existed.
    pub routing: Option<std::sync::Arc<crate::relay::engines::EngineRouting>>,
    /// `--relay-holdings-max`: the operator's default for the held calls one
    /// ask covers when the request names no `max_calls`. See
    /// [`crate::relay::scan_cap::scan_cap`].
    pub holdings_max: Option<u32>,
    /// The previous sample of each relay socket, shared by every caller, so
    /// a sessions ask reports the rate since the previous ask. Bounded per
    /// tier ([`crate::relay::rate::RATE_MEMORY_SOCKETS`]).
    pub rates: std::sync::Arc<parking_lot::Mutex<crate::relay::rate::RateMemories>>,
    /// The sessions answers this server gave, for `changed_since`; bounded
    /// ([`crate::output::query::relay_changes::KEPT_SNAPSHOTS`]).
    pub history:
        std::sync::Arc<parking_lot::Mutex<crate::output::query::relay_changes::SnapshotHistory>>,
    /// Each engine's ask budget, which every sessions ask spends before it
    /// sends a `list` or a `query` ([`crate::relay::ask_budget`]).
    pub ask_budgets: std::sync::Arc<crate::relay::ask_budget::AskBudgets>,
}

/// Shared state passed to every axum handler via `State(...)`.
#[derive(Clone)]
pub struct ApiState {
    /// Shared dialog store (same instance used by capture threads).
    pub dialog_store: Arc<RwLock<DialogStore>>,
    /// Shared RTP stream store (same instance used by capture threads).
    pub stream_store: Arc<RwLock<StreamStore>>,
    /// Bearer-token verifier (signed tokens + static secrets + revocation).
    pub verifier: Arc<crate::auth::TokenVerifier>,
    /// Per-IP rate limiter.
    pub rate_limiter: Arc<Mutex<RateLimiter>>,
    /// Rows one list-style response may return, resolved from
    /// `--api-max-rows` / `[limits] api_max_rows` by the caller that starts
    /// the server (config is in scope there and not here).
    pub max_rows: usize,
    /// Largest inline media body a container this server builds may carry,
    /// resolved from `--vcon-max-inline-media` by the caller that starts the
    /// server — the same arrangement as [`Self::max_rows`], and for the same
    /// reason: the CLI is in scope there and not here.
    ///
    /// `None` takes the measured default. A server and a batch run on one host
    /// must enforce ONE budget, or the same call exported through two doors
    /// comes back carrying audio in one container and a refusal in the other.
    pub max_inline_media_bytes: Option<usize>,
    /// The run's `--content-deny-header`: a dialog carrying it is not handed
    /// out as a vCon by `GET /v1/dialogs/{id}/vcon`, as the batch export
    /// does not write it. `None` denies nothing.
    pub content_deny_header: Option<String>,
    /// Which capture this process holds — the SAME object the MCP server
    /// stamps its answers with, when both are running.
    ///
    /// Shared rather than copied because the identity rotates: `open_capture`
    /// swaps the file underneath, and two copies would disagree from that
    /// moment on. A client comparing an MCP answer against `GET /v1/stats`
    /// would then be told the capture changed when it had not, or that it had
    /// not when it did.
    ///
    /// `None` when nobody supplied one — a REST server started without capture
    /// context, which every test in this module builds. The response then says
    /// `source: "unknown"` and omits the identity, which is the same answer
    /// `capture_status` gives and for the same reason: a wrong `"live"` would
    /// be worse than an admission of ignorance.
    pub capture: Option<Arc<RwLock<crate::capture::session::CaptureState>>>,
    /// Set once a file source has been read to the end.
    ///
    /// The same `Arc` the capture owner and the MCP server hold, so all three
    /// flip together. A copy would let one door report a finished file as
    /// still running.
    pub source_exhausted: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Interfaces sipnab was asked to capture on, for per-interface counters.
    pub capture_interfaces: Vec<String>,
    /// When this server started, for the uptime the runtime answer reports.
    pub started_at: std::time::Instant,
    /// The capture files a fleet drill-down reads beside memory, when this
    /// run is a fleet member with `[fleet] drill_history` on.
    pub fleet_history: Option<crate::app::fleet_drill::HistoryPlan>,
    /// The capture queue's meter, when this run owns a capture.
    ///
    /// `None` on a run with no capture path — a replayed file served through
    /// the API, or any test harness — and the queue-depth and backpressure
    /// fields then report absent rather than zero. That distinction is the
    /// point: a confident `0` reads as "the capture path is healthy", which is
    /// the one answer a saturated pipeline must never give.
    pub capture_meter: Option<crate::capture::channel::CaptureMeter>,
    /// Whether content may still reach disk on this run.
    ///
    /// Not an `Option`, unlike the two flags above. Those describe a subsystem
    /// that may not be running; this one answers a question every run has an
    /// answer to, and `None` would be a third state meaning "ask somebody
    /// else". A run the command line never authorized carries a gate whose
    /// ceiling is `false`, which is the same answer said out loud.
    ///
    /// The same `Arc` the exporter holds, so the socket and the writer cannot
    /// disagree about whether this capture is writing.
    pub persistence_gate: Arc<crate::output::persistence::PersistenceGate>,
    /// Where the TFPS peer's `tfps_ctl` is, for the `/v1/tfps/` routes.
    ///
    /// The same locator the MCP server carries, built once by the caller
    /// that starts both. Its default looks on `PATH` at call time, so a
    /// state built without one -- every test in this module -- still
    /// answers, with `installed: false` on a machine that has no TFPS.
    pub tfps: crate::security::tfps::TfpsLocator,
    /// The actions this server may take on another system (`--allow-action`,
    /// `[actions]`). Empty by default: `POST /v1/tfps/ban` and `/unban` answer
    /// `403` naming the setting, and `tfps_ctl` never runs.
    pub actions: crate::security::actions::Actions,
    /// Relay access for the `GET /v1/relay/...` routes (ST5), when this run
    /// opted in with `--api-allow-relay-query` on a live source. `default()`
    /// (both halves `None`) is a server with no relay access, which answers
    /// those routes `not_configured` -- the state every test here builds.
    pub relay_query: RelayRestConfig,
    /// The numbers the diagnostic filter aliases compare against, resolved
    /// from the command line and config by the caller that starts the server,
    /// as [`Self::max_rows`] is.
    ///
    /// Every `filter` query parameter is compiled with
    /// [`crate::sip::dsl::parse_filter`] and these thresholds, so
    /// `?filter=slow-setup` selects the dialogs `--filter slow-setup` selects.
    /// `default()` is the shipped figures, the state every test here builds.
    pub alias_thresholds: crate::sip::dsl::AliasThresholds,
    /// The SAME alert engine the MCP server holds, for `GET /v1/security/findings`.
    ///
    /// `None` on a build or run with no engine — every test in this module, and
    /// any headless run started without `--mcp`/`--api` sharing one. The route
    /// then answers an empty findings list with the armed-state note rather than
    /// erroring, the same reading the MCP tool gives.
    pub alert_engine: Option<Arc<RwLock<crate::security::AlertEngine>>>,
    /// Which detectors this run armed, by the rule name each files findings
    /// under — the list `GET /v1/security/findings` reports as `armed_kinds`.
    ///
    /// Carried rather than read off the engine because the engine exists on
    /// every headless run whether or not a detector was armed, so its presence
    /// cannot answer "was anything watching". Empty means nothing is armed.
    pub armed_detections: Vec<String>,
    /// Whether this run answers the scanners it detects — the value
    /// `GET /v1/security/findings` reports as `scanner_response`.
    pub scanner_response: crate::security::findings::ScannerResponse,
    /// Directory `GET /v1/captures/compare` may diff capture files in, from
    /// `--api-file-root`. `None` (every test here, and any run started without
    /// the flag) makes that route answer `not_configured` — a file-reading
    /// capability is opt-in, like [`Self::relay_query`].
    pub file_root: Option<std::path::PathBuf>,
    /// The `--export-vcon-dir` spool `GET /v1/vcon/spool` reads, the same
    /// directory the MCP server's `vcon_spool_status` reads. `None` (every
    /// test here, and any run started without the flag) makes that route
    /// answer 503 naming the flag.
    pub vcon_spools: Vec<crate::app::vcon_spool::Spool>,
    /// The operator's `[vcon_fetch]` store, which `GET /v1/vcon/fetch/{uuid}`
    /// reads: off (every test here that does not set it, and any run started
    /// without `--api-allow-vcon-fetch`) makes that route answer 503 naming
    /// the flag. Nothing a client sends picks the store.
    pub vcon_fetch: crate::app::vcon_fetch::Access,
    /// The filters of the `[[vcon.rule]]`s with `live_audio = true`: the
    /// calls the `/v1/calls` routes serve. Empty, those routes answer 404.
    pub live_audio: std::sync::Arc<Vec<crate::sip::dsl::FilterExpr>>,
    /// The run's pipeline options, which `GET /v1/captures/compare` reads both
    /// files with, so a file reads as it does given to `-I` on the same command
    /// line (`--hep-parse`, `--portrange`, `--no-rtp`, `--no-dialog`,
    /// `--rtpproxy-control`, `--quiet-bad-parse`). The default is a state built
    /// without a run, as in a test.
    pub pipeline_options: crate::pipeline::PipelineOptions,
    /// How this server treats archive passwords: which the operator
    /// configured, whether a remote peer may send one, and the wrong-password
    /// limiter.
    pub archive: ArchivePasswordPolicy,
}

/// The request header that carries an archive password, for that request
/// only. No `X-` prefix (RFC 6648).
pub const ARCHIVE_PASSWORD_HEADER: &str = "Sipnab-Archive-Password";

/// Wrong archive passwords one token may send for one archive within
/// [`ARCHIVE_WRONG_WINDOW`] before it is answered 429 (CWE-307).
pub const ARCHIVE_WRONG_LIMIT: usize = 5;

/// The window [`ARCHIVE_WRONG_LIMIT`] counts over.
pub const ARCHIVE_WRONG_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Token-and-archive pairs the wrong-password limiter tracks (Invariant "Every attacker-keyed map has a bound and a stated eviction policy").
/// Past it, the pair with the oldest attempt is forgotten.
pub const WRONG_PASSWORD_KEYS: usize = 4096;

/// Archive password handling for the REST surface.
#[derive(Clone, Default)]
pub struct ArchivePasswordPolicy {
    /// `--api-accept-archive-passwords`: accept the header from a peer that is
    /// not loopback. TLS in front is then the operator's job.
    pub accept_remote: bool,
    /// Whether this server answers over its own TLS (`--api-tls-cert`), so a
    /// refusal can say whether the password crossed the network in the clear.
    pub served_over_tls: bool,
    /// The passwords the operator configured at start-up, tried first.
    #[cfg(feature = "archive")]
    pub candidates: Arc<(
        Vec<crate::capture::archive::password::Candidate>,
        Option<crate::capture::archive::password::Encoding>,
    )>,
    /// Wrong passwords per token per archive.
    pub wrong: Arc<Mutex<WrongPasswordLimiter>>,
}

impl std::fmt::Debug for ArchivePasswordPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchivePasswordPolicy")
            .field("accept_remote", &self.accept_remote)
            .finish_non_exhaustive()
    }
}

/// Wrong archive passwords, per (token, archive), over a sliding window.
#[derive(Debug, Default)]
pub struct WrongPasswordLimiter {
    /// (token, archive) -> when each wrong password arrived, oldest first.
    seen:
        std::collections::HashMap<(String, String), std::collections::VecDeque<std::time::Instant>>,
}

impl WrongPasswordLimiter {
    /// Pairs tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether nothing is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// `Err(wait)` when `key` has spent its wrong passwords for now.
    ///
    /// # Errors
    ///
    /// How long until the oldest wrong password leaves the window.
    pub fn check(
        &mut self,
        key: &(String, String),
        now: std::time::Instant,
    ) -> Result<(), std::time::Duration> {
        let Some(times) = self.seen.get_mut(key) else {
            return Ok(());
        };
        while times
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= ARCHIVE_WRONG_WINDOW)
        {
            times.pop_front();
        }
        if times.len() < ARCHIVE_WRONG_LIMIT {
            return Ok(());
        }
        let oldest = times.front().copied().unwrap_or(now);
        Err(ARCHIVE_WRONG_WINDOW.saturating_sub(now.saturating_duration_since(oldest)))
    }

    /// Count one wrong password for `key`, returning how many are in the
    /// window now.
    pub fn record(&mut self, key: &(String, String), now: std::time::Instant) -> usize {
        if !self.seen.contains_key(key) && self.seen.len() >= WRONG_PASSWORD_KEYS {
            // Forget the pair whose latest wrong password is oldest.
            let stalest = self
                .seen
                .iter()
                .min_by_key(|(_, t)| t.back().copied())
                .map(|(k, _)| k.clone());
            if let Some(k) = stalest {
                self.seen.remove(&k);
            }
        }
        let times = self.seen.entry(key.clone()).or_default();
        times.push_back(now);
        while times.len() > ARCHIVE_WRONG_LIMIT {
            times.pop_front();
        }
        times.len()
    }
}

/// Resolve a caller's `?limit=` to a row count.
///
/// `None` and `Some(0)` both mean "the default page", which is the reading the
/// MCP door has always given a zero (`mcp::shape::resolve_limit`) and the
/// reading `GET /v1/tfps/labels` in this same file already gave it. The other
/// two list routes treated `0` as a literal zero and returned an EMPTY page —
/// so one product answered a `limit=0` three different ways depending on which
/// endpoint received it.
///
/// Empty is the worse of the two readings on its own terms: a caller who sends
/// `limit=0` by accident (an unset variable interpolated into a URL) gets a
/// successful response with no rows, which reads as "there is nothing here"
/// rather than as a mistake.
///
/// # Arguments
/// * `requested` — the `?limit=` the caller sent.
/// * `cap` — this server's `max_rows` ceiling.
fn resolve_page_limit(requested: Option<usize>, cap: usize) -> usize {
    match requested {
        None | Some(0) => DEFAULT_PAGE_ROWS.min(cap),
        Some(n) => n.min(cap),
    }
}

/// Rows a list-style response returns when the caller names no `limit`.
///
/// A page size, not a ceiling: it is what `?limit=` defaults to, and any
/// caller can ask for more up to [`ApiState::max_rows`]. The same default
/// the CLI's `--top` takes, so a ranked answer is cut at the same row on
/// both surfaces.
const DEFAULT_PAGE_ROWS: usize = crate::output::query::DEFAULT_ROWS;

/// Resolve a caller's bare filename against `--api-file-root`, confined.
///
/// The whole security model of `--api-file-root`: a FILENAME, never a path.
/// Anything with a separator, a `..`, or an absolute prefix is refused before
/// the filesystem is touched (400), and a symlink that resolves out of the root
/// is refused at the same [`crate::capture::output_guard::canonical_target`]
/// check `-O` and the MCP file tools use — one confinement primitive, not a
/// second. A `None` root means the capability was never enabled (503).
///
/// # Arguments
///
/// * `root` — the configured file root, or `None`.
/// * `name` — the caller-supplied filename.
fn resolve_in_file_root(
    root: Option<&std::path::Path>,
    name: &str,
) -> Result<std::path::PathBuf, Problem> {
    let root = root.ok_or_else(|| {
        Problem::detailed(
            StatusCode::SERVICE_UNAVAILABLE,
            "capture comparison is not configured on this server: start sipnab \
             with --api-file-root <DIR> to enable it",
        )
    })?;
    // The same rule the MCP file tools apply, including the symlink check.
    use crate::capture::output_guard::{BareNameRefusal, confine_bare_name};
    confine_bare_name(root, name).map_err(|refusal| match refusal {
        BareNameRefusal::Empty => {
            Problem::detailed(StatusCode::BAD_REQUEST, "filename must not be empty")
        }
        BareNameRefusal::ControlCharacter => Problem::detailed(
            StatusCode::BAD_REQUEST,
            format!(
                "{name:?} contains a control character. This route takes a plain \
                 file name inside --api-file-root."
            ),
        ),
        BareNameRefusal::NotBare => Problem::detailed(
            StatusCode::BAD_REQUEST,
            format!(
                "'{name}' is not a bare filename. This route takes a name, not a \
                 path, and reads only inside --api-file-root."
            ),
        ),
        BareNameRefusal::Outside(_) => Problem::detailed(
            StatusCode::BAD_REQUEST,
            format!("'{name}' resolves outside --api-file-root."),
        ),
    })
}

// ── Rate limiter ────────────────────────────────────────────────────

/// Per-IP request limiter for the REST surface.
///
/// A thin adapter over the shared [`crate::rate_limit::FixedWindowLimiter`],
/// not a limiter of its own. This door used to carry a private implementation,
/// and `rate_limit.rs` exists precisely because the rule had already been
/// written twice — its module doc says so: "Written twice, the two copies
/// drift... the deployment that reads the same knob on two surfaces gets two
/// behaviors."
///
/// It got two behaviors. `[limits] max_tracked_peers` reached MCP and HEP and
/// stopped here, so the bucket map had no configured bound against a
/// spoofed-source flood, and the private version anchored a window per IP
/// where the shared one resets a single window for every peer.
pub struct RateLimiter {
    /// The shared limiter, keyed by source address. No global ceiling: the
    /// REST surface has only ever capped per peer, and `0` there disables it.
    inner: crate::rate_limit::FixedWindowLimiter<IpAddr>,
    /// Where [`Self::check`] reads "now": the monotonic clock, unless
    /// [`Self::with_clock`] was given another.
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
}

impl RateLimiter {
    /// Build a limiter capping each peer at `max_rps` requests per second and
    /// tracking at most `max_tracked_peers` of them.
    ///
    /// `0` for `max_rps` DISABLES the cap rather than refusing every request.
    /// That is the reading `--mcp-rate-limit-per-peer`,
    /// `--hep-rate-limit-per-peer` and `--hep-rate-limit` all give a zero, and
    /// an operator who has learned the convention on one listener must not be
    /// locked out of the REST API by using it on another.
    ///
    /// # Arguments
    /// * `max_rps` — per-peer ceiling; `0` disables.
    /// * `max_tracked_peers` — how many distinct peers the map may hold.
    #[must_use]
    pub fn new(max_rps: u32, max_tracked_peers: usize) -> Self {
        Self::with_clock(max_rps, max_tracked_peers, Arc::new(Instant::now))
    }

    /// [`Self::new`], reading "now" from `clock` instead of the monotonic
    /// clock, for the first window's start and for every [`Self::check`].
    ///
    /// For tests: a burst counted on the wall clock fits in one window only
    /// if the host sends it fast enough, and a loaded host does not. A clock
    /// the test moves itself makes the window end when the test says.
    ///
    /// # Arguments
    /// * `max_rps` — per-peer ceiling; `0` disables.
    /// * `max_tracked_peers` — how many distinct peers the map may hold.
    /// * `clock` — the reading of "now".
    #[must_use]
    pub fn with_clock(
        max_rps: u32,
        max_tracked_peers: usize,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self {
            inner: crate::rate_limit::FixedWindowLimiter::new(
                0,
                u64::from(max_rps),
                max_tracked_peers,
            )
            .starting_at(clock()),
            clock,
        }
    }

    /// Check whether a request from `ip` is allowed now, by this limiter's
    /// clock.
    ///
    /// # Side effects
    /// Counts the request against the current window.
    pub fn check(&mut self, ip: IpAddr) -> bool {
        let now = (self.clock)();
        self.check_at(ip, now)
    }

    /// How many distinct peers this limiter will track, and the per-peer cap.
    ///
    /// Read by `the_api_door_receives_both_rate_limit_knobs`, which is the
    /// only way to prove the CLI values REACH this door. Testing the limiter
    /// directly proves the limiter works and says nothing about whether
    /// `start_servers` hands it the configured numbers -- and that wiring is
    /// exactly what was missing: `max_tracked_peers` reached MCP and stopped
    /// here.
    #[must_use]
    pub fn caps(&self) -> (u64, usize) {
        (self.inner.per_peer_max(), self.inner.max_tracked_peers())
    }

    /// How many peers the bucket map is holding right now.
    ///
    /// For asserting the memory bound directly rather than through process
    /// heap, which every other allocation in a test binary perturbs.
    #[must_use]
    pub fn tracked_peers(&self) -> usize {
        self.inner.tracked_peers()
    }

    /// The same decision at a caller-supplied instant.
    ///
    /// Separate so the window and the peer bound can be driven in a test
    /// without sleeping: a limiter tested only through `check()` can only be
    /// checked for the behavior that fits inside one real second.
    pub fn check_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.inner.check(ip, now).is_ok()
    }
}

// ── Query parameter types ───────────────────────────────────────────

/// Query parameters for the `GET /v1/runtime` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RuntimeParams {
    /// Seconds to sample rates across. Omitted, the route answers with the
    /// cumulative counters and no `rates` object. Zero is refused; a window
    /// longer than this route can answer inside its request timeout is clamped
    /// to one it can, and the window actually applied comes back as
    /// `rates.window_seconds` rather than being assumed.
    pub sample_seconds: Option<u32>,
}

/// Query parameters for the `GET /v1/hep/senders` endpoint.
#[cfg(feature = "hep")]
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HepSendersParams {
    /// The most rows each list (senders, refused sources) may carry. Omitted
    /// or `0`, the server's row cap. The totals beside each list always count
    /// everything.
    pub limit: Option<usize>,
}

/// Query parameters for the `GET /v1/th-mappings` endpoint.
#[cfg(feature = "hep")]
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ThMappingsParams {
    /// Only the mapping naming this Call-ID, on either side.
    pub call_id: Option<String>,
    /// Only mappings in this state: `conflict`, `pending` or `joined`.
    pub state: Option<String>,
    /// The most rows to return. Omitted or `0`, the default page; at most
    /// `--api-max-rows`. `total_matched` counts every match.
    pub limit: Option<usize>,
}

/// Query parameters for the `POST /v1/vcon/analyze` endpoint.
#[cfg(feature = "vcon")]
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct VconAnalyzeParams {
    /// Maximum dialogs to return (default 50, ceiling `--api-max-rows`).
    /// `total_dialogs` counts every dialog the container holds.
    pub limit: Option<usize>,
}

/// Query parameters for the `GET /v1/dialogs` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DialogListParams {
    /// Pagination offset (default 0).
    pub offset: Option<usize>,
    /// Maximum results to return (default 50).
    pub limit: Option<usize>,
    /// Filter by dialog state (e.g., "Trying", "InCall", "Completed").
    pub state: Option<String>,
    /// Filter by From user (regex pattern).
    pub from: Option<String>,
    /// Filter by a DSL expression or a diagnostic alias name — what the CLI
    /// `--filter` and the MCP `filter` argument accept (e.g. `problems`,
    /// `slow-setup`, `from.user == '1001'`, `payload =~ 'scanner'`,
    /// `method == 'INVITE' AND rtp.loss > 2.0`). An alias expands with the
    /// thresholds the server was started with. A value that is neither an
    /// alias nor an expression that parses is a 400, so a client learns its
    /// query was rejected rather than receiving every row. ANDed with
    /// `state`/`from`.
    pub filter: Option<String>,
    /// The name of one `[filters]` entry or diagnostic alias, in place of
    /// `filter`: `named=sales` selects what `filter=@sales` selects. A
    /// leading `@` is accepted. `GET /v1/filters` lists the entries. Give
    /// `filter` or `named`, not both: both is a 400, and so is a name nothing
    /// defines, whose detail lists the names that are defined.
    pub named: Option<String>,
    /// Only dialogs whose first message is at or after this RFC 3339 instant
    /// (e.g. `2026-09-15T12:00:00Z`). A timestamp that does not parse is a 400.
    pub after: Option<String>,
    /// Only dialogs whose first message is strictly before this RFC 3339 instant
    /// (exclusive upper bound, so `after`/`before` form a half-open `[after,
    /// before)` window that matches the MCP `search_by_time` tool and tiles
    /// without overlap). A timestamp that does not parse is a 400.
    pub before: Option<String>,
}

/// Query parameters for the `GET /v1/streams` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StreamListParams {
    /// Pagination offset (default 0).
    pub offset: Option<usize>,
    /// Maximum results to return (default 50).
    pub limit: Option<usize>,
    /// Filter to show only orphaned streams.
    pub orphaned: Option<bool>,
    /// Filter streams with MOS below this threshold.
    pub mos_below: Option<f64>,
}

/// Query parameters for the `GET /v1/aggregate` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AggregateParams {
    /// The dimension to group by — one of the groupable fields (`state`,
    /// `response_code`, `method`, `from.user`, `to.user`, `ua`, `src.ip`,
    /// `dst.ip`, `rtp.codec`). A key outside that set is a 400. Required.
    pub by: Option<String>,
    /// A DSL expression or diagnostic alias name narrowing which dialogs are
    /// counted, what `/v1/dialogs?filter=` accepts. A value that is neither an
    /// alias nor an expression that parses is a 400.
    pub filter: Option<String>,
    /// The name of one `[filters]` entry or diagnostic alias, in place of
    /// `filter`, what `/v1/dialogs?named=` accepts. Both is a 400.
    pub named: Option<String>,
    /// Keep the largest N buckets; the rest fold into `other_count`. Clamped to
    /// the server's row cap.
    pub top_n: Option<usize>,
}

/// Query parameters for the `GET /v1/report` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CaptureReportParams {
    /// `json` (the default) for the analysis as sipnab's own JSON, or
    /// `yang-json` for the same analysis RFC 7951-encoded against the YANG
    /// module `sipnab-diagnosis`, answered as `application/yang-data+json`.
    /// The spelling MCP's `get_capture_report` takes. Anything else is a 400.
    pub format: Option<String>,
}

/// Query parameters for the `GET /v1/timeline` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TimelineParams {
    /// Bucket width in seconds (default 60). Zero is a 400: a zero-width bucket
    /// describes no interval, and every dialog would fall into all of them.
    pub bucket_seconds: Option<u64>,
}

/// Query parameters for the `GET /v1/dialogs/compare` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CompareParams {
    /// Call-ID of the first dialog. A Call-ID with no dialog is a 404. Required.
    pub a: Option<String>,
    /// Call-ID of the second dialog. A Call-ID with no dialog is a 404.
    /// Required.
    pub b: Option<String>,
}

/// Query parameters for the `GET /v1/dialogs/tail` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TailParams {
    /// Resume cursor: pass back the previous response's `next_cursor` verbatim
    /// (`v2:<N>`, a position in the store's change sequence). Only dialogs
    /// changed after it are returned, whatever their messages' timestamps. A
    /// version-1 cursor (`<RFC 3339>` or `<RFC 3339>|<Call-ID>`) is still
    /// read, as dialogs updated after that instant. Omit on the first poll to
    /// start from the beginning. A cursor that does not parse is a 400.
    pub since: Option<String>,
    /// Maximum dialogs to return, clamped to the server's row cap.
    pub limit: Option<usize>,
}

/// Query parameters for the `GET /v1/dialogs/rates` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RatesParams {
    /// The ONE dimension to group by: the groupable fields (`state`,
    /// `response_code`, `method`, `from.user`, `to.user`, `ua`, `src.ip`,
    /// `dst.ip`, `rtp.codec`) plus `to_domain`, `hour` and `next_hop`. A key
    /// outside that set is a 400. Required.
    pub by: Option<String>,
    /// Comma-separated metrics to compute — `count`, `asr`, `ner`, `acd`,
    /// `pdd_p50`, `pdd_p95`, `mos_p10`, `retransmit_rate`. Defaults to all of
    /// them. An unknown name is a 400.
    pub metrics: Option<String>,
    /// A DSL expression or diagnostic alias name narrowing which dialogs are
    /// grouped, what `/v1/dialogs?filter=` accepts. A value that is neither an
    /// alias nor an expression that parses is a 400.
    pub filter: Option<String>,
    /// The name of one `[filters]` entry or diagnostic alias, in place of
    /// `filter`, what `/v1/dialogs?named=` accepts. Both is a 400.
    pub named: Option<String>,
    /// Keep the largest N groups by dialog count; the rest fold into
    /// `other_count`. Clamped to the server's row cap.
    pub top_n: Option<usize>,
}

/// Query parameters for the `GET /v1/talkers` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TalkersParams {
    /// Which kind of talker to rank: `ip`, `ua` or `prefix` (the dialed
    /// number's leading digits). A key outside that set is a 400. Required.
    pub by: Option<String>,
    /// A DSL expression or diagnostic alias name narrowing which dialogs count,
    /// what `/v1/dialogs?filter=` accepts. A value that is neither an alias nor
    /// an expression that parses is a 400.
    pub filter: Option<String>,
    /// The name of one `[filters]` entry or diagnostic alias, in place of
    /// `filter`, what `/v1/dialogs?named=` accepts. Both is a 400.
    pub named: Option<String>,
    /// Maximum rows to return, clamped to the server's row cap. `distinct_talkers`
    /// still counts every talker, so a page is never mistaken for the whole rank.
    pub limit: Option<usize>,
    /// Leading digits of the dialed number that make one `prefix` bucket
    /// (default 4). Zero is a 400. Ignored for every other `by`.
    pub prefix_digits: Option<u32>,
}

/// Query parameters for the `GET /v1/endpoints` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EndpointParams {
    /// The endpoint's IP address. Give exactly one of `ip` or `user`.
    pub ip: Option<String>,
    /// A SIP URI user part, e.g. `alice`. Give exactly one of `ip` or `user`.
    pub user: Option<String>,
    /// Maximum dialog summaries to return, clamped to the server's row cap. The
    /// counts above them always describe every match, not this page.
    pub limit: Option<usize>,
}

/// Query parameters for the `GET /v1/security/findings` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SecurityFindingsParams {
    /// Comma-separated detector kinds to filter to — `scanner`, `fraud`,
    /// `digest`, `reg_flood`. Omitted returns all kinds. Any other name is a
    /// `400` naming the four (a URL query cannot repeat a key into a list, so
    /// the kinds ride in one comma-separated value).
    pub kinds: Option<String>,
    /// RFC 3339 timestamp; only findings recorded strictly after are returned.
    pub since: Option<String>,
    /// Maximum findings to return, clamped to the server's row cap.
    /// `total_matched` still counts every match, so a page is never mistaken for
    /// the whole ring.
    pub limit: Option<usize>,
}

/// Query parameters for the `GET /v1/captures/compare` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CaptureCompareParams {
    /// Baseline capture: a bare filename inside `--api-file-root`. Required.
    pub a: Option<String>,
    /// Capture held against the baseline: a bare filename in the same root.
    /// Required, and a name that resolves to the same file as `a` is a `400`.
    pub b: Option<String>,
    /// Comma-separated dimensions to diff, from the aggregate vocabulary
    /// (`state`, `response_code`, `method`, `from.user`, `to.user`, `ua`,
    /// `src.ip`, `dst.ip`, `rtp.codec`). Omitted takes `state`,`response_code`.
    pub dimensions: Option<String>,
    /// Rows per dimension; everything past it is summed into `(other)`. Clamped
    /// to the server's row cap.
    pub top_n: Option<usize>,
}

// ── Router construction ─────────────────────────────────────────────

/// Per-request wall-clock cap. The API is request/response (no streaming), so a
/// blanket timeout is safe and stops a slow client from pinning a connection.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Max request body accepted. Past it every route that reads a body answers
/// 413, through [`json_body`].
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024; // 1 MiB

/// Longest rate window this route will wait out before answering.
///
/// `REQUEST_TIMEOUT` cancels the handler, so a window equal to it is killed
/// mid-sleep and the caller gets a timeout instead of a rate. The margin is
/// subtracted from the timeout rather than written beside it: lowering
/// `REQUEST_TIMEOUT` has to lower this too, and two numbers maintained by hand
/// drift until one of them is wrong.
///
/// The MCP cap ([`crate::output::runtime::MAX_SAMPLE_SECONDS`]) applies first;
/// this only narrows it, so no window either surface accepts is one the other
/// silently truncates.
const MAX_REST_SAMPLE_SECONDS: u32 = {
    let budget = REQUEST_TIMEOUT.as_secs().saturating_sub(5) as u32;
    if budget < crate::output::runtime::MAX_SAMPLE_SECONDS {
        budget
    } else {
        crate::output::runtime::MAX_SAMPLE_SECONDS
    }
};

// Asserted at compile time rather than in a test, because both are statements
// about constants and there is no reason to wait for a test run to learn that
// the derivation collapsed. Lower `REQUEST_TIMEOUT` past the margin and the
// build stops here, naming which half broke.
const _: () = assert!(
    (MAX_REST_SAMPLE_SECONDS as u64) < REQUEST_TIMEOUT.as_secs(),
    "the REST rate window must fit inside the request timeout, or the handler \
     is canceled mid-sleep and the caller gets a timeout where they asked for \
     a rate"
);
const _: () = assert!(
    MAX_REST_SAMPLE_SECONDS >= 1,
    "the REST rate window collapsed to zero, which refuses every window a \
     caller can ask for"
);
const _: () = assert!(
    MAX_REST_SAMPLE_SECONDS <= crate::output::runtime::MAX_SAMPLE_SECONDS,
    "REST may narrow the shared cap, never widen it: a window MCP refuses must \
     not be one REST accepts"
);

/// Middleware: fail a request exceeding `REQUEST_TIMEOUT` with 408 rather than
/// letting it hold a connection slot indefinitely.
///
/// # Arguments
///
/// * `req` — The incoming request, forwarded unchanged to `next`.
/// * `next` — The rest of the middleware/handler chain.
///
/// # Returns
///
/// The inner handler's response, or `408 Request Timeout` if the handler
/// does not complete within `REQUEST_TIMEOUT`.
async fn request_timeout_mw(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => Problem::new(StatusCode::REQUEST_TIMEOUT).into_response(),
    }
}

/// Refuse any request whose URL carries a password-like query parameter
/// (CWE-598), on every route, before any handler reads it.
///
/// A URL lands in proxy logs, access logs and browser history, so the
/// refusal says to treat the password as exposed and names the header that
/// carries one instead. The value is never echoed.
async fn refuse_password_in_url_mw(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if let Some(name) = password_query_param(req.uri().query()) {
        return Problem::detailed(
            StatusCode::BAD_REQUEST,
            format!(
                "query parameter '{name}' refused: an archive password never goes in a URL. \
                 Send it in the {ARCHIVE_PASSWORD_HEADER} request header, and treat this \
                 password as exposed: it may be in proxy and access logs."
            ),
        )
        .into_response();
    }
    next.run(req).await
}

/// The first password-like parameter name in a query string, decoded.
fn password_query_param(query: Option<&str>) -> Option<String> {
    query?
        .split('&')
        .map(|pair| pair.split('=').next().unwrap_or(""))
        .map(percent_decode_lossy)
        .find(|name| crate::capture::archive::is_password_like_name(name))
}

/// `%XX` escapes and `+` decoded, for matching a parameter name.
fn percent_decode_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(b) => {
                        out.push(b);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Build the axum `Router` with all API endpoints.
///
/// The returned router expects an `ApiState` to be supplied as shared state.
/// Every route is wrapped in the request-timeout middleware and a 1 MiB
/// body-size limit.
///
/// # Arguments
///
/// * `state` — Shared stores, verifier, and rate limiter for all handlers.
pub fn build_router(state: ApiState) -> Router {
    router_for(state, false)
}

/// [`build_router`], with the web console's static files under `/console/`
/// (`--api-console` / `[api] console`).
///
/// The console routes sit inside the same router, so the request hardening
/// here and every layer `serve_on` adds (the `Host` allowlist, the in-flight
/// cap) apply to them as to `/v1/`. The module `console`, beside this file,
/// holds the files and the reason they need no token.
///
/// # Arguments
///
/// * `state` — Shared stores, verifier, and rate limiter for all handlers.
pub fn build_router_with_console(state: ApiState) -> Router {
    router_for(state, true)
}

/// The router [`serve_on`] serves: [`build_router`], or
/// [`build_router_with_console`] when `console` is set, which it logs.
fn served_router(state: ApiState, console: bool) -> Router {
    if console {
        tracing::info!("REST API web console enabled at /console/");
    }
    router_for(state, console)
}

/// The one router both [`build_router`] and [`build_router_with_console`]
/// return, so the two cannot differ by anything but the console routes.
fn router_for(state: ApiState, with_console: bool) -> Router {
    let router = Router::new()
        .route("/health", get(health_check))
        .route("/v1/dialogs", get(list_dialogs))
        // Static segment, so it wins over `{call_id}` (matchit 0.8): a dialog
        // whose Call-ID is literally "compare" is unreachable here, which no
        // real capture hits.
        .route("/v1/dialogs/compare", get(get_compare))
        // Static segment, wins over `{call_id}` — see the note on compare.
        .route("/v1/dialogs/tail", get(get_dialogs_tail))
        .route("/v1/dialogs/rates", get(get_rates))
        .route("/v1/dialogs/{call_id}", get(get_dialog))
        .route("/v1/dialogs/{call_id}/report", get(get_dialog_report))
        .route("/v1/dialogs/{call_id}/correlated", get(get_correlated))
        .route("/v1/dialogs/{call_id}/tree", get(get_tree))
        .route("/v1/dialogs/{call_id}/lint", get(get_lint))
        .route("/v1/dialogs/{call_id}/audio", get(get_dialog_audio));
    // Live call audio, served for the calls a `live_audio` rule matches; the
    // rules are part of the vcon feature.
    #[cfg(feature = "vcon")]
    let router = router
        .route("/v1/calls/live", get(get_live_calls))
        .route("/v1/calls/live/events", get(get_live_call_events))
        .route("/v1/calls/{call_id}/audio", get(get_call_audio));
    // Registered only where the exporter exists. A route that answered 501
    // in a build without the feature would leave a client unable to tell
    // "this sipnab cannot" from "this call has no data", and the second
    // reading is the one it would act on.
    #[cfg(feature = "vcon")]
    let router = router.route("/v1/dialogs/{call_id}/vcon", get(get_dialog_vcon));
    // Validating a caller's vCon needs the vendored schema, which is part of the
    // vcon feature, so this route is gated with it too.
    #[cfg(feature = "vcon")]
    let router = router.route("/v1/vcon/validate", axum::routing::post(post_vcon_validate));
    #[cfg(feature = "vcon")]
    let router = router.route("/v1/vcon/analyze", axum::routing::post(post_vcon_analyze));
    // The spool's state, read by the function the MCP tool and the CLI use,
    // which is part of the vcon feature.
    #[cfg(feature = "vcon")]
    let router = router.route("/v1/vcon/spool", get(get_vcon_spool));
    // Reads the operator's store with the fetcher, which is part of the vcon
    // feature. Registered in every vcon build and refused with 503 without
    // --api-allow-vcon-fetch, so "not permitted here" never reads as "no
    // such route".
    #[cfg(feature = "vcon")]
    let router = router.route("/v1/vcon/fetch/{uuid}", get(get_vcon_fetch));
    // Only where a HEP listener can exist, for the reason the vCon routes
    // above are gated: "this sipnab cannot" must not read as "nobody sends".
    #[cfg(feature = "hep")]
    let router = router.route("/v1/hep/senders", get(get_hep_senders));
    // The mappings arrive only on the HEP listener, so the listing is
    // registered where the senders roster is, for the same reason.
    #[cfg(feature = "hep")]
    let router = router.route("/v1/th-mappings", get(get_th_mappings));
    let router = router
        .route(
            "/v1/persistence",
            get(get_persistence).post(set_persistence),
        )
        .route("/v1/tfps/status", get(get_tfps_status))
        .route("/v1/tfps/banned", get(get_tfps_banned))
        .route("/v1/tfps/dropped", get(get_tfps_dropped))
        .route("/v1/tfps/labels", get(get_tfps_labels))
        .route("/v1/tfps/ban", axum::routing::post(post_tfps_ban))
        .route("/v1/tfps/unban", axum::routing::post(post_tfps_unban))
        .route(
            "/v1/actions/revert",
            axum::routing::post(post_actions_revert),
        )
        .route("/v1/streams", get(list_streams))
        .route("/v1/streams/{id}", get(get_stream))
        .route("/v1/report", get(get_capture_report))
        .route("/v1/stats", get(get_stats))
        .route("/v1/aggregate", get(get_aggregate))
        .route("/v1/timeline", get(get_timeline))
        .route("/v1/talkers", get(get_talkers))
        .route("/v1/endpoints", get(get_endpoints))
        .route("/v1/security/findings", get(get_security_findings))
        .route("/v1/captures/compare", get(get_captures_compare))
        .route("/v1/filters", get(get_named_filters))
        .route("/v1/filters/validate", get(get_filter_validation))
        // Relay statistics (ST5). Each transmits once, behind
        // --api-allow-relay-query; the /call/ segment keeps C2 from colliding
        // with the static /names path. Polling (C5) is not offered here.
        .route("/v1/relay/stats", get(get_relay_stats))
        .route("/v1/relay/stats/names", get(get_relay_stat_names))
        // The reading this run's own poll obtained: reading it transmits
        // nothing, and starting a poll is still CLI only.
        .route("/v1/relay/stats/polled", get(get_relay_stats_polled))
        .route("/v1/relay/stats/call/{call_id}", get(get_relay_stats_call))
        .route("/v1/relay/compare/{call_id}", get(get_relay_compare))
        .route("/v1/relay/holdings", get(get_relay_holdings))
        .route("/v1/relay/holdings/{call_id}", get(get_relay_holdings_call))
        .route("/v1/relay/sessions", get(get_relay_sessions))
        .route("/v1/runtime", get(get_runtime))
        .route("/v1/capabilities", get(get_capabilities))
        .route("/v1/inventory", get(get_inventory))
        .route("/v1/fleet/drill", get(get_fleet_drill))
        .route("/metrics", get(get_metrics));
    let router = if with_console {
        console::mount(router)
    } else {
        router
    };
    router
        .with_state(state)
        // Request hardening on every route.
        .layer(axum::middleware::from_fn(refuse_password_in_url_mw))
        .layer(axum::middleware::from_fn(request_timeout_mw))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
}

/// Parse a bind address string into a `SocketAddr`.
///
/// Accepts:
/// - `":8080"` or `"8080"` — binds to `127.0.0.1:8080` (D18 default)
/// - `"0.0.0.0:8080"` — binds to all interfaces
/// - Any valid `addr:port` pair
///
/// # Arguments
///
/// * `addr` — The bind address string from the CLI.
///
/// # Errors
///
/// Returns `crate::Error::InvalidBindAddr` (carrying the input and a
/// reason string) when the input is neither a bare port, a `:port`
/// shorthand, nor a valid `addr:port` pair.
pub fn parse_bind_addr(addr: &str) -> Result<SocketAddr, crate::Error> {
    output::parse_listen_addr(addr, "bind address")
}

/// Configuration for the API server.
#[derive(Debug, Clone, Default)]
pub struct ApiServerConfig {
    /// Maximum concurrently in-flight requests (0 = unlimited). Named for the
    /// `--api-max-conn` CLI flag, but `serve_on` holds the permit for the
    /// lifetime of a request, so it caps in-flight requests, not open TCP
    /// connections.
    pub max_conn: u32,
    /// `--api-tls-cert`: the PEM certificate chain to serve HTTPS with.
    /// Given with `tls_key`, the API speaks HTTPS only; given alone, it is a
    /// startup error.
    pub tls_cert: Option<String>,
    /// `--api-tls-key`: the PEM private key for `tls_cert`.
    pub tls_key: Option<String>,
    /// `--api-tls-client-ca` / `--api-tls-client-auth`: which client
    /// certificates the HTTPS handshake asks for and accepts. The default
    /// asks for none.
    pub client_auth: crate::config::ClientCertAuth,
    /// `--api-allowed-host` / `[api] allowed_hosts`: `Host` values served
    /// beyond the loopback names and the bound address. `*` disables the
    /// check. See [`crate::host_allowlist`].
    pub allowed_hosts: Vec<String>,
    /// `--api-console` / `[api] console`: serve the web console's static
    /// files under `/console/` on this listener. Off by default.
    pub console: bool,
    /// Which listener this is, for the messages about plain HTTP.
    pub listener: crate::plain_http::HttpListener,
    /// The plain HTTP this listener may serve. The default allows it on
    /// loopback only.
    pub plain_http: crate::plain_http::PlainHttp,
}

/// How long a connecting client has to finish its TLS handshake. The same
/// figure for every listener that serves HTTPS: see
/// `crate::tls_listener::HANDSHAKE_TIMEOUT`.
pub const API_TLS_HANDSHAKE_TIMEOUT: Duration = crate::tls_listener::HANDSHAKE_TIMEOUT;

/// TLS handshakes the API runs at once before it sheds new connections. See
/// `crate::tls_listener::MAX_HANDSHAKES`. Separate from `--api-max-conn`,
/// which caps requests in flight once a connection is established, over HTTPS
/// as over plain HTTP.
pub const API_TLS_MAX_HANDSHAKES: usize = crate::tls_listener::MAX_HANDSHAKES;

/// A bound API listener from [`prepare_listener`], with the TLS
/// configuration it serves when `--api-tls-cert`/`--api-tls-key` were given.
#[derive(Debug)]
pub struct ApiListener {
    /// The bound, non-blocking socket.
    tcp: std::net::TcpListener,
    /// `Some` when the API serves HTTPS.
    tls: Option<Arc<rustls::ServerConfig>>,
}

impl ApiListener {
    /// The address the listener is bound to (the real port when `:0` was
    /// asked for).
    ///
    /// # Errors
    ///
    /// As [`std::net::TcpListener::local_addr`].
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    /// Whether this listener serves HTTPS.
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }
}

/// Start the API server on the given address.
///
/// This function blocks the current tokio runtime until the server is
/// shut down. It should be spawned in a dedicated thread or task.
///
/// # Arguments
///
/// * `bind_addr` — Address to bind the TCP listener on.
/// * `state` — Shared stores, verifier, and rate limiter.
/// * `server_config` — Request cap and TLS files.
///
/// # Errors
///
/// Propagates every failure from `prepare_listener` (bad TLS files,
/// unauthenticated non-loopback bind, bind failure) and `serve_on`.
///
/// # Side effects
///
/// Binds a TCP listener and serves HTTP or HTTPS until shutdown; logs a
/// warning when it serves plain HTTP off loopback.
pub async fn run_server(
    bind_addr: SocketAddr,
    state: ApiState,
    server_config: ApiServerConfig,
) -> Result<(), crate::Error> {
    let listener = prepare_listener(bind_addr, &state.verifier, &server_config)?;
    serve_on(listener, state, server_config).await
}

/// Vet the API configuration, load its TLS files and bind its listener
/// synchronously, so configuration and bind errors (port in use,
/// unauthenticated non-loopback bind, an unreadable or mismatched
/// certificate and key) surface on the caller's thread BEFORE the TUI takes
/// over the terminal — logged from the detached servers thread they are
/// invisible.
///
/// # Arguments
///
/// * `bind_addr` — Requested listen address.
/// * `verifier` — Used to decide whether the bind-auth policy is satisfied.
/// * `server_config` — The TLS files, if any.
///
/// # Returns
///
/// The bound listener, with its TLS configuration, ready for `serve_on`.
///
/// # Errors
///
/// Returns `crate::Error::Server`, naming the file at fault, when only one of
/// `--api-tls-cert`/`--api-tls-key` is given, when either file cannot be
/// read, holds no certificate or no private key, when the key is readable by
/// any user, or when the key is not the certificate's. Also when the bind is
/// non-loopback with no authentication configured, or without a certificate
/// and without `plain_http` allowing it ([`crate::plain_http`]), or when
/// binding or configuring the listener fails.
///
/// # Side effects
///
/// Reads both TLS files, binds the OS socket, and logs a warning when plain
/// HTTP is allowed off loopback.
pub fn prepare_listener(
    bind_addr: SocketAddr,
    verifier: &crate::auth::TokenVerifier,
    server_config: &ApiServerConfig,
) -> Result<ApiListener, crate::Error> {
    let tls = api_tls_config(server_config)?;

    enforce_bind_auth_policy(&bind_addr, verifier)?;
    server_config
        .plain_http
        .check(server_config.listener, bind_addr, tls.is_some())
        .map_err(crate::Error::Server)?;

    let listener = std::net::TcpListener::bind(bind_addr)
        .map_err(|e| crate::Error::Server(format!("failed to bind API to {bind_addr}: {e}")))?;
    // tokio's from_std requires the listener to be non-blocking already.
    listener
        .set_nonblocking(true)
        .map_err(|e| crate::Error::Server(format!("failed to configure the API listener: {e}")))?;
    Ok(ApiListener { tcp: listener, tls })
}

/// The HTTPS configuration `server_config` asks for, or `None` for plain
/// HTTP.
///
/// # Errors
///
/// `crate::Error::Server` naming the file at fault: only one of the two
/// flags, an unreadable file, no certificate, no private key, a
/// world-readable key, or a key that is not the certificate's. Also a client
/// CA setting [`crate::cli::client_auth_problem`] refuses, or a client CA
/// file that cannot be read, holds no certificate, or any user can write.
fn api_tls_config(
    server_config: &ApiServerConfig,
) -> Result<Option<Arc<rustls::ServerConfig>>, crate::Error> {
    let cert = server_config.tls_cert.as_deref();
    let key = server_config.tls_key.as_deref();
    if let Some(problem) = crate::cli::api_tls_pair_problem(cert, key) {
        return Err(crate::Error::Server(problem));
    }
    if let Err(problem) = crate::cli::client_auth_problem(
        crate::cli::API_CLIENT_AUTH_LABELS,
        &server_config.client_auth,
        cert.is_some() && key.is_some(),
    ) {
        return Err(crate::Error::Server(problem));
    }
    let (Some(cert), Some(key)) = (cert, key) else {
        return Ok(None);
    };
    crate::tls_listener::https_config(
        (std::path::Path::new(cert), std::path::Path::new(key)),
        crate::cli::API_TLS_FLAGS,
        &server_config.client_auth,
        "API TLS",
    )
    .map(Some)
    .map_err(|e| crate::Error::Server(format!("{e:#}")))
}

/// Serve the REST API on an already-bound listener from `prepare_listener`.
///
/// # Arguments
///
/// * `listener` — Bound listener to serve on, HTTPS when it carries a TLS
///   configuration.
/// * `state` — Shared stores, verifier, and rate limiter.
/// * `server_config` — `max_conn > 0` adds a semaphore middleware that caps
///   concurrently in-flight requests, answering 503 once that many are being
///   handled at once. Despite the `max_conn` name, the permit is held for the
///   duration of a request (not a TCP connection), so it bounds in-flight
///   requests, not open connections. It applies over HTTPS exactly as over
///   plain HTTP, since both serve the same router.
///
/// # Errors
///
/// Returns `crate::Error::Server` if the listener cannot be registered with
/// tokio or the axum server itself fails.
///
/// # Side effects
///
/// Runs the HTTP accept loop until shutdown (never returns `Ok` before
/// then) and logs the actual bound address at startup.
pub async fn serve_on(
    listener: ApiListener,
    state: ApiState,
    server_config: ApiServerConfig,
) -> Result<(), crate::Error> {
    let max_inflight = server_config.max_conn;
    let bound = listener.local_addr().map_err(|e| {
        crate::Error::Server(format!("failed to read the API listener address: {e}"))
    })?;
    let hosts = HostAllowlist::new(bound, &server_config.allowed_hosts);
    if hosts.is_disabled() {
        tracing::warn!(
            "REST API Host-header check disabled via --api-allowed-host '*' — \
             a web page can reach this API through DNS rebinding"
        );
    } else {
        tracing::info!("REST API allowed Host headers: {:?}", hosts.describe());
    }
    let router = served_router(state, server_config.console);

    // Wrap with an in-flight-request limiter if the cap is enabled. The
    // semaphore permit is held for the whole request, so it bounds requests
    // in flight, not open TCP connections.
    let router = if max_inflight > 0 {
        let inflight_limiter = Arc::new(tokio::sync::Semaphore::new(max_inflight as usize));
        tracing::info!("API server max in-flight requests: {}", max_inflight);
        router.layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let sem = Arc::clone(&inflight_limiter);
                async move {
                    let _permit = match sem.try_acquire() {
                        Ok(p) => p,
                        Err(_) => {
                            return Ok::<_, std::convert::Infallible>(
                                StatusCode::SERVICE_UNAVAILABLE.into_response(),
                            );
                        }
                    };
                    Ok(next.run(req).await)
                }
            },
        ))
    } else {
        router
    };

    // Outermost, so a request from a rebound name is refused before the rate
    // limiter, the in-flight cap or any handler sees it.
    let router = with_host_allowlist(router, hosts);

    serve_router(listener, router).await
}

/// `router` behind the `Host` allowlist: a request whose `Host` is not on
/// `hosts` gets a problem response (`403`, or `400` for a missing or
/// malformed `Host`) and never reaches a route.
///
/// # Arguments
///
/// * `router` — the API router, already carrying its state.
/// * `hosts` — the allowlist built from the bound address and
///   `--api-allowed-host`.
pub fn with_host_allowlist(router: Router, hosts: HostAllowlist) -> Router {
    let hosts = Arc::new(hosts);
    router.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let hosts = Arc::clone(&hosts);
            async move {
                let verdict = hosts.check(
                    req.headers()
                        .get(axum::http::header::HOST)
                        .map(axum::http::HeaderValue::as_bytes),
                    req.uri()
                        .authority()
                        .map(axum::http::uri::Authority::as_str),
                );
                match verdict {
                    Ok(()) => next.run(req).await,
                    Err(rejection) => {
                        tracing::warn!(
                            "REST API refused a request by its Host header \
                             (possible DNS rebinding): {rejection:?}"
                        );
                        Problem::detailed(
                            StatusCode::from_u16(rejection.status())
                                .unwrap_or(StatusCode::FORBIDDEN),
                            rejection.message("--api-allowed-host"),
                        )
                        .into_response()
                    }
                }
            }
        },
    ))
}

/// Serve `router` on `listener`, over TLS when the listener carries a TLS
/// configuration, with the peer's `SocketAddr` as `ConnectInfo` either way —
/// the rate limiter and the loopback checks key on it.
///
/// # Errors
///
/// `crate::Error::Server` if the listener cannot be registered with tokio or
/// the server fails.
///
/// # Side effects
///
/// Logs the bound address, then serves until shutdown.
pub(crate) async fn serve_router(
    listener: ApiListener,
    router: Router,
) -> Result<(), crate::Error> {
    let ApiListener { tcp, tls } = listener;
    // Outermost: an answer any layer or route gives before the body is read
    // ends the connection cleanly (the REST API, its console, and the fleet
    // center, which serves through here too).
    let router = crate::early_answer::close_after_early_answers(router);
    let listener = tokio::net::TcpListener::from_std(tcp)
        .map_err(|e| crate::Error::Server(format!("failed to register the API listener: {e}")))?;
    log_listening(&listener, tls.is_some());

    let served = match tls {
        None => {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        }
        // The peer address and the verified client certificate, if any,
        // reach handlers through `into_tls_service`.
        Some(config) => {
            let tls_listener = api_tls_listener(listener, config)?;
            axum::serve(tls_listener, crate::tls_listener::into_tls_service(router)).await
        }
    };
    served.map_err(|e| crate::Error::Server(format!("API server error: {e}")))
}

/// [`serve_router`] for a listener that must not wait on a slow client: a
/// connection whose request line and headers have not all arrived within
/// `header_timeout` is closed, while it is idle between requests too. The
/// fleet center serves through here; `axum::serve` has no such bound.
///
/// Each request carries `ConnectInfo<SocketAddr>` and, over HTTPS with a
/// verified client certificate, a [`crate::tls_listener::ClientIdentity`],
/// as through [`serve_router`]. HTTP/1.1 only, as there.
///
/// # Errors
///
/// `crate::Error::Server` if the listener cannot be registered with tokio or
/// the TLS listener cannot start.
///
/// # Side effects
///
/// Logs the bound address, then accepts until the future is dropped.
pub(crate) async fn serve_router_timed(
    listener: ApiListener,
    router: Router,
    header_timeout: std::time::Duration,
) -> Result<(), crate::Error> {
    let ApiListener { tcp, tls } = listener;
    let router = crate::early_answer::close_after_early_answers(router);
    let listener = tokio::net::TcpListener::from_std(tcp)
        .map_err(|e| crate::Error::Server(format!("failed to register the API listener: {e}")))?;
    log_listening(&listener, tls.is_some());
    match tls {
        None => loop {
            match listener.accept().await {
                Ok((io, addr)) => serve_timed_connection(io, addr, None, &router, header_timeout),
                Err(e) => accept_failed(&e).await,
            }
        },
        Some(config) => {
            let mut tls_listener = api_tls_listener(listener, config)?;
            loop {
                let (io, addr) = axum::serve::Listener::accept(&mut tls_listener).await;
                let client = crate::tls_listener::verified_client(&io);
                serve_timed_connection(io, addr, client, &router, header_timeout);
            }
        }
    }
}

/// After a failed `accept`: wait a second when the process is out of file
/// descriptors or memory, as `axum::serve` does, so the loop does not spin;
/// a failure of one connection is passed over.
async fn accept_failed(e: &std::io::Error) {
    use std::io::ErrorKind;
    if !matches!(
        e.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    ) {
        tracing::warn!("API listener: accept failed: {e}; trying again in a second");
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// Serve one connection of [`serve_router_timed`] on a task of its own.
fn serve_timed_connection<I>(
    io: I,
    addr: SocketAddr,
    client: Option<crate::tls_listener::ClientIdentity>,
    router: &Router,
    header_timeout: std::time::Duration,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let router = router.clone();
    let service = hyper::service::service_fn(
        move |mut request: axum::http::Request<hyper::body::Incoming>| {
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(addr));
            if let Some(client) = &client {
                request.extensions_mut().insert(client.clone());
            }
            tower::ServiceExt::oneshot(router.clone(), request.map(axum::body::Body::new))
        },
    );
    tokio::spawn(async move {
        let served = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(header_timeout)
            .serve_connection(hyper_util::rt::TokioIo::new(io), service)
            .await;
        if let Err(e) = served {
            tracing::debug!("API connection from {addr} ended: {e}");
        }
    });
}

/// Log what the REST API listener serves and the address it is bound to.
fn log_listening(listener: &tokio::net::TcpListener, serves_tls: bool) {
    if serves_tls {
        tracing::info!(
            "REST API serves HTTPS only ({}, ALPN http/1.1)",
            crate::tls_files::served_versions(crate::tls_files::active_profile())
        );
    }
    // Log the *actual* bound address: with port 0 the OS assigns an ephemeral
    // port, so logging the requested address would print ":0". Matches the
    // MCP HTTP server.
    match listener.local_addr() {
        Ok(addr) => tracing::info!("REST API listening on {}", addr),
        Err(_) => tracing::info!("REST API listening"),
    }
}

/// Wrap the REST API's TCP listener in the TLS accept loop.
///
/// # Errors
///
/// `crate::Error::Server` when the TLS listener cannot start.
fn api_tls_listener(
    listener: tokio::net::TcpListener,
    config: Arc<rustls::ServerConfig>,
) -> Result<TlsListener, crate::Error> {
    TlsListener::new(
        "API TLS",
        listener,
        config,
        API_TLS_HANDSHAKE_TIMEOUT,
        API_TLS_MAX_HANDSHAKES,
    )
    .map_err(|e| crate::Error::Server(format!("failed to start the API TLS listener: {e}")))
}

// ── Auth + rate-limit helpers ───────────────────────────────────────

/// Refuse to start a non-loopback bind when no authentication is configured,
/// matching the MCP HTTP transport's rule. A public, unauthenticated REST API
/// would expose all captured SIP/RTP metadata to anyone who can reach the port.
///
/// # Arguments
///
/// * `bind_addr` — Requested listen address.
/// * `verifier` — Consulted for whether any credential is configured.
///
/// # Errors
///
/// Returns `crate::Error::Server` with remediation guidance when the bind
/// is non-loopback and the verifier has no keys configured.
fn enforce_bind_auth_policy(
    bind_addr: &SocketAddr,
    verifier: &crate::auth::TokenVerifier,
) -> Result<(), crate::Error> {
    if !bind_addr.ip().is_loopback() && verifier.is_unconfigured() {
        return Err(crate::Error::Server(format!(
            "REST API refuses to start: --api {bind_addr} is non-loopback but no \
             --api-key / SIPNAB_API_KEY or --api-signing-key / SIPNAB_API_SIGNING_KEY \
             was supplied. Bind 127.0.0.1, or configure authentication."
        )));
    }
    Ok(())
}

/// Check authentication. Returns `Err(StatusCode)` if auth fails.
///
/// # Arguments
///
/// * `state` — Holds the token verifier.
/// * `headers` — Request headers; the `Authorization` header is inspected.
///
/// # Returns
///
/// `Ok(())` when auth is unconfigured (disabled) or a valid
/// `Bearer <token>` credential is presented; `Err(401 UNAUTHORIZED)` for a
/// missing, non-ASCII, non-Bearer, or unverifiable credential.
fn check_auth(state: &ApiState, headers: &HeaderMap, required_scope: &str) -> Result<(), Problem> {
    authenticate(state, headers, required_scope).map(|_| ())
}

/// [`check_auth`], returning the credential it accepted: `None` when this
/// server checks no credentials at all.
fn authenticate(
    state: &ApiState,
    headers: &HeaderMap,
    required_scope: &str,
) -> Result<Option<crate::auth::AcceptedToken>, Problem> {
    // No signing keys and no static secret configured ⇒ auth disabled
    // (loopback-allowed behavior unchanged from before this feature).
    if state.verifier.is_unconfigured() {
        return Ok(None);
    }

    verify_bearer(&state.verifier, headers, required_scope).map(Some)
}

/// The credential in `headers`' `Authorization: Bearer` header, verified
/// by `verifier` for `required_scope`.
///
/// The one reading of the header for every HTTP surface that takes these
/// tokens: the REST API and the fleet center (`sipnab fleet serve`).
///
/// # Errors
///
/// `401` when the header is missing, is not `Bearer`, or the credential is
/// invalid, expired, revoked or scoped too narrowly.
pub(crate) fn verify_bearer(
    verifier: &crate::auth::TokenVerifier,
    headers: &HeaderMap,
    required_scope: &str,
) -> Result<crate::auth::AcceptedToken, Problem> {
    bearer_claims(verifier, headers)
        .filter(|accepted| crate::auth::scope_satisfies(&accepted.scope, required_scope))
        .ok_or_else(|| Problem::new(StatusCode::UNAUTHORIZED))
}

/// The credential in `headers`' `Authorization: Bearer` header, verified by
/// `verifier` in all but its scope ([`crate::auth::TokenVerifier::verify_claims`]);
/// `None` when the header is missing, is not `Bearer`, or the credential is
/// invalid, expired or revoked.
pub(crate) fn bearer_claims(
    verifier: &crate::auth::TokenVerifier,
    headers: &HeaderMap,
) -> Option<crate::auth::AcceptedToken> {
    let auth_str = headers.get("authorization")?.to_str().ok()?;
    // RFC 7235 section 2.1 makes the auth-scheme case-insensitive, so match
    // `Bearer` without regard to case (a spec-legal `bearer <token>` was
    // rejected before). The token is everything after the first space, exactly
    // as `strip_prefix("Bearer ")` took it.
    let (scheme, token) = auth_str.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    verifier.verify_claims(token, chrono::Utc::now().timestamp())
}

/// Check rate limit. Returns `Err(StatusCode)` if over limit.
///
/// # Arguments
///
/// * `state` — Holds the shared per-IP rate limiter.
/// * `ip` — Client IP charged for this request.
///
/// # Returns
///
/// `Ok(())` under the limit; `Err(503 SERVICE_UNAVAILABLE)` when over.
///
/// # Side effects
///
/// Takes the rate-limiter mutex and mutates its per-IP counters (see
/// `RateLimiter::check`).
fn check_rate_limit(state: &ApiState, ip: IpAddr) -> Result<(), Problem> {
    let mut limiter = state.rate_limiter.lock();
    if limiter.check(ip) {
        Ok(())
    } else {
        Err(Problem::new(StatusCode::SERVICE_UNAVAILABLE))
    }
}

/// Combined auth + rate-limit guard for protected endpoints.
///
/// Uses the real client IP from `ConnectInfo<SocketAddr>` (provided by
/// `into_make_service_with_connect_info`) for rate limiting. X-Forwarded-For
/// and X-Real-IP headers are NOT trusted, as they are attacker-controlled.
///
/// # Returns
///
/// `Ok(())` when both checks pass; `Err(503)` when the client IP is over its
/// request budget (checked first, so every request — including one that will
/// fail auth — is charged, throttling brute-force of the Bearer token); or
/// `Err(401)` on auth failure.
///
/// # Side effects
///
/// Mutates the shared rate limiter via `check_rate_limit`.
fn guard(state: &ApiState, headers: &HeaderMap, client_ip: IpAddr) -> Result<(), Problem> {
    // SCOPE_FULL is the default on purpose: it is the RESTRICTIVE direction.
    // A `full` token satisfies every requirement, so demanding `full` admits
    // only full tokens, while demanding `metrics` would admit both. A route
    // added later and wired to this function therefore inherits "full tokens
    // only" rather than quietly accepting a scrape-only credential.
    guard_scoped(state, headers, client_ip, crate::auth::SCOPE_FULL)
}

/// The guard for a route that changes another system: TFPS ban and unban.
///
/// Two locks, in this order. The token must carry scope `actions` (`401`
/// otherwise, like any credential scoped too narrowly), and the server must
/// have enabled TFPS actions for REST (`403` otherwise, naming the setting).
/// Only then is there a permit to act with.
///
/// Returns the caller as the journal names it: `token:<id>` for a token with
/// an id, `token` for a credential without one, and `peer:<address>` on a
/// server that checks no credentials. Never the credential itself.
fn action_guard(
    state: &ApiState,
    headers: &HeaderMap,
    client_ip: IpAddr,
) -> Result<GuardedCaller, Problem> {
    check_rate_limit(state, client_ip)?;
    let accepted = authenticate(state, headers, crate::auth::SCOPE_ACTIONS)?;
    state
        .actions
        .permit(
            crate::security::actions::ActionTarget::Tfps,
            crate::security::actions::ActionSurface::Rest,
        )
        .map_err(|refusal| Problem::detailed(StatusCode::FORBIDDEN, refusal.to_string()))?;
    Ok(match accepted {
        Some(token) => GuardedCaller {
            name: crate::security::actions::token_caller(token.id.as_deref()),
            admin: token.scope == crate::auth::SCOPE_ADMIN,
        },
        None => GuardedCaller {
            name: format!("peer:{client_ip}"),
            admin: false,
        },
    })
}

/// The caller [`action_guard`] admitted: how the journal names it, and
/// whether its token holds the `admin` scope, which lifts a ban another
/// caller placed.
struct GuardedCaller {
    /// How the journal names the caller: `token:<id>`, `token` or
    /// `peer:<address>`.
    name: String,
    /// The caller's token holds the `admin` scope.
    admin: bool,
}

impl GuardedCaller {
    /// The caller as the actions service takes it.
    fn as_caller(&self) -> crate::security::actions::ActionCaller<'_> {
        crate::security::actions::ActionCaller {
            name: &self.name,
            admin: self.admin,
        }
    }
}

/// Run one action through the service, off the async runtime: the service
/// writes the journal with `fsync` and waits for `tfps_ctl`.
async fn run_action<T, F>(state: &ApiState, f: F) -> Result<Json<T>, Problem>
where
    T: Send + 'static,
    F: FnOnce(
            &crate::security::actions::ActionService,
            u64,
            std::time::Instant,
        ) -> Result<T, crate::security::actions::ActionError>
        + Send
        + 'static,
{
    let Some(service) = state.actions.service().cloned() else {
        return Err(Problem::detailed(
            StatusCode::SERVICE_UNAVAILABLE,
            "actions are enabled but their journal is not open, so none may run",
        ));
    };
    let now_unix = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    let done =
        tokio::task::spawn_blocking(move || f(&service, now_unix, std::time::Instant::now()))
            .await
            .map_err(|_| Problem::new(StatusCode::INTERNAL_SERVER_ERROR))?
            .map_err(action_problem)?;
    Ok(Json(done))
}

/// The status an action's refusal is answered with.
///
/// `403` the action is not enabled here; `422` the address or lifetime is
/// not allowed; `429` a rate limit, with `Retry-After`; `409` sipnab did not
/// place the ban it was asked to lift; `403` too when another caller placed it
/// and the caller holds no `admin` scope; `503` the journal cannot be used or
/// earlier actions are unresolved; `502` TFPS could not be asked.
fn action_problem(e: crate::security::actions::ActionError) -> Problem {
    use crate::security::actions::ActionError as E;
    let detail = e.to_string();
    match e {
        E::NotEnabled(_) => Problem::detailed(StatusCode::FORBIDDEN, detail),
        E::Rule(_) => Problem::detailed(StatusCode::UNPROCESSABLE_ENTITY, detail),
        E::Throttled(t) => Problem::detailed(StatusCode::TOO_MANY_REQUESTS, detail)
            .retry_after(t.retry_after().as_secs().max(1)),
        E::NotOwned => Problem::detailed(StatusCode::CONFLICT, detail),
        E::NotYours { .. } => Problem::detailed(StatusCode::FORBIDDEN, detail),
        E::InDoubt(_) | E::JournalUnusable(_) => {
            Problem::detailed(StatusCode::SERVICE_UNAVAILABLE, detail)
        }
        E::Tfps(_) | E::Unanswered(_) => Problem::detailed(StatusCode::BAD_GATEWAY, detail),
    }
}

/// [`guard`], with the scope a caller demands stated explicitly.
///
/// # Arguments
///
/// * `state` — holds the rate limiter and token verifier.
/// * `headers` — request headers; the `Authorization` header is inspected.
/// * `client_ip` — peer address, charged to the per-IP rate budget.
/// * `required_scope` — [`crate::auth::SCOPE_FULL`] or
///   [`crate::auth::SCOPE_METRICS`].
///
/// # Errors
///
/// `503` when over the rate budget — NOT `429`, and the difference matters to
/// a caller: the limiter runs BEFORE auth, so a `503` says nothing about the
/// credential because nothing has looked at it yet. `401` when the credential
/// is missing, malformed, unverifiable, or scoped too narrowly for this route.
///
/// # Side effects
///
/// Mutates the shared rate limiter via `check_rate_limit`.
fn guard_scoped(
    state: &ApiState,
    headers: &HeaderMap,
    client_ip: IpAddr,
    required_scope: &str,
) -> Result<(), Problem> {
    // Rate-limit BEFORE authenticating: if auth ran first, a wrong-token
    // request would 401 without ever touching the limiter, letting an
    // attacker brute-force the token at unlimited speed. Charging every
    // request to the per-IP budget throttles that flood.
    check_rate_limit(state, client_ip)?;
    check_auth(state, headers, required_scope)
}

// ── Handlers ────────────────────────────────────────────────────────

/// `GET /health` — always returns "ok" (200), no auth or rate limit.
#[utoipa::path(
    get,
    path = "/health",
    tag = "operations",
    summary = "Liveness check",
    description = "Answers 200 with the literal body `ok`, whatever else is wrong.\n\nDeliberately outside the guard: no credential, no rate limit, and no store access. A liveness probe that a rate limit could starve is a probe that reports an outage it caused, and one that reads the stores answers slowly on the capture that most needs watching.",
    responses(
        (status = 200, description = "The process is up. Deliberately outside the guard: no \
                                      credential, no rate limit, and no store access, so a \
                                      liveness probe cannot be starved by one and cannot read \
                                      anything.", body = String, content_type = "text/plain", example = json!("ok"))
    )
)]
async fn health_check() -> &'static str {
    "ok"
}

/// `GET /v1/inventory` — what this sipnab process is, for a fleet controller.
///
/// # Arguments
///
/// * `state` — Shared application state (for the meter, the interfaces and
///   the guard).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
///
/// # Returns
///
/// 200 with the [`crate::output::inventory::Inventory`] record; 401/503 from
/// the guard.
///
/// # Side effects
///
/// The first call hashes the running binary; every call reads the capture
/// interfaces' counters. Mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/inventory",
    tag = "operations",
    summary = "Fleet inventory of this process",
    description = "What this sipnab process is, for managing many instances as one fleet: the build (version, git commit and tag, dirty flag, target, compiled features, the `--version` line), SHA-256 of the running binary, the signature state, the configuration as digests only, the user id and privilege drop, pid, start time and uptime, the capture interfaces' error and drop counters, capture and HEP export counters, and the HEP listener's sender addresses.\n\nNo configuration value and no command-line argument is in the answer, only their SHA-256 digests, so a secret in either changes a digest and never appears. `signature.state` is always `unverified`: compare `binary.sha256` with the binary inside the release's attested tarball or package. Every field is the process's own claim.\n\nReached by a token with scope `inventory`, or `full` and the broader scopes. The MCP tool `fleet_inventory` returns the same fields and values.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The inventory record.", body = crate::output::inventory::Inventory),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 500, description = "The task that builds the record failed.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_inventory(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard_scoped(&state, &headers, addr.ip(), crate::auth::SCOPE_INVENTORY)?;
    // The builder the MCP tool calls, so the two surfaces cannot disagree.
    // Hashing the binary reads a file, so it runs off the async workers.
    let inventory = tokio::task::spawn_blocking(move || {
        crate::output::inventory::current(
            state.capture_meter.as_ref(),
            &state.capture_interfaces,
            state.started_at.elapsed().as_secs(),
        )
    })
    .await
    .map_err(|e| Problem::detailed(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(inventory))
}

/// Work that blocks and whose answer is JSON text. Boxed, so that the
/// runtime's task code is in the binary once for all of it and not once for
/// each route.
pub(crate) type JsonWork = Box<dyn FnOnce() -> Result<Vec<u8>, Problem> + Send>;

/// Run `work` off the async workers.
///
/// # Errors
///
/// What `work` returns, or `500` when it did not finish.
pub(crate) async fn run_json_work(work: JsonWork) -> Result<Vec<u8>, Problem> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err(Problem::new(StatusCode::INTERNAL_SERVER_ERROR)))
}

/// `body`, JSON text, as a `200`.
pub(crate) fn json_answer(body: Vec<u8>) -> axum::response::Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

/// Query parameters of `GET /v1/fleet/drill`.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FleetDrillParams {
    /// The window's start, RFC 3339: dialogs that began at this time or
    /// later. Required.
    pub from: Option<String>,
    /// The window's end, RFC 3339: dialogs that began before it. Required;
    /// at most a day after `from`.
    pub to: Option<String>,
    /// The Call-ID asked for. `call_id`, `filter` or both.
    pub call_id: Option<String>,
    /// A filter expression the dialogs must match (docs/filter-dsl.md).
    pub filter: Option<String>,
    /// The most dialogs the answer lists, 1 to 100. Default 20.
    pub limit: Option<usize>,
}

/// `GET /v1/fleet/drill` — a fleet center's drill-down into this member:
/// the dialogs of a window, from memory and then from the fleet history's
/// capture files.
///
/// # Arguments
///
/// * `state` — Shared application state (the stores and the history).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — The question.
///
/// # Returns
///
/// 200 with the [`crate::app::fleet_drill::DrillAnswer`]; 400 for a
/// question that is refused; 401 without a `fleet-drill` token; 403 on a
/// server that checks no credentials; 503 over the rate limit.
///
/// # Side effects
///
/// Reads capture files when the fleet history is on and the window starts
/// before what memory holds; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/fleet/drill",
    tag = "operations",
    summary = "Fleet drill-down into this member",
    description = "From 0.5.303. A fleet center's question for the calls of a time window this member still holds: a Call-ID, a filter, or both, in a window of at most a day. The answer lists each dialog found as this member's own `GET /v1/dialogs/{call_id}` answer, from memory first and then, with `[fleet] drill_history` on, from the capture files this run writes with `-O` and `--split`, read up to `[fleet] drill_max_mib`. A dialog found in a capture file is marked `capture_files`, with `unfilled: [\"media\"]` when the files hold no RTP of it.\n\nOnly a token of scope `fleet-drill` reaches this route, and it reaches nothing else; `full`, `actions` and `admin` do not. A server that checks no credentials answers 403. `complete` is false, with each reason in `incomplete`, whenever something the window could hold was left out; `status` is `aged_out` when nothing was found and the window ends before anything this member holds.",
    params(FleetDrillParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The member's answer: `status`, `holds`, `dialogs`, `matched`, `history`, `complete` and `incomplete`."),
        (status = 400, description = "A parameter is refused; the detail names it.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one that is not of scope `fleet-drill`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 403, description = "This server checks no credentials, so it cannot tell a fleet center's token.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_fleet_drill(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<FleetDrillParams>,
) -> Result<impl IntoResponse, Problem> {
    check_rate_limit(&state, addr.ip())?;
    // A server that checks no credentials would let anyone who reaches the
    // port read capture files: the drill route is never open.
    if state.verifier.is_unconfigured() {
        return Err(Problem::detailed(
            StatusCode::FORBIDDEN,
            "the drill route answers a fleet-drill token only, and this server checks no \
             credentials: start it with --api-signing-key or --api-signing-key-file",
        ));
    }
    check_auth(&state, &headers, crate::auth::SCOPE_FLEET_DRILL)?;
    let query = crate::app::fleet_drill::DrillQuery::new(
        params.call_id.as_deref(),
        params.filter.as_deref(),
        params.from.as_deref(),
        params.to.as_deref(),
        params.limit,
    )
    .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    let started = chrono::Utc::now()
        - chrono::Duration::from_std(state.started_at.elapsed()).unwrap_or_default();
    // Reading capture files blocks, so the whole answer runs off the async
    // workers.
    let work: JsonWork = Box::new(move || {
        let answer = crate::app::fleet_drill::answer(
            &query,
            &crate::app::fleet_drill::Memory {
                dialogs: &state.dialog_store,
                streams: &state.stream_store,
                started,
            },
            state.fleet_history.as_ref(),
            std::time::Instant::now() + crate::app::fleet_drill::READ_DEADLINE,
        )
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
        serde_json::to_vec(&answer)
            .map_err(|e| Problem::detailed(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
    });
    Ok(json_answer(run_json_work(work).await?))
}

/// `GET /v1/capabilities` — what this build can do and what the operator turned
/// on, so a client can discover the surface before a refusal it could have
/// predicted reads as a dead end (PAR3: the machine contract REST had lacked).
///
/// # Arguments
///
/// * `state` — Shared application state (for the relay opt-in and the guard).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
///
/// # Returns
///
/// 200 with the compiled feature set, the run's opt-ins and the running
/// libpcap; 401/503 from the guard.
///
/// # Side effects
///
/// One call into libpcap (`pcap_lib_version()`); mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/capabilities",
    tag = "operations",
    summary = "Server capabilities",
    description = "The build's compiled feature set — the same canonical list `--version` and the MCP `server_capabilities` tool report — the REST server's runtime opt-ins, and the libpcap this process runs.\n\nA program reads this before it asks: a capability absent from `features` is one this binary cannot do, and a runtime opt-in that is off is one this run did not turn on. A mid-integration refusal would blur those two facts, and this route keeps them apart.\n\n`libpcap` is `pcap_lib_version()` as the running process sees it, with the alternate capture backends (`netmap`, `dpdk`, `dag`, `snf`) its banner names. A backend missing from `named_backends` is unconfirmed rather than absent: libpcap names DPDK only in a DPDK-only build.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The build's features, the run's opt-ins and the running libpcap.", body = schema::Capabilities),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_capabilities(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // The one canonical list, so `--version`, the MCP tool and this route can
    // never claim different builds of the same binary.
    let mut features: Vec<String> = crate::cli::compiled_features()
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    features.sort();

    Ok(Json(schema::Capabilities {
        schema_version: 1,
        version: env!("CARGO_PKG_VERSION").to_string(),
        features,
        can_decrypt: cfg!(feature = "tls"),
        can_hep: cfg!(feature = "hep"),
        can_plugins: cfg!(feature = "plugins"),
        runtime: schema::CapabilitiesRuntime {
            api_allow_relay_query: state.relay_query.permit.is_some(),
            api_allow_vcon_fetch: state.vcon_fetch.is_ready(),
        },
        // The one report `--version`, the TUI help and MCP give, so no two
        // surfaces can describe different libraries.
        libpcap: schema::Libpcap::from(&crate::capture::libpcap::running()),
    }))
}

/// `GET /v1/dialogs/{call_id}/correlated` — the other legs of this call and the
/// strategy that matched each (PAR3: find_correlated on REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `call_id` — Call-ID of the dialog to correlate from.
///
/// # Returns
///
/// 200 with the correlated legs, highest score first; 404 when the Call-ID is
/// unknown; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog-store read lock while correlating; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/{call_id}/correlated",
    tag = "dialogs",
    summary = "Correlate a call's legs",
    description = "The other legs of this call across a B2BUA, SBC or PBX, each with the strategy that matched it and whether that strategy compared identifiers or guessed from timing.\n\nOne hop from one Call-ID. To walk a whole tree, follow each `call_id` back into this route. `heuristic_only` is true when every match is a timing guess, so a reader weighs the answer accordingly.",
    params(("call_id" = String, Path, description = "Call-ID of the dialog, percent-encoded. \
                                                     Call-IDs routinely carry `@` and may carry \
                                                     `;`, `+` or `/`.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The other legs of this call, each with the strategy that \
                                      matched it.", body = schema::Correlated),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No dialog carries that Call-ID in this capture.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_correlated(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // 404 an unknown Call-ID, the same answer `/v1/dialogs/{call_id}` gives, so
    // an empty-legs 200 always means "this call stands alone" and never "this
    // call is not here" — two facts a caller acts on differently. The answer
    // is the one `--correlate` prints.
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let answer = crate::output::query::correlated::correlated(
        &ds,
        &call_id,
        state.max_rows,
        capture_identity,
    );
    drop(ss);
    drop(ds);
    drop(capture);

    answer
        .map(Json)
        .ok_or_else(|| Problem::new(StatusCode::NOT_FOUND))
}

/// `GET /v1/dialogs/{call_id}/tree` — the whole tree of legs reachable from this
/// call, walked transitively across a B2BUA, SBC or PBX (PAR3: get_call_tree on
/// REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `call_id` — Call-ID of any leg of the call; the walk is symmetric.
///
/// # Returns
///
/// 200 with the tree, legs ordered by depth then creation time; 404 when the
/// Call-ID is unknown; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog-store read lock while walking; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/{call_id}/tree",
    tag = "dialogs",
    summary = "Walk a call's tree",
    description = "The whole tree of legs reachable from this call, walked transitively across a B2BUA, SBC or PBX — where `/correlated` answers one hop, this follows every identifier match to the end.\n\nA timing guess is a leaf: `followed` is false and its subtree is not searched, because a guess is not firm enough to walk through. `heuristic_edges` counts the guesses in the tree, and `truncated` is true when the row cap stopped the walk early. Follow each leg's `call_id` to `/v1/dialogs/{call_id}` for its detail.",
    params(("call_id" = String, Path, description = "Call-ID of any leg, percent-encoded. \
                                                     The walk is symmetric, so any leg returns \
                                                     the same tree, rooted differently.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The tree of legs, root included.", body = schema::CallTree),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No dialog carries that Call-ID in this capture.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_tree(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // The one walk, shared with the MCP `get_call_tree` tool; the answer is
    // the one `--call-tree` prints. 404 an unknown Call-ID, the same answer
    // the sibling routes give.
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let tree =
        crate::output::query::tree::call_tree(&ds, &call_id, state.max_rows, capture_identity);
    drop(ss);
    drop(ds);
    drop(capture);

    tree.map(Json)
        .ok_or_else(|| Problem::new(StatusCode::NOT_FOUND))
}

/// `GET /v1/aggregate` — count dialogs grouped by one dimension (PAR3:
/// aggregate_dialogs on REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — `by` (the dimension), optional `filter` and `top_n`.
///
/// # Returns
///
/// 200 with the buckets, largest first; 400 for an unknown dimension or a filter
/// that does not parse; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog- and stream-store read locks while tallying; mutates the
/// rate limiter.
#[utoipa::path(
    get,
    path = "/v1/aggregate",
    tag = "dialogs",
    summary = "Count dialogs by a dimension",
    description = "How many dialogs, grouped by one dimension — the same question the MCP `aggregate_dialogs` tool answers.\n\nOne dimension at a time: narrow with `filter` rather than asking for a second. The buckets are largest first, ties broken by value so the same store always gives the same answer, and `other_count` carries everything past `top_n` so the buckets plus it sum to `total_matched`. A `(none)` bucket counts the dialogs with no value for the dimension.",
    params(AggregateParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The buckets, largest first.", body = schema::Aggregate),
        (status = 400, description = "An unknown dimension, or a filter that does not parse.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_aggregate(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<AggregateParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    let key = params.by.as_deref().map(str::trim).unwrap_or("");
    crate::output::query::aggregate::check_dimension(key, "`filter`")
        .map_err(|why| Problem::detailed(StatusCode::BAD_REQUEST, why))?;

    // Same DSL and 400-on-parse-failure as `/v1/dialogs?filter=`.
    let dsl = compile_query_filter(
        &state.alias_thresholds,
        params.filter.as_deref(),
        params.named.as_deref(),
    )?;
    let top_n = resolve_page_limit(params.top_n, state.max_rows);

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // `select_dialogs` applies the filter and pairs each dialog with its
    // streams, the path the CLI and the MCP tool also take, so the surfaces
    // count the same store. The answer is the one `--count-by` prints.
    let selection = crate::sip::dsl::select_dialogs(dsl.as_ref(), &ds, &ss);
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let answer =
        crate::output::query::aggregate::aggregate(&selection, key, top_n, capture_identity);
    drop(selection);
    drop(ss);
    drop(ds);
    drop(capture);

    Ok(Json(answer))
}

/// `GET /v1/timeline` — call volume over time, in fixed-width buckets (PAR3:
/// timeline on REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — optional `bucket_seconds` (default 60).
///
/// # Returns
///
/// 200 with one row per interval, oldest first, gaps included; 400 for a zero
/// bucket width; 422 for a span wider than
/// [`crate::sip::dialog_store::MAX_TIMELINE_BUCKETS`] intervals; 401/503 from
/// the guard.
///
/// # Side effects
///
/// Holds the dialog-store read lock while bucketing; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/timeline",
    tag = "dialogs",
    summary = "Call volume over time",
    description = "How many calls opened over time, in fixed-width buckets — the volume series a dashboard polls, which no other route exposed.\n\nBuckets align to the epoch rather than to the first call, so two captures line up, and an empty interval is kept rather than dropped because an empty bucket is exactly what an outage looks like. The MCP `timeline` tool buckets the same way.",
    params(TimelineParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One row per interval, oldest first.", body = schema::Timeline),
        (status = 400, description = "A bucket width of zero.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 422, description = "The dialogs span more intervals of this width than one answer holds (100,000); the detail names a width that fits.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_timeline(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<TimelineParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    let width =
        crate::output::query::timeline::bucket_width(params.bucket_seconds).map_err(|why| {
            Problem::detailed(StatusCode::BAD_REQUEST, format!("bucket_seconds {why}"))
        })?;

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // The shared answer, so this route and `--timeline` print the same
    // histogram; its bucketing rule is the one the MCP `timeline` tool reads.
    // Every dialog in the store: this route takes no filter. A span too wide
    // for the width is the store's refusal, answered 422.
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let answer = crate::output::query::timeline::timeline(ds.iter(), width, capture_identity);
    drop(ss);
    drop(ds);
    drop(capture);

    Ok(Json(answer.map_err(|e| {
        Problem::detailed(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
    })?))
}

/// `GET /v1/dialogs/compare` — two calls side by side, with the fields that
/// differ named (PAR3: compare_dialogs on REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — `a` and `b`, the two Call-IDs to compare.
///
/// # Returns
///
/// 200 with the two summaries and the differing fields; 400 when `a` or `b` is
/// missing; 404 when either Call-ID has no dialog, naming which; 401/503 from
/// the guard.
///
/// # Side effects
///
/// Holds the dialog-store read lock while summarizing; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/compare",
    tag = "dialogs",
    summary = "Compare two calls side by side",
    description = "Two calls side by side — state, outcome code, message count and method set — with the fields that differ named for you. The same comparison the MCP `compare_dialogs` tool answers.\n\nA client could fetch both dialogs and diff them, but one asked to spot the difference itself will sometimes report a difference that is not there. This route names them: `differences` lists the fields that moved, a subset of `state`, `final_status_code`, `msg_count` and `methods`. A Call-ID with no dialog is a 404 that names which of the two is missing.",
    params(CompareParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The two summaries and the fields that differ.", body = schema::Comparison),
        (status = 400, description = "A missing `a` or `b` query parameter.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No dialog carries one of the two Call-IDs in this capture.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_compare(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<CompareParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    let a_id = params
        .a
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Problem::detailed(
                StatusCode::BAD_REQUEST,
                "the `a` query parameter is required: the Call-ID of the first call to compare",
            )
        })?;
    let b_id = params
        .b
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Problem::detailed(
                StatusCode::BAD_REQUEST,
                "the `b` query parameter is required: the Call-ID of the second call to compare",
            )
        })?;

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let a = ds.get(a_id).ok_or_else(|| {
        Problem::detailed(
            StatusCode::NOT_FOUND,
            format!("no dialog carries a='{a_id}'"),
        )
    })?;
    let b = ds.get(b_id).ok_or_else(|| {
        Problem::detailed(
            StatusCode::NOT_FOUND,
            format!("no dialog carries b='{b_id}'"),
        )
    })?;

    // The shared comparison rule, so this route and the MCP `compare_dialogs`
    // tool name the same differences; the answer is the one
    // `--compare-dialogs` prints.
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let answer = crate::output::query::compare::comparison(a, b, capture_identity);
    drop(ss);
    drop(ds);
    drop(capture);
    Ok(Json(answer))
}

/// `GET /v1/dialogs/tail` — dialogs changed since a cursor, for change-tracking
/// pollers (PAR3: tail_dialogs on REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — optional `since` cursor and `limit`.
///
/// # Returns
///
/// 200 with the dialogs changed after the cursor (in the order they changed)
/// and a `next_cursor` to resume from; 400 for a `since` that does not parse;
/// 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog-store read lock while paging; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/tail",
    tag = "dialogs",
    summary = "Poll for dialogs changed since a cursor",
    description = "The dialogs changed since your last poll — cursor-based change tracking, the pattern a monitoring system uses and one that `/v1/dialogs` offset pagination cannot express. The same question the MCP `tail_dialogs` tool answers.\n\nPass the previous response's `next_cursor` (`v2:<N>`) back as `since`, and only dialogs changed after it are returned, in the order they changed. A change is a message processed for the dialog, numbered by a sequence that only rises, so a message stamped older than one already read still brings its dialog back. A version-1 cursor (`<RFC 3339>|<Call-ID>`) is still read, as dialogs updated after that instant. Omit `since` on the first poll. The rows are the same summaries `/v1/dialogs` returns. `next_cursor` is null when nothing changed.",
    params(TailParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The changed dialogs and the cursor to resume from.", body = schema::TailPage),
        (status = 400, description = "A `since` cursor that does not parse: a `v2:` cursor without a whole number, a cursor version this sipnab does not read, or a version-1 cursor whose timestamp half is not RFC 3339.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_dialogs_tail(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<TailParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    let cursor = match params.since.as_deref() {
        Some(raw) => Some(
            crate::cursor::parse_tail_cursor(raw)
                .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, format!("since: {e}")))?,
        ),
        None => None,
    };
    let limit = resolve_page_limit(params.limit, state.max_rows);

    // The order + truncation + next_cursor rule is shared with the MCP
    // `tail_dialogs` tool, so the two surfaces page the same store the same
    // way. This surface renders each row with the same `dialog_summary` the
    // `/v1/dialogs` list uses.
    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let (page, next_cursor) = ds.tail_page(cursor.as_ref(), limit);
    let dialogs: Vec<Value> = page.iter().map(|&d| dialog_summary(d)).collect();
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    drop(ss);
    drop(ds);
    drop(capture);
    let returned = dialogs.len();

    Ok(Json(json!({
        "schema_version": 1,
        "dialogs": dialogs,
        "next_cursor": next_cursor,
        "returned": returned,
        // A cursor is meaningful only within one `instance`: a different one
        // means the file was swapped and the cursor no longer indexes it.
        "capture_identity": capture_identity,
    })))
}

/// `GET /v1/dialogs/rates` — carrier metrics per group (PAR3: group_dialogs on
/// REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — `by` dimension, optional `metrics` CSV, `filter`, `top_n`.
///
/// # Returns
///
/// 200 with the groups and their metrics, largest first; 400 for an unknown
/// dimension, an unknown metric, or an unparseable filter; 401/503 from the
/// guard.
///
/// # Side effects
///
/// Holds the dialog- and stream-store read locks while grouping; mutates the
/// rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/rates",
    tag = "dialogs",
    summary = "Carrier metrics per group",
    description = "ASR, NER, ACD, post-dial-delay percentiles, MOS p10 and a retransmit rate, grouped by one dimension — the carrier scorecard a monitoring system polls, which `/v1/aggregate` bare counts cannot express. The same figures the MCP `group_dialogs` tool computes.\n\nEvery figure carries the population it was computed over, and a metric its population cannot support comes back null with the reason in `not_grounded` rather than as a zero: an ASR of zero over a group of registrations is not a failing trunk. Groups are largest-first by dialog count, and `other_count` carries everything past `top_n`. Beyond the count dimensions this route also groups by `to_domain`, `hour` and `next_hop`.",
    params(RatesParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The groups and their metrics, largest first.", body = schema::Rates),
        (status = 400, description = "An unknown dimension, an unknown metric, or a filter that does not parse.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_rates(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<RatesParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // The dimension set is the shared groupable list plus the three this route
    // and the MCP `group_dialogs` tool add on top.
    let key = params.by.as_deref().map(str::trim).unwrap_or("");
    crate::output::query::rates::check_dimension(key, "`filter`")
        .map_err(|why| Problem::detailed(StatusCode::BAD_REQUEST, why))?;

    // Metrics: every one in the table's order, or the named ones sorted and
    // de-duplicated. An unknown name is a 400, the rule `group_dialogs`
    // applies, so a misspelled metric is named rather than silently dropped.
    let wanted = crate::output::query::rates::wanted_metrics(
        params.metrics.as_deref().map(|csv| csv.split(',')),
    )
    .map_err(|why| Problem::detailed(StatusCode::BAD_REQUEST, why))?;

    let dsl = compile_query_filter(
        &state.alias_thresholds,
        params.filter.as_deref(),
        params.named.as_deref(),
    )?;
    let top_n = resolve_page_limit(params.top_n, state.max_rows);

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let delay = crate::rtp::quality::MosDelay::from_capture(&ss);
    // Same filter + stream-pairing path `/v1/aggregate` takes, so the two
    // surfaces group the same store. The answer is the one `--rates-by`
    // prints; the per-group metric rule is shared with the MCP tool in
    // `crate::sip::group_metrics`.
    let selection = crate::sip::dsl::select_dialogs(dsl.as_ref(), &ds, &ss);
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let answer = crate::output::query::rates::rates(
        &selection,
        delay,
        key,
        &wanted,
        top_n,
        capture_identity,
    );
    drop(selection);
    drop(ss);
    drop(ds);
    drop(capture);

    Ok(Json(answer.map_err(|why| {
        Problem::detailed(StatusCode::INTERNAL_SERVER_ERROR, why)
    })?))
}

/// `GET /v1/talkers` — rank the busiest participants (PAR3: top_talkers on
/// REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — `by` dimension, optional `filter`, `limit`, `prefix_digits`.
///
/// # Returns
///
/// 200 with the ranked talkers, busiest first; 400 for an unknown dimension, a
/// zero-width prefix, or an unparseable filter; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog- and stream-store read locks while ranking; mutates the
/// rate limiter.
#[utoipa::path(
    get,
    path = "/v1/talkers",
    tag = "dialogs",
    summary = "Rank the busiest participants",
    description = "The busiest participants by `ip`, `ua` or `prefix` (the dialed number's leading digits), largest first — the volume-and-abuse view a dashboard polls, which no other route exposes. The same ranking the MCP `top_talkers` tool answers.\n\nEach row carries dialogs, messages, INVITEs, answered, failed, and the share of matched dialogs the talker appeared in. A dialog counts for every participant that took part in it, so `ip` and `ua` shares sum above 100%. `/v1/aggregate` answers the one-bucket-per-dialog question instead. `distinct_talkers` counts every talker, so a `limit`-bounded page is never mistaken for the whole ranking.",
    params(TalkersParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The ranked talkers, busiest first.", body = schema::Talkers),
        (status = 400, description = "An unknown dimension, a zero-width prefix, or a filter that does not parse.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_talkers(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<TalkersParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // One validated dimension, the same parse the MCP tool uses; the plain-text
    // refusal becomes a 400.
    let dimension = crate::sip::talkers::TalkerDimension::parse(
        params.by.as_deref().unwrap_or("").trim(),
        params.prefix_digits,
    )
    .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;

    let dsl = compile_query_filter(
        &state.alias_thresholds,
        params.filter.as_deref(),
        params.named.as_deref(),
    )?;
    let limit = resolve_page_limit(params.limit, state.max_rows);

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // Same filter + selection path `/v1/aggregate` and `/v1/dialogs/rates` take.
    // The answer is the one `--talkers` prints; the crediting rule is shared
    // with the MCP tool in `crate::sip::talkers`, the order in
    // `output::query::talkers::rank`.
    let selection = crate::sip::dsl::select_dialogs(dsl.as_ref(), &ds, &ss);
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let answer =
        crate::output::query::talkers::talkers(&selection, dimension, limit, capture_identity);
    drop(selection);
    drop(ss);
    drop(ds);
    drop(capture);

    Ok(Json(answer))
}

/// `GET /v1/endpoints` — everything one endpoint did (PAR3: describe_endpoint on
/// REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — exactly one of `ip` or `user`, and an optional `limit`.
///
/// # Returns
///
/// 200 with the endpoint report; 400 when neither or both selectors are given,
/// or an address does not parse; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog- and stream-store read locks while scanning; mutates the
/// rate limiter.
#[utoipa::path(
    get,
    path = "/v1/endpoints",
    tag = "dialogs",
    summary = "Everything one endpoint did",
    description = "Everything one endpoint did, selected by `ip` OR `user` (exactly one) — dialog counts by method and state, INVITE outcomes with a failure rate, REGISTER state, the `User-Agent` and `Server` banners it sent, the signaling-stack fingerprint read off its request syntax, a private-`Contact` rewrite check, its RTP streams, and a bounded page of its most recent dialogs. The counts cover every match, and only the dialog page is limited. The same facets the MCP `describe_endpoint` tool reports.\n\nSecurity findings are NOT here. The alert engine files them against a source address in a ring this route does not hold, so they are the separate security-findings capability. Banner text, codec tokens and dialog fields come back raw, the values a program keys on.",
    params(EndpointParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The endpoint report.", body = schema::EndpointDescription),
        (status = 400, description = "Neither or both of `ip`/`user`, or an address that does not parse.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_endpoints(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<EndpointParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    let selector =
        crate::sip::endpoint::Selector::parse(params.ip.as_deref(), params.user.as_deref())
            .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    let limit = resolve_page_limit(params.limit, state.max_rows);

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // The scan is shared with the MCP `describe_endpoint` tool. This surface
    // renders the raw values and omits findings — a separate capability. The
    // answer is the one `--endpoint-ip` and `--endpoint-user` print.
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let answer =
        crate::output::query::endpoint::endpoint(&ds, &ss, &selector, limit, capture_identity);
    drop(ss);
    drop(ds);
    drop(capture);

    Ok(Json(answer.json))
}

/// `GET /v1/security/findings` — the armed detectors' recorded findings (PAR3:
/// security_findings on REST).
///
/// # Arguments
///
/// * `state` — Shared application state (carries the alert engine and the armed
///   list).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — an optional comma-separated `kinds` filter, an optional `since`
///   RFC 3339 cursor, and an optional `limit`.
///
/// # Returns
///
/// 200 always — an empty list plus a `note` when no detector is armed, so a SOC
/// dashboard can tell "nothing tripped" from "nothing was watching"; 400 on an
/// unknown kind or a malformed `since`; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the alert-engine read lock while walking the ring; mutates the rate
/// limiter.
#[utoipa::path(
    get,
    path = "/v1/security/findings",
    tag = "security",
    summary = "sipnab's own detector findings",
    description = "The findings the armed detectors (`scanner`, `fraud`, `digest`, `reg_flood`) recorded, newest first — the poll a SOC dashboard makes, which sipnab only pushed to syslog and stderr before. The same ring the MCP `security_findings` tool reads.\n\nAn empty `findings` list is two different states, and `detection_armed` tells them apart: false means no detector was armed, so nothing could have been recorded, and a `note` says so. `total_matched` counts every finding the filter admits across the whole ring, so a bounded page is never read as the whole history. The `detail` line comes back raw, the value a program keys on.",
    params(SecurityFindingsParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The findings page, with the armed-state distinction.", body = schema::SecurityFindings),
        (status = 400, description = "An unknown `kinds` value, or a `since` that is not RFC 3339.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_security_findings(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<SecurityFindingsParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // A URL query cannot repeat a key into a list, so the kinds ride in one
    // comma-separated value. Empty segments are dropped so a trailing comma is
    // not a fifth, empty kind the vocabulary check would reject.
    let kinds: Vec<String> = params
        .kinds
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    // The vocabulary check, `since` parse, ring walk and armed/note assembly are
    // shared with the MCP tool in `crate::security::findings`.
    let (kinds, since) = crate::security::findings::parse_query(&kinds, params.since.as_deref())
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    let limit = resolve_page_limit(params.limit, state.max_rows);

    let (report, capture_identity) = {
        // Capture lock first, stores second, all three held together, and the
        // alert engine's read lock inside them -- the order MCP's
        // `security_findings` takes. Nothing takes the engine's lock and then a
        // store's, so the order cannot deadlock, and the findings and the
        // identity stamped on them describe one capture.
        let capture = state.capture.as_ref().map(|c| c.read());
        let ds = state.dialog_store.read();
        let ss = state.stream_store.read();
        let guard = state.alert_engine.as_ref().map(|e| e.read());
        let report = crate::security::findings::build_report(
            guard.as_deref(),
            &state.armed_detections,
            &kinds,
            since,
            limit,
        )
        .with_scanner_response(state.scanner_response);
        (report, capture_etag(capture.as_deref(), &ds, &ss))
    };

    let findings: Vec<schema::SecurityFinding> = report
        .rows
        .iter()
        .map(|f| schema::SecurityFinding {
            rule_name: f.rule_name.clone(),
            src_ip: f.src_ip.to_string(),
            // Raw: REST hands a program the detector's own line. The MCP tool
            // fences the `ua=` half; a SOC pipeline keys on it instead.
            detail: f.detail.clone(),
            timestamp: f.timestamp.to_rfc3339(),
        })
        .collect();

    Ok(Json(schema::SecurityFindings {
        schema_version: 1,
        returned: findings.len(),
        findings,
        total_matched: report.total_matched,
        truncated: report.truncated,
        armed_kinds: report.armed_kinds,
        detection_armed: report.detection_armed,
        scanner_response: report.scanner_response.to_string(),
        note: report.note,
        observation_gaps: report
            .observation_gaps
            .into_iter()
            .map(|g| schema::SecurityObservationGap {
                rule_name: g.rule_name,
                reason: g.reason,
                seen: g.seen,
                unestablished: g.unestablished,
                detail: g.detail,
            })
            .collect(),
        capture_identity,
    }))
}

/// `GET /v1/captures/compare` — diff two capture files by aggregate (PAR3:
/// compare_captures on REST).
///
/// # Arguments
///
/// * `state` — Shared application state (carries `--api-file-root`).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — `a` and `b` (bare filenames), an optional comma-separated
///   `dimensions`, and an optional `top_n`.
///
/// # Returns
///
/// 200 with the ranked diff; 400 on a bad path, a same-file pair, or an unknown
/// dimension; 422 when a side yielded no dialogs and reported why; 503 when the
/// server was started without `--api-file-root`; 401 from the guard.
///
/// # Side effects
///
/// Reads two files on a blocking task; bumps the process-wide undecodable-frame
/// tallies exactly as the MCP tool does; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/captures/compare",
    tag = "capture",
    summary = "Diff two capture files",
    description = "Diffs two capture files in `--api-file-root` by aggregate: per dimension, how many dialogs fell in each bucket in each capture and how far that moved, ranked so 'today is worse than yesterday, and here is where' is the first row. The poll a monitoring system makes; the same diff the MCP `compare_captures` tool answers.\n\nEach name is a bare FILENAME, never a path — a separator, a `..`, or a symlink out of the root is refused. Neither file becomes the capture this server serves. Bucket values come back raw, the values a program keys on. The route answers 503 until the server is started with `--api-file-root`, a file-reading capability that is off by default.",
    params(
        CaptureCompareParams,
        ("Sipnab-Archive-Password" = Option<String>, Header, format = Password, description = "A password for an encrypted ZIP named in `a` or `b`, for this request only and never remembered. Tried after the passwords the operator configured. Accepted from a loopback client, or from anywhere when the server runs with `--api-accept-archive-passwords` behind TLS. Never send one in the URL: a password-like query parameter is refused with 400. Every response to a request carrying it is `Cache-Control: no-store`."),
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The ranked per-dimension diff.", body = schema::CaptureComparisonView),
        (status = 400, description = "A name that is not a bare filename or resolves outside the root, two names for one file, an unknown dimension, or a password in the URL (treat it as exposed).", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 403, description = "`Sipnab-Archive-Password` from a client that is not on this host, without `--api-accept-archive-passwords`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 422, description = "A named capture yielded no dialogs and reported why; diffing against it would show every bucket collapsing to zero. An encrypted archive nothing opened names `encrypted_no_password` or `encrypted_wrong_password`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 429, description = "Too many wrong archive passwords from this client for one archive; `Retry-After` says when to try again.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "The server was started without `--api-file-root`, so capture comparison is not offered.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_captures_compare(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<CaptureCompareParams>,
) -> axum::response::Response {
    let carried = headers.contains_key(ARCHIVE_PASSWORD_HEADER);
    let mut involved = false;
    let mut response = match captures_compare(state, addr, &headers, params, &mut involved).await {
        Ok(json) => json.into_response(),
        Err(problem) => problem.into_response(),
    };
    // Never cached: not a response to a request that carried a password, and
    // not one that read a password-protected archive.
    if carried || involved {
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
    }
    response
}

/// Who sent a request, for counting its wrong archive passwords: a
/// fingerprint of its bearer token, or its address when it sent none. Never
/// the token itself.
fn archive_principal(headers: &HeaderMap, ip: IpAddr) -> String {
    match headers
        .get("authorization")
        .map(axum::http::HeaderValue::as_bytes)
    {
        Some(token) => {
            let digest = crate::crypto::sha256(token);
            let hex: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
            format!("token:{hex}")
        }
        None => format!("peer:{ip}"),
    }
}

/// The 403 for `Sipnab-Archive-Password` from a peer that is not this host,
/// without `--api-accept-archive-passwords`. `over_tls` is whether this server
/// answered over its own TLS, which decides whether the password crossed the
/// network in the clear.
fn remote_archive_password_refusal(over_tls: bool) -> String {
    if over_tls {
        format!(
            "{ARCHIVE_PASSWORD_HEADER} is accepted only from this host unless sipnab \
             runs with --api-accept-archive-passwords. This request arrived over TLS, \
             so the password was encrypted on the way. Start sipnab with \
             --api-accept-archive-passwords to accept it from other hosts."
        )
    } else {
        format!(
            "{ARCHIVE_PASSWORD_HEADER} is accepted only from this host: sipnab serves \
             plain HTTP, so a password from elsewhere crossed the network in the clear. \
             Treat it as exposed. Serve HTTPS with --api-tls-cert and --api-tls-key, or \
             put a TLS proxy on this host in front of sipnab, and start it with \
             --api-accept-archive-passwords."
        )
    }
}

/// Whether `ip` is this host, IPv4-mapped IPv6 included.
fn is_loopback_peer(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// [`get_captures_compare`]'s work. Sets `involved` when a password-protected
/// archive took part, whatever the outcome.
async fn captures_compare(
    state: ApiState,
    addr: SocketAddr,
    headers: &HeaderMap,
    params: CaptureCompareParams,
    involved: &mut bool,
) -> Result<Json<schema::CaptureComparisonView>, Problem> {
    guard(&state, headers, addr.ip())?;

    // The header carries a password over plain HTTP (CWE-319): only from this
    // host, where it never crossed a network, unless the operator vouched for
    // a TLS proxy in front.
    let header = headers.get(ARCHIVE_PASSWORD_HEADER);
    if header.is_some() && !state.archive.accept_remote && !is_loopback_peer(addr.ip()) {
        return Err(Problem::detailed(
            StatusCode::FORBIDDEN,
            remote_archive_password_refusal(state.archive.served_over_tls),
        ));
    }
    let principal = archive_principal(headers, addr.ip());

    let a = params
        .a
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Problem::detailed(StatusCode::BAD_REQUEST, "give 'a', the baseline filename")
        })?;
    let b = params
        .b
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Problem::detailed(
                StatusCode::BAD_REQUEST,
                "give 'b', the filename to hold against the baseline",
            )
        })?;

    // A URL query cannot repeat a key into a list, so the dimensions ride in one
    // comma-separated value. The vocabulary check runs before any file is read.
    let dims_in: Vec<String> = params
        .dimensions
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let dims_opt = (!dims_in.is_empty()).then_some(dims_in);
    let dims = crate::capture::compare::resolve_dimensions(dims_opt.as_deref())
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e.to_string()))?;
    let top_n = resolve_page_limit(params.top_n, state.max_rows);

    // Resolve both names in the file root: 503 when the capability is off, 400
    // on a path that is not a bare, in-root filename. Both sides are checked, so
    // a guard on `a` alone cannot let `b` walk out of the root.
    let path_a = resolve_in_file_root(state.file_root.as_deref(), a)?;
    let path_b = resolve_in_file_root(state.file_root.as_deref(), b)?;
    let (name_a, name_b) = (a.to_string(), b.to_string());
    let options = state.pipeline_options;

    // A token past its wrong passwords for either archive is turned away
    // before anything is decrypted (CWE-307).
    if header.is_some() {
        let now = std::time::Instant::now();
        let mut limiter = state.archive.wrong.lock();
        for name in [&name_a, &name_b] {
            if let Err(wait) = limiter.check(&(principal.clone(), name.clone()), now) {
                drop(limiter);
                return Err(Problem::detailed(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!(
                        "too many wrong archive passwords for '{name}' from this client; \
                         try again in {} s",
                        wait.as_secs().max(1)
                    ),
                )
                .retry_after(wait.as_secs().max(1)));
            }
        }
    }

    // The operator's passwords first, then this request's, for this request
    // alone: never remembered for the next one.
    #[cfg(feature = "archive")]
    let keyring = {
        use crate::capture::archive::password;
        let mut candidates = state.archive.candidates.0.clone();
        if let Some(value) = header {
            match password::ArchivePassword::from_bytes(value.as_bytes()) {
                Ok(pw) => candidates.push(password::Candidate {
                    password: pw,
                    source: password::Source::Request,
                }),
                Err(e) => {
                    return Err(Problem::detailed(
                        StatusCode::BAD_REQUEST,
                        format!("{ARCHIVE_PASSWORD_HEADER}: {e}"),
                    ));
                }
            }
        }
        password::Keyring::new(candidates, state.archive.candidates.1)
    };

    // On a blocking task: two whole captures inside the handler would hold the
    // single runtime thread the REST API and the MCP server share.
    let (label_a, label_b) = (path_a.display().to_string(), path_b.display().to_string());
    let (result, attempts, locked, wrong) = tokio::task::spawn_blocking(move || {
        let run = || {
            crate::output::query::capture_compare::compare_files(
                crate::capture::compare::CaptureRef {
                    path: &path_a,
                    name: &name_a,
                },
                crate::capture::compare::CaptureRef {
                    path: &path_b,
                    name: &name_b,
                },
                &dims,
                &options,
                top_n,
            )
        };
        #[cfg(feature = "archive")]
        {
            let (result, keys) =
                crate::capture::archive::password::with_thread_keyring(keyring, run);
            (
                result,
                keys.attempts(),
                keys.locked_members(),
                keys.wrong_archives().to_vec(),
            )
        }
        #[cfg(not(feature = "archive"))]
        {
            (run(), 0u64, 0u64, Vec::<String>::new())
        }
    })
    .await
    .map_err(|e| {
        Problem::detailed(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("the capture read did not finish: {e}"),
        )
    })?;
    *involved = attempts > 0 || locked > 0;

    // Count and audit this client's wrong passwords, per archive. The record
    // names the client by fingerprint and the archive by name: never the
    // password, never its length.
    if header.is_some() {
        let now = std::time::Instant::now();
        let mut limiter = state.archive.wrong.lock();
        for label in &wrong {
            let name = if label.starts_with(&label_a) {
                a
            } else if label.starts_with(&label_b) {
                b
            } else {
                continue;
            };
            let count = limiter.record(&(principal.clone(), name.to_string()), now);
            tracing::warn!(
                "REST: wrong archive password from {principal} for '{name}' \
                 ({count} of {ARCHIVE_WRONG_LIMIT} in {} min)",
                ARCHIVE_WRONG_WINDOW.as_secs() / 60
            );
        }
    }

    let comparison = result.map_err(|e| match e {
        crate::capture::compare::CompareError::Unreadable { .. } => {
            Problem::detailed(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
        }
        crate::capture::compare::CompareError::SameFile { .. }
        | crate::capture::compare::CompareError::UnknownDimension { .. } => {
            Problem::detailed(StatusCode::BAD_REQUEST, e.to_string())
        }
    })?;

    // RAW: REST returns the bucket values unfenced (the MCP tool fences the
    // sender-controlled dimensions). One map from the shared shape to the
    // view, the one `--compare-captures` prints.
    Ok(Json(crate::output::query::capture_compare::view(
        comparison,
        crate::output::query::capture_compare::Reporter::Server,
    )))
}

/// The `Content-Disposition` filename stem for a Call-ID's WAV: the rule
/// `--export-audio` names its default file by too
/// ([`crate::output::query::audio::wav_file_name`]).
#[cfg(test)]
use crate::rtp::audio_export::wav_filename_stem;

/// Query parameters for `GET /v1/dialogs/{call_id}/audio`: one stream of the
/// call instead of the whole call. None given, the whole call.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AudioStreamParams {
    /// Only the RTP stream with this SSRC, in mono: hex, with or without
    /// `0x`. When more than one stream of the call has it, the answer is a
    /// 400 that lists them; narrow it with `src`, `dst` or `session`.
    pub ssrc: Option<String>,
    /// With `ssrc`: only the stream sent from this socket, `IP:port`
    /// (`[IPv6]:port` for IPv6).
    pub src: Option<String>,
    /// With `ssrc`: only the stream sent to this socket, `IP:port`
    /// (`[IPv6]:port` for IPv6).
    pub dst: Option<String>,
    /// With `ssrc`: only the stream of this session, the stream's `session`
    /// field. 0 is the first stream on an SSRC and socket pair.
    pub session: Option<u32>,
}

/// `GET /v1/dialogs/{call_id}/audio` — the call's decoded RTP as a WAV (PAR3:
/// export_audio on REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `call_id` — The call's Call-ID, from the path: a dialog's, or the one a
///   media relay named for its streams.
/// * `params` — The optional stream selector: `ssrc`, `src`, `dst`, `session`.
///
/// # Returns
///
/// 200 with an `audio/wav` body (the same bytes the file export and the vCon
/// inliner produce, provenance note embedded) and a `sipnab-dialog-seen`
/// header saying whether the SIP dialog is held; 400 for a stream selector
/// that does not parse or matches more than one stream; 404 when neither a
/// dialog nor any RTP stream carries that Call-ID, or no stream matches the
/// selector; 422 when the call, or the selected stream, is held but sipnab
/// retained no decodable audio for it; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog- and stream-store read locks while decoding; mutates the
/// rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/{call_id}/audio",
    tag = "dialogs",
    summary = "The call's decoded RTP as a WAV",
    description = "The call's decoded RTP audio as a standalone `audio/wav` file — mono for one direction, stereo for two, with a provenance note embedded in the file naming what it is and every way it falls short of the call. The same bytes the MCP `export_audio` tool writes and the vCon inliner carries, from one decode, so a `.wav` exported here verifies against a container's `content_hash`.\n\nsipnab must have retained the payload (`--retain-audio`) for there to be anything to decode. A dialog that carries only undecodable codecs, or whose payload this run did not keep, is a 422 whose body explains which — never a silent empty file. The audio is bounded by where the capture point sat and by what retention kept; it is not a recording the endpoints made.\n\nOn a media-relay host, which sees the RTP and never the SIP, the call's streams carry the Call-ID the relay named and no dialog is held: the audio is still exported, and the `sipnab-dialog-seen` response header says `false`.\n\nWith `ssrc`, the file holds only that one RTP stream of the call, in mono, and its name ends in `_0x` and the SSRC. The CLI's `--export-audio-ssrc` and the MCP `export_audio` tool's `ssrc` pick the stream by the same rule.",
    params(
        ("call_id" = String, Path, description = "The call's Call-ID: a dialog's, or the one a media relay named for its streams."),
        AudioStreamParams,
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The decoded audio, with its provenance note embedded.", content_type = "audio/wav", body = Vec<u8>),
        (status = 400, description = "A stream selector part does not parse, `src`, `dst` or `session` came without `ssrc`, or more than one stream of the call matches; the body lists the matches.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No SIP dialog and no RTP stream carries that Call-ID in this capture, or no stream of the call matches the selector; the body lists the call's streams.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 422, description = "The call is held but sipnab retained no decodable audio for it; the body names why.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_dialog_audio(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
    Query(params): Query<AudioStreamParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // The one parse every surface makes of the four parts; none given is the
    // whole call.
    let selector = crate::rtp::stream_select::StreamSelector::from_parts(
        params.ssrc.as_deref(),
        params.src.as_deref(),
        params.dst.as_deref(),
        params.session,
    )
    .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, format!("{e}")))?;

    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // The audio is the streams'. A media-relay host carries them under the
    // Call-ID the relay named and never sees the dialog, so the dialog is
    // looked up only to say whether it was seen; 404 is for a Call-ID neither
    // store holds, and for a selector no stream of the call matches. A
    // selector that matches more than one stream is the caller's to narrow:
    // 400, listing them.
    let picked = crate::output::query::audio::call_streams(&ds, &ss, &call_id, selector.as_ref())
        .map_err(|e| {
        use crate::output::query::audio::Refusal;
        use crate::rtp::stream_select::SelectError;
        let status = match e {
            Refusal::NotCarried(_) | Refusal::Select(SelectError::NotFound(_)) => {
                StatusCode::NOT_FOUND
            }
            Refusal::Select(SelectError::Ambiguous(_) | SelectError::Invalid { .. }) => {
                StatusCode::BAD_REQUEST
            }
        };
        Problem::detailed(status, e.to_string())
    })?;
    // Decode while the lock is held — `streams` borrows the store. The decode is
    // shared with the file export and the vCon inliner, so this WAV is byte-for-
    // byte what those produce. A dialog with no decodable retained payload is a
    // 422 carrying `nothing_to_decode`'s explanation, never a silent empty file.
    let audio = picked
        .decode()
        .map_err(|e| Problem::detailed(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let dialog_seen = picked.dialog_seen;
    drop(picked);
    drop(ss);
    drop(ds);

    let name = crate::output::query::audio::wav_file_name(&call_id, selector.as_ref());
    // The provenance note lives inside the bytes (a RIFF comment chunk), so a
    // client that saves the file keeps it; `sipnab-audio-partial` surfaces the
    // one bit a program branches on without parsing RIFF.
    Ok((
        StatusCode::OK,
        [
            ("content-type", "audio/wav".to_string()),
            (
                "content-disposition",
                format!("attachment; filename=\"{name}\""),
            ),
            (
                "sipnab-audio-partial",
                (!audio.partial.is_empty()).to_string(),
            ),
            ("sipnab-dialog-seen", dialog_seen.to_string()),
        ],
        audio.wav,
    ))
}

#[cfg(feature = "vcon")]
/// The calls the live audio routes serve: those a `live_audio` rule's filter
/// selects that `--content-deny-header` does not withhold, in store order.
fn live_audio_calls<'a>(
    state: &ApiState,
    ds: &'a DialogStore,
    ss: &'a crate::rtp::stream_store::StreamStore,
) -> Vec<&'a crate::sip::dialog::SipDialog> {
    crate::output::vcon::live_calls(
        state.live_audio.iter(),
        ds,
        ss,
        state.content_deny_header.as_deref(),
    )
}

/// One call in progress, as `GET /v1/calls/live` and its events give it.
#[cfg(feature = "vcon")]
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct LiveCall {
    /// The path of the call's audio WebSocket.
    pub audio: String,
    /// The call's Call-ID.
    pub call_id: String,
    /// When the call's dialog opened, RFC 3339.
    pub started: String,
    /// The dialog's state.
    pub state: String,
    /// How many RTP streams the call has.
    pub streams: usize,
}

/// The calls `GET /v1/calls/live` lists.
#[cfg(feature = "vcon")]
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct LiveCalls {
    /// The calls in progress, in store order.
    pub calls: Vec<LiveCall>,
}

#[cfg(feature = "vcon")]
impl LiveCall {
    /// `dialog`, with its stream count from `ss`.
    fn of(
        dialog: &crate::sip::dialog::SipDialog,
        ss: &crate::rtp::stream_store::StreamStore,
    ) -> Self {
        Self {
            audio: format!("/v1/calls/{}/audio", dialog.call_id),
            call_id: dialog.call_id.clone(),
            started: dialog.created_at.to_rfc3339(),
            state: dialog.state().to_string(),
            streams: ss.streams_for(&dialog.call_id).count(),
        }
    }
}

#[cfg(feature = "vcon")]
/// The 404 every live audio route gives when no rule asked for live audio.
fn no_live_audio_rule() -> Problem {
    Problem::detailed(
        StatusCode::NOT_FOUND,
        "No [[vcon.rule]] has live_audio = true, so this server serves no live call audio."
            .to_owned(),
    )
}

#[cfg(feature = "vcon")]
/// `GET /v1/calls/live` — the calls in progress that a `live_audio` rule
/// matches, each with the path of its audio.
#[utoipa::path(
    get,
    path = "/v1/calls/live",
    tag = "calls",
    summary = "Calls in progress whose audio this server serves",
    description = "The calls a `[[vcon.rule]]` with `live_audio = true` matches that have not ended, each with its state, when it started, how many RTP streams it has, and the path of its audio WebSocket. A call the run's `--content-deny-header` withholds is not listed. Needs a token with the `audio` scope when the server authenticates.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The calls in progress.", body = LiveCalls),
        (status = 401, description = "No bearer credential, or one without the `audio` scope.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No rule has `live_audio = true`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_live_calls(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<LiveCalls>, Problem> {
    guard_scoped(&state, &headers, addr.ip(), crate::auth::SCOPE_AUDIO)?;
    if state.live_audio.is_empty() {
        return Err(no_live_audio_rule());
    }
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let calls = live_audio_calls(&state, &ds, &ss)
        .into_iter()
        .filter(|d| !d.state().is_final())
        .map(|d| LiveCall::of(d, &ss))
        .collect();
    Ok(Json(LiveCalls { calls }))
}

#[cfg(feature = "vcon")]
/// How often the events route and the audio route look at the stores.
const LIVE_POLL: std::time::Duration = std::time::Duration::from_millis(100);

#[cfg(feature = "vcon")]
/// The server-sent events of `GET /v1/calls/live/events`, fed by the task
/// that watches the stores.
struct LiveEvents {
    /// Events from the watching task.
    rx: tokio::sync::mpsc::Receiver<axum::response::sse::Event>,
}

#[cfg(feature = "vcon")]
impl futures_core::Stream for LiveEvents {
    type Item = Result<axum::response::sse::Event, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx).map(|event| event.map(Ok))
    }
}

#[cfg(feature = "vcon")]
/// `GET /v1/calls/live/events` — a server-sent event for each call in
/// progress that a `live_audio` rule matches.
#[utoipa::path(
    get,
    path = "/v1/calls/live/events",
    tag = "calls",
    summary = "An event for each call whose audio this server serves",
    description = "A `text/event-stream`. On connecting, one `call` event for each call `GET /v1/calls/live` lists; then a `call` event for each call that appears. Each event's data is the call as `GET /v1/calls/live` gives it; a call's audio WebSocket closes when the call ends. Needs a token with the `audio` scope when the server authenticates.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The event stream.", content_type = "text/event-stream", body = String),
        (status = 401, description = "No bearer credential, or one without the `audio` scope.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No rule has `live_audio = true`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_live_call_events(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<axum::response::sse::Sse<axum::response::sse::KeepAliveStream<LiveEvents>>, Problem> {
    guard_scoped(&state, &headers, addr.ip(), crate::auth::SCOPE_AUDIO)?;
    if state.live_audio.is_empty() {
        return Err(no_live_audio_rule());
    }
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        let mut announced: Vec<String> = Vec::new();
        loop {
            let now: Vec<LiveCall> = {
                let ds = state.dialog_store.read();
                let ss = state.stream_store.read();
                live_audio_calls(&state, &ds, &ss)
                    .into_iter()
                    .filter(|d| !d.state().is_final())
                    .map(|d| LiveCall::of(d, &ss))
                    .collect()
            };
            for call in &now {
                if announced.contains(&call.call_id) {
                    continue;
                }
                let data = serde_json::to_string(call).unwrap_or_default();
                let event = axum::response::sse::Event::default()
                    .event("call")
                    .data(data);
                if tx.send(event).await.is_err() {
                    return;
                }
                announced.push(call.call_id.clone());
            }
            if tx.is_closed() {
                return;
            }
            tokio::time::sleep(LIVE_POLL * 5).await;
        }
    });
    Ok(axum::response::sse::Sse::new(LiveEvents { rx })
        .keep_alive(axum::response::sse::KeepAlive::default()))
}

#[cfg(feature = "vcon")]
/// `GET /v1/calls/{call_id}/audio` — the call's decoded audio, as it arrives,
/// over a WebSocket.
#[utoipa::path(
    get,
    path = "/v1/calls/{call_id}/audio",
    tag = "calls",
    summary = "A call's audio as it arrives, over a WebSocket",
    description = "Upgrades to a WebSocket (RFC 6455) and sends the call's audio, decoded to 16-bit little-endian PCM, as it is captured, one binary message per RTP packet. A binary message's first byte is the stream it belongs to; the rest is that packet's samples. Text messages describe the stream: `{\"type\": \"stream\"}` announces a stream before its first packet (its index, SSRC, source and destination, codec and sample rate), `{\"type\": \"skipped\"}` names a stream whose codec sipnab does not decode, `{\"type\": \"gap\"}` says how many packets of a stream were released from retention before they were sent, and `{\"type\": \"end\"}` comes when the call has ended, before a normal close. A call that has already ended is sent from its first retained packet and then closed. Audio a key could not decrypt is never sent. Only calls a `[[vcon.rule]]` with `live_audio = true` matches, and that `--content-deny-header` does not withhold, are served. Needs a token with the `audio` scope when the server authenticates.",
    params(
        ("call_id" = String, Path, description = "The call's Call-ID."),
    ),
    security(("bearer" = [])),
    responses(
        (status = 101, description = "Switching to the WebSocket protocol."),
        (status = 400, description = "Not a WebSocket upgrade request.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one without the `audio` scope.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No rule has `live_audio = true`, or none matches a call with that Call-ID.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_call_audio(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(call_id): Path<String>,
    mut request: axum::extract::Request,
) -> Result<axum::response::Response, Problem> {
    guard_scoped(
        &state,
        request.headers(),
        addr.ip(),
        crate::auth::SCOPE_AUDIO,
    )?;
    if state.live_audio.is_empty() {
        return Err(no_live_audio_rule());
    }
    let served = {
        let ds = state.dialog_store.read();
        let ss = state.stream_store.read();
        live_audio_calls(&state, &ds, &ss)
            .iter()
            .any(|d| d.call_id == call_id)
    };
    if !served {
        return Err(Problem::detailed(
            StatusCode::NOT_FOUND,
            format!("No call a live_audio rule matches has Call-ID '{call_id}'."),
        ));
    }
    let header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let upgrade = header("upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let version = header("sec-websocket-version").is_some_and(|v| v.trim() == "13");
    let Some(key) = header("sec-websocket-key").filter(|_| upgrade && version) else {
        return Err(Problem::detailed(
            StatusCode::BAD_REQUEST,
            "This route is a WebSocket: send Upgrade: websocket, Sec-WebSocket-Version: 13 \
             and a Sec-WebSocket-Key."
                .to_owned(),
        ));
    };
    let on_upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        if let Ok(upgraded) = on_upgrade.await {
            serve_call_audio(hyper_util::rt::TokioIo::new(upgraded), &state, &call_id).await;
        }
    });
    axum::response::Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header(
            "sec-websocket-accept",
            crate::output::websocket::accept_key(&key),
        )
        .body(axum::body::Body::empty())
        .map_err(|e| Problem::detailed(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[cfg(feature = "vcon")]
/// One stream the audio route follows.
struct Followed {
    /// The stream's index in this connection's messages.
    index: u8,
    /// Its decoder and place in its retained frames.
    live: crate::rtp::live_audio::LiveStream,
}

#[cfg(feature = "vcon")]
/// What one look at the call found to send.
struct AudioPass {
    /// The WebSocket frames to send, in order.
    frames: Vec<Vec<u8>>,
    /// Why the stream ends, when the call has ended or left the store.
    end: Option<&'static str>,
}

#[cfg(feature = "vcon")]
/// The `stream` message announcing `stream` as `index` on the audio socket,
/// after `live` decoded its first frames.
fn stream_announcement(
    index: u8,
    stream: &crate::rtp::stream::RtpStream,
    live: &crate::rtp::live_audio::LiveStream,
) -> serde_json::Value {
    let mut text = serde_json::json!({
        "type": "stream", "stream": index,
        "ssrc": format!("0x{:08X}", stream.key.ssrc),
        "src": stream.key.src.to_string(), "dst": stream.key.dst.to_string(),
        "codec": stream.codec, "rate": live.rate(stream), "format": "s16le",
    });
    // G.729.1 is decoded to its core layer: say so, with the bit rates of
    // the frames decoded so far.
    if let (Some(map), Some(caveat)) = (text.as_object_mut(), live.caveat()) {
        map.insert("decoded_as".to_owned(), caveat.into());
    }
    text
}

#[cfg(feature = "vcon")]
/// Look at `call_id`'s streams once: announce new ones, and decode what each
/// retained since the last look.
fn audio_pass(
    state: &ApiState,
    call_id: &str,
    followed: &mut Vec<(crate::rtp::stream::StreamKey, Option<Followed>)>,
) -> AudioPass {
    use crate::output::websocket::{Opcode, frame};
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let mut pass = AudioPass {
        frames: Vec::new(),
        end: None,
    };
    let ended = match ds.get(call_id) {
        None => Some("the call is no longer held"),
        Some(d) if d.state().is_final() => Some("the call ended"),
        Some(_) => None,
    };
    for stream in crate::rtp::live_audio::call_streams(&ss, call_id) {
        let mut announce = false;
        if !followed.iter().any(|(k, _)| *k == stream.key) {
            let index = u8::try_from(followed.len()).unwrap_or(u8::MAX);
            let entry = match crate::rtp::live_audio::LiveStream::new(stream) {
                // Announced below, after its first frames are decoded, so the
                // announcement can say what they are.
                Ok(live) => {
                    announce = true;
                    Some(Followed { index, live })
                }
                Err(e) => {
                    let text = serde_json::json!({
                        "type": "skipped", "ssrc": format!("0x{:08X}", stream.key.ssrc),
                        "codec": stream.codec, "reason": e.to_string(),
                    });
                    pass.frames
                        .push(frame(Opcode::Text, text.to_string().as_bytes()));
                    None
                }
            };
            followed.push((stream.key.clone(), entry));
        }
        let Some((_, Some(follow))) = followed.iter_mut().find(|(k, _)| *k == stream.key) else {
            continue;
        };
        let found = follow.live.next(stream);
        if announce {
            let text = stream_announcement(follow.index, stream, &follow.live);
            pass.frames
                .push(frame(Opcode::Text, text.to_string().as_bytes()));
        }
        if found.missed > 0 {
            let text = serde_json::json!({
                "type": "gap", "stream": follow.index, "packets": found.missed,
            });
            pass.frames
                .push(frame(Opcode::Text, text.to_string().as_bytes()));
        }
        for pcm in found.pcm {
            let mut bytes = Vec::with_capacity(1 + pcm.len() * 2);
            bytes.push(follow.index);
            for sample in pcm {
                bytes.extend_from_slice(&sample.to_le_bytes());
            }
            pass.frames.push(frame(Opcode::Binary, &bytes));
        }
    }
    pass.end = ended;
    pass
}

#[cfg(feature = "vcon")]
/// Send `call_id`'s audio on `socket` until the call ends or the client
/// closes.
async fn serve_call_audio<S>(mut socket: S, state: &ApiState, call_id: &str)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut followed = Vec::new();
    let mut inbound: Vec<u8> = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let pass = audio_pass(state, call_id, &mut followed);
        for bytes in &pass.frames {
            if socket.write_all(bytes).await.is_err() {
                return;
            }
        }
        if let Some(reason) = pass.end {
            let text = serde_json::json!({ "type": "end", "reason": reason });
            let _ = socket
                .write_all(&crate::output::websocket::frame(
                    crate::output::websocket::Opcode::Text,
                    text.to_string().as_bytes(),
                ))
                .await;
            let _ = socket
                .write_all(&crate::output::websocket::close(1000, reason))
                .await;
            let _ = socket.flush().await;
            return;
        }
        if socket.flush().await.is_err() {
            return;
        }
        // Wait for the next look, answering what the client sends meanwhile.
        match tokio::time::timeout(LIVE_POLL, socket.read(&mut buf)).await {
            Err(_) => {}
            Ok(Ok(0) | Err(_)) => return,
            Ok(Ok(n)) => {
                inbound.extend_from_slice(&buf[..n]);
                loop {
                    match crate::output::websocket::parse_client_frame(&inbound) {
                        Ok(None) => break,
                        Err(why) => {
                            let _ = socket
                                .write_all(&crate::output::websocket::close(1002, why))
                                .await;
                            return;
                        }
                        Ok(Some((client, used))) => {
                            inbound.drain(..used);
                            match client.opcode {
                                crate::output::websocket::Opcode::Close => {
                                    let _ = socket
                                        .write_all(&crate::output::websocket::close(1000, ""))
                                        .await;
                                    return;
                                }
                                crate::output::websocket::Opcode::Ping => {
                                    let pong = crate::output::websocket::frame(
                                        crate::output::websocket::Opcode::Pong,
                                        &client.payload,
                                    );
                                    if socket.write_all(&pong).await.is_err() {
                                        return;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
}

/// `GET /v1/dialogs/{call_id}/lint` — the RFC-conformance findings for one
/// dialog (PAR3: lint_dialog on REST).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `call_id` — Call-ID of the dialog to lint.
///
/// # Returns
///
/// 200 with the findings, in the linter's order; 404 when the Call-ID is
/// unknown; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog- and stream-store read locks while linting; mutates the
/// rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/{call_id}/lint",
    tag = "dialogs",
    summary = "Lint a dialog for RFC conformance",
    description = "The RFC-conformance defects this dialog trips, each with its rule, severity, basis, RFC number and section, and what the message held against what the section calls for — the same checks the CLI `--lint` runs and the MCP `lint_dialog` tool reports.\n\n`basis` separates a `must` violation from an interop wart or an observation the wire contradicts, so a reader does not discount an RFC breach because it sits beside a heuristic. The media-derived rules run too, from the dialog's RTP streams.",
    params(("call_id" = String, Path, description = "Call-ID of the dialog, percent-encoded. \
                                                     Call-IDs routinely carry `@` and may carry \
                                                     `;`, `+` or `/`.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The conformance findings for this dialog.", body = schema::Lint),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No dialog carries that Call-ID in this capture.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_lint(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let dialog = ds
        .get(&call_id)
        .ok_or_else(|| Problem::new(StatusCode::NOT_FOUND))?;
    let media = crate::sip::lint::ObservedMedia::from_streams(ss.streams_for(&call_id));
    // The same linter the CLI `--lint` and the MCP tool run. Media-derived rules
    // read `media`; the rest read the dialog's messages.
    let outcome = crate::sip::lint::Linter::new(crate::sip::lint::LintConfig::new())
        .lint_dialog_with_media_detailed(dialog, &media);
    let findings: Vec<schema::LintFinding> = outcome
        .findings
        .iter()
        .map(|f| schema::LintFinding {
            rule_id: f.rule_id.to_string(),
            severity: f.severity.as_str().to_string(),
            basis: f.basis.as_str().to_string(),
            rfc: f.rfc,
            section: f.section.to_string(),
            message_index: f.message_index,
            observed: f.observed.clone(),
            expected: f.expected.clone(),
            explanation: f.explanation.clone(),
        })
        .collect();
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    drop(ss);
    drop(ds);
    drop(capture);

    Ok(Json(schema::Lint {
        schema_version: 1,
        call_id,
        finding_count: findings.len(),
        findings,
        capture_identity,
    }))
}

#[cfg(feature = "vcon")]
/// `POST /v1/vcon/validate` — check a vCon container against sipnab's vendored
/// schema (PAR3: validate_vcon on REST).
///
/// # Arguments
///
/// * `state` — Shared application state (for the guard).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `body` — The vCon container to validate, a JSON object.
///
/// # Returns
///
/// 200 with the verdict and any findings; 400 when the body is not a JSON
/// object; 422 when its `critical` lists an extension sipnab does not
/// support; 401/503 from the guard.
///
/// # Side effects
///
/// Mutates the rate limiter. Reads no store — the container comes from the
/// request, so this is the one route that validates input a caller holds.
#[utoipa::path(
    post,
    path = "/v1/vcon/validate",
    tag = "operations",
    summary = "Validate a vCon container",
    description = "Check a vCon container a caller holds by the rules of the version its `vcon` member names, the producer-and-conserver boundary where a store that would refuse a container can tell whoever built it, before it is stored.\n\nA `0.4.0` container is checked against the working group's draft-ietf-vcon-vcon-core-04 schema and a `0.5.0` container against its draft-ietf-vcon-vcon-core-05 schema, both unmodified, and by the core-05 rules a schema cannot state. A container that names no version is judged by the version its members are of; judged by `0.5.0`, the missing member is a finding at `/vcon` (`4.1.1-present`, as vcon-server refuses one by default). Any other version is a finding at `/vcon`. `syntax` and `draft` say which rules gave the answer. `verdict` is `valid` or `invalid`, `errors` names every finding, and `notes` holds what the verdict does not turn on. The MCP `validate_vcon` tool runs the same `vcon_schema::validate`.",
    request_body(content = serde_json::Value, description = "The vCon container to validate, in the unsigned, signed or encrypted form; the gzip format with Content-Type application/vcon+gzip.", content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The verdict and any findings.", body = schema::VconValidation),
        (status = 400, description = "The body is not a JSON object.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 422, description = "The container's `critical` lists an extension sipnab does not support, which draft-ietf-vcon-vcon-core-05 section 4.1.4 forbids operating on, or a signed, encrypted or gzip format container does not open. The detail says which.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 413, description = "The body is over the 1 MiB request limit.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn post_vcon_validate(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, request.headers(), addr.ip())?;

    let bytes = vcon_body(request).await?;
    // A signed or encrypted container is validated by the unsigned vCon
    // inside, opened by the readers' one step. The shared validator the MCP
    // tool also runs; it needs the vendored schema, which is part of the
    // vcon feature, as this route is. The answer is the one
    // `--vcon-validate` prints.
    use crate::output::query::vcon_validate::{NotValidated, validate_bytes};
    validate_bytes(&bytes).map(Json).map_err(|refusal| {
        let status = match refusal {
            NotValidated::NotJson | NotValidated::NotObject => StatusCode::BAD_REQUEST,
            NotValidated::Unopened(_) | NotValidated::Critical(_) => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
        };
        Problem::detailed(status, refusal.to_string())
    })
}

#[cfg(feature = "vcon")]
/// `POST /v1/vcon/analyze` — rebuild and analyze a stored vCon container a
/// caller holds (the REST side of the MCP `analyze_vcon` tool).
///
/// # Arguments
///
/// * `state` — Shared application state (for the guard and the row cap).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — `limit`, the most dialogs to return.
/// * `body` — The vCon container, a JSON object.
///
/// # Returns
///
/// 200 with the analysis and any schema findings, or with
/// `verdict: unreadable` and the reason; 400 when the body is not a JSON
/// object; 401/503 from the guard.
///
/// # Side effects
///
/// Mutates the rate limiter. Reads no store and writes none: the container
/// is rebuilt into stores of its own and dropped.
#[utoipa::path(
    post,
    path = "/v1/vcon/analyze",
    tag = "operations",
    summary = "Analyze a stored vCon container",
    description = "Rebuild the SIP messages a stored vCon container holds and analyze them, apart from this server's capture: per dialog the `--json-dialogs` object, the signaling diagnosis and the message ladder, plus the capture analysis, whose first finding is `rebuilt_from_vcon`.\n\nReads a `sip-message-trace` attachment (sipnab's, and the draft-howe-vcon-sip-signaling trace form) and `message/sip` attachments. `not_recomputed` lists what a container cannot reproduce: no RTP is stored, so no media statistic is computed, and `stored_media_quality` carries the producer's own numbers verbatim. `schema_findings` lists where the container fails the vendored draft-ietf-vcon-vcon-core-04 schema, without stopping the analysis: a container a store reshaped is still read. A container with no SIP sipnab can read, or whose `critical` lists an extension sipnab does not support, answers `verdict: unreadable` with the reason. The MCP `analyze_vcon` tool runs the same `vcon_analysis::analyze_container`.",
    params(VconAnalyzeParams),
    request_body(content = serde_json::Value, description = "The vCon container to analyze, in the unsigned, signed or encrypted form; the gzip format with Content-Type application/vcon+gzip.", content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The analysis with any schema findings, or the reason a container with no readable SIP was not analyzed.", body = crate::output::vcon_analysis::VconAnalysis),
        (status = 400, description = "The body is not a JSON object.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 413, description = "The body is over the 1 MiB request limit.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn post_vcon_analyze(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(params): Query<VconAnalyzeParams>,
    request: axum::extract::Request,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, request.headers(), addr.ip())?;

    let bytes = vcon_body(request).await?;
    let limit = resolve_page_limit(params.limit, state.max_rows);
    let analysis = crate::output::vcon_analysis::analyze_bytes(&bytes, limit)
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(analysis))
}

/// The media types a vCon request body may carry: JSON
/// ([RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.html)), the vCon JSON
/// format, and the gzip format
/// ([draft-ietf-vcon-vcon-core-05 sections 6.1 and 7.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-7.2)).
#[cfg(feature = "vcon")]
pub const VCON_BODY_TYPES: [&str; 4] = [
    "application/json",
    "application/vcon",
    "application/vcon+json",
    "application/vcon+gzip",
];

/// The body of a vCon route, in any form the readers open: refused with
/// 413 over the body limit, and with 400 when its `Content-Type` is not one
/// of [`VCON_BODY_TYPES`] (parameters such as `charset` are ignored).
///
/// Called after the route's guard, which is when the body is read
/// ([`request_body`]).
#[cfg(feature = "vcon")]
async fn vcon_body(request: axum::extract::Request) -> Result<axum::body::Bytes, Problem> {
    let headers = request.headers().clone();
    let bytes = request_body(request, "the body must be a JSON vCon container").await?;
    let media_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase());
    match media_type {
        Some(t) if VCON_BODY_TYPES.contains(&t.as_str()) => {
            match crate::output::query::vcon_validate::media_type_mismatch(&bytes, &t) {
                Some(why) => Err(Problem::detailed(StatusCode::BAD_REQUEST, why)),
                None => Ok(bytes),
            }
        }
        _ => Err(Problem::detailed(
            StatusCode::BAD_REQUEST,
            format!(
                "the body must be a JSON vCon container, or a gzip format vCon, with \
                 Content-Type {}",
                VCON_BODY_TYPES.join(", ")
            ),
        )),
    }
}

/// Query parameters for `GET /v1/vcon/spool`.
#[cfg(feature = "vcon")]
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct VconSpoolParams {
    /// Most failed records to return (default 50, ceiling `--api-max-rows`).
    /// The three counts are never bounded.
    pub limit: Option<usize>,
    /// The previous answer's `next_cursor`, verbatim. Omit on the first call.
    pub cursor: Option<String>,
    /// The export rule whose spool to read. Needed when the run has several
    /// (`[[vcon.rule]]`); the only spool otherwise.
    pub rule: Option<String>,
}

#[cfg(feature = "vcon")]
/// `GET /v1/vcon/spool` — the vCon export spool's state.
///
/// # Arguments
///
/// * `state` — Shared application state (carries `--export-vcon-dir`).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — `limit` and `cursor` for the failed records.
///
/// # Returns
///
/// 200 with the counts and one page of failed records; 503 when the server
/// was started without `--export-vcon-dir`; 500 naming a directory that
/// exists and cannot be read; 401/503 from the guard.
///
/// # Side effects
///
/// Reads the spool's files; mutates the rate limiter. Sends, moves and
/// deletes nothing.
#[utoipa::path(
    get,
    path = "/v1/vcon/spool",
    tag = "operations",
    summary = "The vCon export spool's state",
    description = "Counts the `--export-vcon-dir` spool: containers pending, delivered and failed, and for each failed container the `<name>.error.json` record the forwarder wrote beside it, with the store's status and the start of its answer.\n\nA snapshot of files on disk at `as_of`. The forwarder (`sipnab --vcon-forward`) is a separate process, and this route sends, fetches, moves and deletes nothing. It reads the forwarder's default `delivered/` and `failed/` directories beside the spool. The same `vcon_spool::snapshot` answers the MCP `vcon_spool_status` tool and `sipnab --vcon-spool-status`.",
    params(VconSpoolParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The counts and one page of failed records.", body = crate::app::vcon_spool::SpoolStatus),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 500, description = "A spool directory exists and cannot be read.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit, or the server was started without `--export-vcon-dir`.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_vcon_spool(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<VconSpoolParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let spool =
        crate::app::vcon_spool::pick(&state.vcon_spools, params.rule.as_deref()).map_err(|e| {
            let status = match e {
                crate::app::vcon_spool::PickError::NoSpool => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::BAD_REQUEST,
            };
            Problem::detailed(status, e.to_string())
        })?;
    let page = crate::app::vcon_spool::SpoolPage {
        after: params.cursor.as_deref(),
        limit: resolve_page_limit(params.limit, state.max_rows),
    };
    let mut status = crate::app::vcon_spool::snapshot(&spool.dir, page, chrono::Utc::now())
        .map_err(|e| Problem::detailed(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    status.rule = Some(spool.rule.clone());
    Ok(Json(status))
}

/// `GET /v1/vcon/fetch/{uuid}` — one container from the operator's
/// `[vcon_fetch]` store, returned inline.
///
/// # Arguments
///
/// * `state` — Shared application state (carries the store access).
/// * `uuid` — the vCon's uuid, from the path.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
///
/// # Returns
///
/// 200 with the container and what was checked; 400 for a uuid that is not
/// one; 404 when the store holds no such vCon; 502 for anything else the
/// fetcher refuses; 503 without `--api-allow-vcon-fetch` or a
/// `[vcon_fetch] url`; 401/503 from the guard.
///
/// # Side effects
///
/// Connects to the store on a blocking task; mutates the rate limiter.
/// Writes no file.
#[cfg(feature = "vcon")]
#[utoipa::path(
    get,
    path = "/v1/vcon/fetch/{uuid}",
    tag = "operations",
    summary = "One vCon from the operator's store",
    description = "Reads one vCon container by uuid from the store `[vcon_fetch]` configures and returns it inline, with the checks `sipnab --vcon-fetch` makes: the size limit, the store kind's envelope, the uuid inside, and for an encrypted container with `[vcon_fetch] decrypt_key`, the decryption, the signature and the signer checks. This CONNECTS to the store, so it is off unless `--api-allow-vcon-fetch` is set, and answers 503 naming the flag otherwise. The store, its credential and the key come from the config file only; the answer holds no key and no credential, and no file is written. The same answer as the MCP `fetch_vcon` tool, from the same function.",
    params(
        ("uuid" = String, Path, description = "The vCon's uuid: 1 to 64 characters, each a letter, a digit or '-'."),
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The container, `stored_form`, `decrypted`, `signature_verified`, `signer_sha256` and `schema_findings`.", body = crate::app::vcon_fetch::InlineVcon),
        (status = 400, description = "The uuid is not one.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "The store holds no vCon with this uuid.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 502, description = "The store refused, failed or answered something the fetcher refuses; the detail says which.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit, or the server was started without `--api-allow-vcon-fetch` or a `[vcon_fetch] url`.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_vcon_fetch(
    State(state): State<ApiState>,
    axum::extract::Path(uuid): axum::extract::Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    use crate::app::vcon_fetch::{InlineRefusal, fetch_inline};
    const FLAG: &str = "--api-allow-vcon-fetch";
    guard(&state, &headers, addr.ip())?;
    let access = state.vcon_fetch.clone();
    // The fetcher's connection blocks, so it runs off the runtime threads.
    let fetched = tokio::task::spawn_blocking(move || fetch_inline(&access, &uuid))
        .await
        .map_err(|e| {
            Problem::detailed(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the fetch stopped: {e}"),
            )
        })?;
    let value = fetched.map_err(|refusal| {
        let status = match refusal {
            InlineRefusal::Off | InlineRefusal::NotConfigured => StatusCode::SERVICE_UNAVAILABLE,
            InlineRefusal::NotAUuid => StatusCode::BAD_REQUEST,
            InlineRefusal::NotFound => StatusCode::NOT_FOUND,
            InlineRefusal::Store(_) => StatusCode::BAD_GATEWAY,
        };
        Problem::detailed(status, refusal.message(FLAG))
    })?;
    Ok(Json(value))
}

/// `GET /v1/dialogs` — list dialogs with optional filtering and pagination.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — Offset/limit pagination plus `state` (case-insensitive
///   exact match) and `from` (regex, invalid patterns silently ignored)
///   filters.
///
/// # Returns
///
/// 200 with `{schema_version, total, offset, limit, dialogs}` where
/// `total` is the FILTERED result-set size (the count the returned rows are
/// drawn from, after `state`/`from` filters), so paging by `total`
/// terminates correctly; 401/503 from the guard. `limit` is clamped to
/// `--api-max-rows` (default 1000).
///
/// # Side effects
///
/// Holds the dialog-store read lock while filtering; mutates the rate
/// limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs",
    tag = "dialogs",
    summary = "List dialogs",
    description = "One page of dialog summaries, newest store order.\n\n`total` is the size of the FILTERED set — the count the rows are drawn from, after `state` and `from` are applied — so a client paging by `total` terminates instead of asking for empty pages past the end. `limit` is clamped to the operator's `--api-max-rows`, and the response echoes the value actually used.",
    params(DialogListParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One page of dialog summaries. `total` is the size of the \
                                      FILTERED set, so paging by it terminates.", body = schema::DialogList),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn list_dialogs(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<DialogListParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    let offset = params.offset.unwrap_or(0);
    let limit = resolve_page_limit(params.limit, state.max_rows);

    let state_filter = params.state.as_deref();
    // NOTE: Regex is compiled per-request. Under the 100 RPS rate limit this
    // is acceptable (~1ms compile time). For higher throughput, consider caching.
    let from_regex = params.from.as_deref().and_then(|pat| {
        regex::RegexBuilder::new(pat)
            .size_limit(1_000_000)
            .build()
            .ok()
    });

    // Compile the DSL filter before touching the store, so a malformed
    // expression is a 400 with a reason rather than a silent unfiltered page.
    // Deliberately stricter than the `from` regex above, which is best-effort:
    // a structured query a client got wrong is a client error it must see.
    let dsl = compile_query_filter(
        &state.alias_thresholds,
        params.filter.as_deref(),
        params.named.as_deref(),
    )?;

    // Parse the time window up front, so a malformed timestamp is a 400 rather
    // than a silently ignored window a client would read as the answer to its
    // question. `after`/`before` bound the dialog's first-message instant.
    let parse_ts =
        |name: &str, v: Option<&str>| -> Result<Option<chrono::DateTime<chrono::Utc>>, Problem> {
            match v {
                // The one parser every surface reads a time bound with.
                Some(s) => crate::cursor::parse_instant(s).map(Some).map_err(|e| {
                    Problem::detailed(StatusCode::BAD_REQUEST, format!("{name}: {e}"))
                }),
                None => Ok(None),
            }
        };
    let after = parse_ts("after", params.after.as_deref())?;
    let before = parse_ts("before", params.before.as_deref())?;

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- all held until the page and its identity are both built, so
    // the two describe one capture at one revision.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // The DSL reads media/asymmetry fields, so it is evaluated against the
    // streams too. `select_dialogs` groups streams by Call-ID once (the same
    // path `--report` and `--json-dialogs` take, so the surfaces agree), and
    // the selected Call-IDs are ANDed with `state`/`from` below.
    let dsl_selected: Option<std::collections::HashSet<String>> = dsl.as_ref().map(|expr| {
        crate::sip::dsl::select_dialogs(Some(expr), &ds, &ss)
            .dialogs
            .iter()
            .map(|(d, _)| d.call_id.clone())
            .collect()
    });

    // Materialize the FILTERED set first so `total` reflects what the page is
    // drawn from. Reporting the unfiltered store size here would break
    // pagination: a client paging by `total` over a narrower filtered result
    // would request empty pages past the real end.
    let filtered: Vec<&crate::sip::dialog::SipDialog> = ds
        .iter()
        .filter(|d| {
            if let Some(sel) = &dsl_selected
                && !sel.contains(d.call_id.as_str())
            {
                return false;
            }
            // Half-open `[after, before)` through the one shared rule, so REST
            // agrees with the MCP `search_by_time` tool at the boundary: a
            // dialog at exactly `before` belongs to the next window, not this.
            if !crate::cursor::in_time_window(d.created_at, after, before) {
                return false;
            }
            if let Some(sf) = state_filter {
                let state_str = d.state().to_string();
                if !state_str.eq_ignore_ascii_case(sf) {
                    return false;
                }
            }
            if let Some(ref re) = from_regex {
                let from_str = d.from_user.as_deref().unwrap_or("");
                if !re.is_match(from_str) {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = filtered.len();
    // Over the FILTERED set, which is what `total` counts — not over the page.
    // A breakdown of the page would describe the page, and the question this
    // answers is what `total` is made of. Same derivation the MCP `DialogPage`
    // uses, so the two surfaces cannot report different compositions of the
    // same store.
    let by_method: Vec<Value> = crate::sip::dialog::method_breakdown(filtered.iter().copied())
        .into_iter()
        .map(|(method, count)| json!({ "method": method, "count": count }))
        .collect();
    let dialogs: Vec<Value> = filtered
        .iter()
        .skip(offset)
        .take(limit)
        .map(|&d| dialog_summary(d))
        .collect();
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    drop(ss);
    drop(ds);
    drop(capture);

    Ok(Json(json!({
        "schema_version": 1,
        "total": total,
        "by_method": by_method,
        "offset": offset,
        "limit": limit,
        "dialogs": dialogs,
        // Which capture this page was drawn from, and at which revision. A
        // different `instance` on the next page means the file was swapped and
        // `offset` now indexes a different set. `null` without capture context.
        "capture_identity": capture_identity,
    })))
}

/// The streams of `streams` that the Call-ID `call_id` claims, and the
/// media and asymmetry diagnosis of `dialog` over them, computed now.
/// `call_id` is the one the dialog was asked for by.
pub fn diagnose_dialog<'a>(
    dialog: &crate::sip::dialog::SipDialog,
    call_id: &'a str,
    streams: &'a StreamStore,
) -> (
    Vec<&'a crate::rtp::stream::RtpStream>,
    crate::rtp::diagnosis::MediaDiagnosis,
) {
    let claimed: Vec<&crate::rtp::stream::RtpStream> = streams.streams_for(call_id).collect();
    let media = MediaContext::for_dialog(dialog, CaptureMedia::of_store(streams));
    let mut diagnosis = diagnose_media(&claimed, &media);
    diagnose_asymmetry(
        &mut diagnosis,
        Some(dialog),
        &claimed,
        &AsymmetryThresholds::default(),
    );
    (claimed, diagnosis)
}

/// The dialog in full, as `GET /v1/dialogs/{call_id}` answers it before the
/// capture's identity is stamped on: the one projection the REST API and a
/// fleet member's call record ([`crate::app::fleet_calls`]) both send.
#[must_use]
pub fn dialog_answer(
    dialog: &crate::sip::dialog::SipDialog,
    call_id: &str,
    streams: &StreamStore,
) -> String {
    let (claimed, diagnosis) = diagnose_dialog(dialog, call_id, streams);
    dialog_answer_of(dialog, &claimed, &diagnosis, streams)
}

/// [`dialog_answer`] for a dialog whose streams and diagnosis the caller
/// already took from [`diagnose_dialog`].
#[must_use]
pub fn dialog_answer_of(
    dialog: &crate::sip::dialog::SipDialog,
    claimed: &[&crate::rtp::stream::RtpStream],
    diagnosis: &crate::rtp::diagnosis::MediaDiagnosis,
    streams: &StreamStore,
) -> String {
    output::json::dialog_to_json(
        dialog,
        claimed,
        diagnosis,
        quality::MosDelay::from_capture(streams),
    )
}

/// `GET /v1/dialogs/:call_id` — get a single dialog with full detail.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `call_id` — Call-ID path segment identifying the dialog.
///
/// # Returns
///
/// 200 with the full `dialog_to_json` object (including associated
/// streams and a freshly computed media/asymmetry diagnosis); 404 when the
/// Call-ID is unknown; 500 if the JSON round-trip fails; 401/503 from the
/// guard.
///
/// # Side effects
///
/// Holds the dialog- and stream-store read locks while building the
/// response; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/{call_id}",
    tag = "dialogs",
    summary = "Get one dialog",
    description = "The dialog in full: display names, the SDP timeline, the media and asymmetry diagnosis, and the RTP streams it claims.\n\nA superset of the summary the list returns, and freshly diagnosed on each call rather than cached.",
    params(("call_id" = String, Path, description = "Call-ID of the dialog, percent-encoded. \
                                                     Call-IDs routinely carry `@` and may carry \
                                                     `;`, `+` or `/`.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The dialog in full, with its streams and a freshly \
                                      computed media/asymmetry diagnosis.", body = schema::Dialog),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No dialog carries that Call-ID in this capture.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 500, description = "The dialog would not serialize.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_dialog(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Capture lock, then dialogs, then streams, held together: the dialog and
    // the identity stamped on it describe one capture.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let dialog = ds
        .get(&call_id)
        .ok_or(Problem::new(StatusCode::NOT_FOUND))?;
    let json_str = dialog_answer(dialog, &call_id, &ss);
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    drop(ss);
    drop(ds);
    drop(capture);

    let parsed: Value =
        serde_json::from_str(&json_str).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(with_capture_identity(parsed, capture_identity)))
}

/// `GET /v1/dialogs/:call_id/report` — get a call report in JSON format.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `call_id` — Call-ID path segment identifying the dialog.
///
/// # Returns
///
/// 200 with the JSON-format `generate_call_report` output; 404 when the
/// Call-ID is unknown; 500 if the report is not valid JSON; 401/503 from
/// the guard.
///
/// # Side effects
///
/// Holds the dialog- and stream-store read locks while building the
/// report; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/dialogs/{call_id}/report",
    tag = "dialogs",
    summary = "Get a call report",
    description = "The per-call analysis report — the object `--call-report --json` writes, so a report fetched here and one produced offline are comparable, plus the `capture_identity` naming the capture this server answered from.",
    params(("call_id" = String, Path, description = "Call-ID of the dialog, percent-encoded.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The per-call analysis report — the object \
                                      `--call-report --json` writes, plus \
                                      `capture_identity`.", body = schema::CallReport),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No dialog carries that Call-ID in this capture.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 500, description = "The report would not serialize.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_dialog_report(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Capture lock, then dialogs, then streams, held together: the report and
    // the identity stamped on it describe one capture.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let dialog = ds
        .get(&call_id)
        .ok_or(Problem::new(StatusCode::NOT_FOUND))?;
    let streams: Vec<&crate::rtp::stream::RtpStream> = ss.streams_for(&call_id).collect();

    let media = MediaContext::for_dialog(dialog, CaptureMedia::of_store(&ss));
    let mut diagnosis = diagnose_media(&streams, &media);
    diagnose_asymmetry(
        &mut diagnosis,
        Some(dialog),
        &streams,
        &AsymmetryThresholds::default(),
    );
    let report = output::generate_call_report(
        dialog,
        &streams,
        &diagnosis,
        output::ReportFormat::Json,
        quality::MosDelay::from_capture(&ss),
    );
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    drop(ss);
    drop(ds);
    drop(capture);

    let parsed: Value =
        serde_json::from_str(&report).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(with_capture_identity(parsed, capture_identity)))
}

/// `GET /v1/dialogs/:call_id/vcon` — one observed dialog as a vCon container.
///
/// Registered only in a build with the `vcon` feature. See the gate in
/// [`build_router`] for why the route is absent rather than answering an
/// error: a client can distinguish a missing route from a missing call, and
/// cannot distinguish two different errors on the same one.
///
/// # What this returns, and what a reader must not conclude from it
///
/// An OBSERVER's record. sipnab watched these packets go past; it did not
/// place the call, record it, or obtain anyone's consent to keep it. The
/// container carries signaling only — no media and no reference to media held
/// elsewhere — nothing in it is signed, and the party entries are what the
/// `From` and `To` headers said rather than identities anyone established.
/// Every one of those is stated inside the container itself, in the
/// completeness caveat that [`crate::output::vcon`] duplicates into the
/// analysis body and an attachment.
///
/// # Why the capture analysis runs here
///
/// `blind_spots: None` and `blind_spots: []` are different answers — "nobody
/// looked" against "somebody looked and found nothing" — and this door has
/// both stores in hand, so declining to look would make every container it
/// emits read as unexamined. `/v1/report` already pays the same per-request
/// analysis cost for the same stores.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `call_id` — Call-ID path segment identifying the dialog.
///
/// # Returns
///
/// 200 with the container serialized as a JSON OBJECT — not
/// [`Vcon::to_json`](crate::output::vcon::Vcon::to_json)'s string, which would
/// make a client parse JSON out of JSON; 404 when the Call-ID is unknown; 500
/// if the container fails to serialize; 401/503 from the guard.
///
/// # Side effects
///
/// Holds the dialog- then stream-store read locks (in that order, the one
/// `/v1/report` takes, so the two can never deadlock against each other)
/// while reading the facts and the blind spots; mutates the rate limiter.
#[cfg(feature = "vcon")]
#[utoipa::path(
    get,
    path = "/v1/dialogs/{call_id}/vcon",
    tag = "dialogs",
    summary = "Export a dialog as a vCon",
    description = "One observed dialog as an unsigned OBSERVER vCon container (draft-ietf-vcon-vcon-core).\n\nRead the caveat before reading the container: sipnab watched these packets go past. It did not place the call, record it, or obtain anyone's consent to keep it. Nothing here is signed, and the party entries are what the `From` and `To` headers said rather than identities anyone established. The container states all of that itself, twice.\n\nRegistered only in a build carrying the vCon exporter. A build without it has no such route — rather than a route that answers an error, which a client cannot tell from a missing call.",
    params(("call_id" = String, Path, description = "Call-ID of the dialog, percent-encoded.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One observed dialog as an unsigned OBSERVER vCon \
                                      container. sipnab watched these packets go past; it did \
                                      not place the call, record it, or obtain anyone's consent \
                                      to keep it. The container states that itself, in a \
                                      completeness caveat it carries twice.", body = schema::Vcon),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No dialog carries that Call-ID in this capture.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 500, description = "The container would not serialize.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_dialog_vcon(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    let ds = state.dialog_store.read();
    let dialog = ds
        .get(&call_id)
        .ok_or(Problem::new(StatusCode::NOT_FOUND))?;
    #[cfg(feature = "vcon")]
    if output::vcon::denied_by_header(dialog, state.content_deny_header.as_deref()) {
        return Err(Problem::detailed(
            StatusCode::FORBIDDEN,
            format!(
                "dialog '{call_id}' carries the '{}' header this run's \
                 --content-deny-header names, so its vCon is withheld",
                state.content_deny_header.as_deref().unwrap_or_default()
            ),
        ));
    }
    let ss = state.stream_store.read();

    // Frames read comes from the same process-global the Prometheus scrape and
    // `/v1/report` report, so the denominator the caveat quotes is the one
    // every other number in the run is read against.
    let facts =
        crate::analysis::CaptureFacts::observed(&ds, &ss, crate::capture::captured_packets());
    let analysis = crate::analysis::analyze_blind_spots(&facts);
    // The SAME builder the CLI and MCP doors call, with the SAME per-dialog
    // capture id. This door called the signaling-only entry point with a
    // constant id until 0.5.125, so one run answered two ways: an agent asking
    // over MCP got a container with the audio inline, a program asking over
    // REST got one without it, and the two carried DIFFERENT uuids for one
    // dialog — which a store reads as two observations of two calls.
    //
    // Media is attempted always. When the run retained no payload the decode
    // fails and its message travels in the container, which reports what was
    // MEASURED rather than claiming the call was silent.
    let media = output::vcon::media_quality_for(&ss, &call_id);
    let dialog_streams: Vec<&crate::rtp::stream::RtpStream> = ss.streams_for(&call_id).collect();
    let decoded = crate::rtp::audio_export::decode_dialog_audio(&dialog_streams);
    let reason = decoded
        .as_ref()
        .err()
        .map_or_else(String::new, |e| e.to_string());
    let audio = match decoded.as_ref() {
        Ok(audio) => output::vcon::ObservedAudio::Decoded(audio),
        Err(_) => output::vcon::ObservedAudio::NothingToDecode(&reason),
    };
    let container = output::vcon::export_dialog_with_audio(
        dialog,
        &output::vcon::ExportContext {
            capture_id: output::vcon::dialog_capture_id(dialog),
            facts: &facts,
            analysis: Some(&analysis),
            max_inline_media_bytes: state.max_inline_media_bytes,
            media: &media,
            related_legs: &output::vcon::related_legs(&ds, dialog),
        },
        audio,
    );
    drop(ss);
    drop(ds);

    let parsed = serde_json::to_value(&container).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(parsed))
}

/// The body `POST /v1/persistence` accepts.
///
/// Unknown keys are refused, so a caller who misspells the key is told,
/// rather than getting a 200 that moved nothing. The field is required and
/// typed: a string, a number, `null` and a missing key are all refused, and
/// every one of those refusals leaves the gate where it was.
// `serde(deny_unknown_fields)` is read by `ToSchema` alone, which writes
// `additionalProperties: false` into the published schema; the body is read
// by `crate::output::api_body`, against `FIELDS`.
#[derive(utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct PersistenceRequest {
    /// What the caller wants the gate to be, narrowed by the command line and
    /// config file.
    enabled: bool,
}

impl ClosedBody for PersistenceRequest {
    const FIELDS: &'static [Field] = &[Field::required("enabled", Kind::Bool)];

    fn from_object(object: ClosedObject) -> Result<Self, BodyRefusal> {
        Ok(Self {
            enabled: object
                .bool("enabled")
                .ok_or(BodyRefusal::Missing("enabled"))?,
        })
    }
}

/// The shape both doors of `/v1/persistence` answer with.
fn persistence_body(gate: &crate::output::persistence::PersistenceGate) -> Json<Value> {
    Json(json!({
        "enabled": gate.writes_permitted(),
        "authorized": gate.authorized(),
    }))
}

/// `GET /v1/persistence` — whether this capture is writing content.
///
/// Behind the same guard as every other route. It reports what a capture is
/// keeping, which is not a public fact, and a reader who can see the answer is
/// one step from a writer who can change it.
#[utoipa::path(
    get,
    path = "/v1/persistence",
    tag = "operations",
    summary = "Read the persistence gate",
    description = "Whether this capture is writing content to disk, and whether its command line and config file allow it to.\n\nBehind the same guard as every other route: what a capture is keeping is not a public fact, and a reader who can see the answer is one step from a writer who can change it.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Whether this capture is writing content, and whether its \
                                      command line and config file allow it to.", body = schema::PersistenceState),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_persistence(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    Ok(persistence_body(&state.persistence_gate))
}

/// `POST /v1/persistence` — close the gate, or open it as far as allowed.
///
/// Answers with the same shape `GET` does, carrying both the gate's state and
/// the command line's ceiling. A caller that asked to enable an unauthorized
/// run therefore reads `enabled: false, authorized: false` rather than a bare
/// 200 it would take for success.
#[utoipa::path(
    post,
    path = "/v1/persistence",
    tag = "operations",
    summary = "Set the persistence gate",
    description = "Close the gate, or open it as far as the command line and config file allow.\n\nAnswers with the same shape `GET` does, carrying both the gate's state and the ceiling. A caller that asked to enable an unauthorized run therefore reads `enabled: false, authorized: false` rather than a bare 200 it would take for success.",
    request_body(content = PersistenceRequest, description = "What the caller wants the gate to \
                                                              be. Unknown keys are refused, and \
                                                              so is a JSON array — `[true]` is \
                                                              not `{\"enabled\": true}`."),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The gate as it now stands, narrowed by the command line and config file. \
                                      A caller that asked to enable an unauthorized run reads \
                                      `enabled: false, authorized: false` here rather than a \
                                      bare 200 it would take for success.", body = schema::PersistenceState),
        (status = 400, description = "The body was not a JSON object with exactly an `enabled` \
                                      boolean. A rejection stays a rejection: the dangerous \
                                      reading of \"I could not understand this\" is \
                                      `enabled: true`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 413, description = "The body is over the 1 MiB request limit.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn set_persistence(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, request.headers(), addr.ip())?;
    // The body is read only now, after the guard, and any refusal stays a
    // refusal: the dangerous reading of "I could not understand this
    // request" is `enabled: true`. `json_object` refuses a JSON array, so
    // `[true]` never reads as `enabled: true`, and a repeated key, so
    // `{"enabled": false, "enabled": true}` never opens a gate a proxy in
    // front of sipnab read as closed.
    let req: PersistenceRequest = json_object(request).await?;
    state.persistence_gate.set(req.enabled);
    Ok(persistence_body(&state.persistence_gate))
}

// ── The TFPS peer ───────────────────────────────────────────────────
//
// Six routes over the toll-fraud prevention system on the same host, when
// there is one. They answer the same shapes the MCP tools of the same names
// answer, serialized from the same types in `crate::security::tfps`, so the
// two doors cannot drift. A machine without TFPS answers `200` with
// `installed: false` and the reason: that is the ordinary case and a result,
// not a failure of this server. The peer failing IS a failure -- `502` with
// its standard error verbatim in `detail`.

/// The body `POST /v1/tfps/ban` accepts.
///
/// Unknown keys are refused for the reason `PersistenceRequest` gives: a
/// caller who misspells `ttl_secs` is told, rather than getting a ban of the
/// wrong duration.
// `serde(deny_unknown_fields)` is for `ToSchema`, as on `PersistenceRequest`.
#[derive(utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct TfpsBanRequest {
    /// The source to condemn, an IPv4 address (TFPS's block map is IPv4).
    ip: String,
    /// How long the ban lasts, in seconds: an hour when absent, 7 days at
    /// most, and never `0`, TFPS's "forever", so a ban nobody lifts still
    /// ends. `[action_limits]` changes the default and the maximum.
    /// TFPS's `ban` takes no reason.
    ttl_secs: Option<u64>,
}

impl ClosedBody for TfpsBanRequest {
    const FIELDS: &'static [Field] = &[
        Field::required("ip", Kind::String),
        Field::optional("ttl_secs", Kind::WholeNumber),
    ];

    fn from_object(mut object: ClosedObject) -> Result<Self, BodyRefusal> {
        Ok(Self {
            ip: object.take_string("ip").ok_or(BodyRefusal::Missing("ip"))?,
            ttl_secs: object.whole_number("ttl_secs"),
        })
    }
}

/// The body `POST /v1/tfps/unban` accepts.
// `serde(deny_unknown_fields)` is for `ToSchema`, as on `PersistenceRequest`.
#[derive(utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct TfpsUnbanRequest {
    /// The source to release.
    ip: String,
}

impl ClosedBody for TfpsUnbanRequest {
    const FIELDS: &'static [Field] = &[Field::required("ip", Kind::String)];

    fn from_object(mut object: ClosedObject) -> Result<Self, BodyRefusal> {
        Ok(Self {
            ip: object.take_string("ip").ok_or(BodyRefusal::Missing("ip"))?,
        })
    }
}

/// The body `POST /v1/actions/revert` accepts: one action id, or `all`.
// `serde(deny_unknown_fields)` is for `ToSchema`, as on `PersistenceRequest`.
#[derive(utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct ActionsRevertRequest {
    /// The id of the action to back out, as a ban's answer or
    /// `sipnab --journal-show` gives it.
    id: Option<String>,
    /// `true` to back out every ban sipnab placed that is still in force,
    /// newest first.
    all: Option<bool>,
}

impl ClosedBody for ActionsRevertRequest {
    const FIELDS: &'static [Field] = &[
        Field::optional("id", Kind::String),
        Field::optional("all", Kind::Bool),
    ];

    fn from_object(mut object: ClosedObject) -> Result<Self, BodyRefusal> {
        Ok(Self {
            id: object.take_string("id"),
            all: object.bool("all"),
        })
    }
}

/// What a revert request asks for, or `400`: exactly one of a non-empty `id`
/// or `all: true`.
fn revert_target(
    req: ActionsRevertRequest,
) -> Result<crate::security::actions::RevertTarget, Problem> {
    use crate::security::actions::RevertTarget;
    match (req.id, req.all) {
        (Some(id), None) if !id.trim().is_empty() => Ok(RevertTarget::One(id)),
        (None, Some(true)) => Ok(RevertTarget::All),
        _ => Err(Problem::detailed(
            StatusCode::BAD_REQUEST,
            "name one action: {\"id\": \"a-...\"}, or {\"all\": true} for every ban sipnab holds",
        )),
    }
}

/// Query parameters for `GET /v1/tfps/labels`.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TfpsLabelsQuery {
    /// Rows TFPS returns, newest first. `0` or absent is one page of the
    /// server's `--api-max-rows`, which also bounds a larger limit.
    pub limit: Option<u64>,
}

/// The peer's failure, as the problem a client sees.
///
/// `502`: the request was understood and this server is fine; the program it
/// asked on the client's behalf is what did not answer. `detail` is the
/// peer's own standard error, verbatim, because that is the diagnosis, followed
/// by what to install when the peer lacks the capability asked for
/// ([`crate::security::tfps::peer_capability_hint`]).
fn tfps_problem(e: crate::security::tfps::TfpsError) -> Problem {
    Problem::detailed(StatusCode::BAD_GATEWAY, e.to_string())
}

/// Ask the peer off the runtime thread.
///
/// `tfps_ctl` is a child process waited on synchronously; on the runtime
/// thread that wait would stall every other request for its duration.
async fn ask_tfps<T, F>(state: &ApiState, f: F) -> Result<T, Problem>
where
    T: Send + 'static,
    F: FnOnce(&crate::security::tfps::TfpsLocator) -> Result<T, crate::security::tfps::TfpsError>
        + Send
        + 'static,
{
    let locator = state.tfps.clone();
    tokio::task::spawn_blocking(move || f(&locator))
        .await
        .map_err(|_| Problem::new(StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(tfps_problem)
}

/// Read a request's body as the JSON object `T`, or the problem that refuses
/// it. Every route that takes a JSON object reads it here, after its guard.
///
/// A `Content-Type` other than JSON is a `400` before the body is read. A
/// body past [`MAX_REQUEST_BODY_BYTES`] is a `413`. Then
/// [`crate::output::api_body`] reads it against `T`'s fields, and a body it
/// refuses is a `400` whose `detail` says why.
async fn json_object<T: ClosedBody>(request: axum::extract::Request) -> Result<T, Problem> {
    if !is_json_media_type(request.headers()) {
        return Err(Problem::detailed(
            StatusCode::BAD_REQUEST,
            "the body must be JSON, sent with Content-Type application/json",
        ));
    }
    let bytes = request_body(request, "the request body could not be read").await?;
    crate::output::api_body::read_body(&bytes)
        .map_err(|refusal| Problem::detailed(StatusCode::BAD_REQUEST, refusal.to_string()))
}

/// Whether `Content-Type` names JSON: `application/json`, or an
/// `application/` type with the `+json` suffix (RFC 6839). Parameters such as
/// `charset` are ignored. The rule axum's `Json` extractor applies.
fn is_json_media_type(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|t| {
            t == "application/json"
                || t.strip_prefix("application/")
                    .is_some_and(|sub| sub.len() > "+json".len() && sub.ends_with("+json"))
        })
}

/// A request's body, read only when this is called: so after the guard of
/// every route that calls it.
///
/// A route that names its body in its signature has it read, and for JSON
/// parsed, before the handler runs, so before the guard: a caller with no
/// credential, or over the rate limit, still had the server take and parse up
/// to [`MAX_REQUEST_BODY_BYTES`]. A body past that limit is a `413`; any other
/// failure to read one is a `400` carrying `unreadable`.
async fn request_body(
    request: axum::extract::Request,
    unreadable: &'static str,
) -> Result<axum::body::Bytes, Problem> {
    use axum::extract::FromRequest as _;
    // A client that asks first is refused by the length it declares, before
    // the first read: that read is what answers `Expect: 100-continue`, and it
    // would ask for a body only to refuse it. One that did not ask is sending
    // already, and closing on what it sent would lose it the answer.
    let headers = request.headers();
    let asks_first = headers
        .get(axum::http::header::EXPECT)
        .is_some_and(|v| crate::early_answer::is_continue(v.as_bytes()));
    let declared = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| crate::early_answer::content_length(v.as_bytes()));
    if asks_first && declared.is_some_and(|n| n > MAX_REQUEST_BODY_BYTES as u64) {
        return Err(Problem::new(StatusCode::PAYLOAD_TOO_LARGE));
    }
    match axum::body::Bytes::from_request(request, &()).await {
        Ok(bytes) => Ok(bytes),
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            Err(Problem::new(StatusCode::PAYLOAD_TOO_LARGE))
        }
        Err(_) => Err(Problem::detailed(StatusCode::BAD_REQUEST, unreadable)),
    }
}

/// Compile the `filter` and `named` query parameters: a diagnostic alias name
/// or a DSL expression in `filter`, the way `--filter` and every MCP tool's
/// `filter` accept one, or the name of one `[filters]` entry or built-in
/// alias in `named`.
///
/// The one place a REST handler turns those parameters into a
/// [`FilterExpr`]. `/v1/dialogs`, `/v1/aggregate`, `/v1/dialogs/rates` and
/// `/v1/talkers` all call it, so no route can accept a spelling another
/// refuses. The rule is [`crate::sip::filter_request::compile_request`],
/// which the MCP tools apply too, over the `[filters]` table the run
/// installed at startup.
///
/// # Errors
///
/// A `400`. Its detail is the conflict message when both are given, and
/// otherwise the parameter's name, `: `, and the reason: the parse error,
/// which names the text and the position where it stopped parsing, or the
/// names that are defined when `named` names none of them.
pub(crate) fn compile_query_filter(
    thresholds: &crate::sip::dsl::AliasThresholds,
    filter: Option<&str>,
    named: Option<&str>,
) -> Result<Option<crate::sip::dsl::FilterExpr>, Problem> {
    crate::sip::filter_request::compile_request(
        filter,
        named,
        &crate::sip::named_filters::installed(),
        thresholds,
    )
    .map_err(|e| {
        let detail = match e.param() {
            Some(param) => format!("{}: {e}", param.name()),
            None => e.to_string(),
        };
        Problem::detailed(StatusCode::BAD_REQUEST, detail)
    })
}

/// Query parameters for the `GET /v1/filters/validate` endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FilterValidateParams {
    /// The expression to compile: a DSL expression or a diagnostic alias
    /// name, with `@name` references, what a `filter` parameter accepts.
    /// Percent-encode it. Required; an absent `expr` is a 400.
    pub expr: Option<String>,
}

/// `GET /v1/filters` — the `[filters]` table this run started with.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
///
/// # Returns
///
/// 200 with every entry's name and definition as written; 401/503 from the
/// guard.
///
/// # Side effects
///
/// Mutates the rate limiter. Reads no store.
#[utoipa::path(
    get,
    path = "/v1/filters",
    tag = "filters",
    summary = "List the named filters",
    description = "The `[filters]` table of this run: each entry's name, which the `named` parameter takes and `@name` refers to, and its definition as the config file writes it. The table is resolved at startup; a name saved with F2 in the terminal UI of the same run joins it at once, written to the config file or kept for the session only.\n\nThe MCP `list_named_filters` tool returns the same answer.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Every entry, in name order; an empty list when the config defines none.", body = crate::output::query::named_filters::NamedFilterList),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_named_filters(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    Ok(Json(
        crate::output::query::named_filters::named_filter_list(
            &crate::sip::named_filters::installed(),
        ),
    ))
}

/// `GET /v1/filters/validate` — whether an expression compiles, and where it
/// stopped when it did not.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — `expr`, the expression to compile.
///
/// # Returns
///
/// 200 with `valid` and, when it is false, the parser's message and
/// position; 400 when `expr` is absent; 401/503 from the guard.
///
/// # Side effects
///
/// Mutates the rate limiter. Reads no store.
#[utoipa::path(
    get,
    path = "/v1/filters/validate",
    tag = "filters",
    summary = "Validate a filter expression",
    description = "Compiles an expression the way every `filter` parameter is compiled, with the same aliases, `@name` references and thresholds, and reports whether it compiled. An expression that does not compile is a `200` with `valid: false`, the parser's message in `error` (the text a `filter` parameter's `400` carries after `filter: `) and, when the parser stopped at a place in the text as sent, that place in `position`.\n\nThe MCP `validate_filter` tool reports the same `error` and `position`.",
    params(FilterValidateParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Whether it compiled; the message and position when it did not.", body = crate::output::query::named_filters::FilterValidation),
        (status = 400, description = "No `expr` parameter.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_filter_validation(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<FilterValidateParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let expr = params.expr.ok_or_else(|| {
        Problem::detailed(
            StatusCode::BAD_REQUEST,
            "expr: give the expression to validate, percent-encoded",
        )
    })?;
    Ok(Json(
        crate::output::query::named_filters::filter_validation(
            &expr,
            &crate::sip::named_filters::installed(),
            &state.alias_thresholds,
        ),
    ))
}

/// Parse an address out of a request, refusing anything TFPS cannot hold.
///
/// Refused before the peer is asked, so the positional slot of `tfps_ctl
/// ban` can only ever hold an IPv4 address. The rule is
/// [`crate::security::tfps::tfps_address`], shared with the MCP tools.
fn tfps_ip(s: &str) -> Result<IpAddr, Problem> {
    crate::security::tfps::tfps_address(s)
        .map_err(|why| Problem::detailed(StatusCode::BAD_REQUEST, why))
}

/// `GET /v1/tfps/status` — whether TFPS is installed, and what it reports.
#[utoipa::path(
    get,
    path = "/v1/tfps/status",
    tag = "tfps",
    summary = "Read the TFPS peer's status",
    description = "Whether the toll-fraud prevention system on this host is installed and enforcing, and what it reports: enforcement state, firewall mode, interface, sources blocked right now, its database and version.\n\nA machine without TFPS answers `200` with `installed: false` and a reason. That is a result: TFPS is optional peer software, and its absence is the ordinary case.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "`installed: false` with `reason`, or `installed: true` with which `tfps_ctl` answered and its `status`.", body = crate::security::tfps::TfpsStatusAnswer),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 502, description = "`tfps_ctl` exited non-zero, hung, or answered something off the contract. `detail` carries its standard error verbatim.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_tfps_status(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let reply = ask_tfps(&state, crate::security::tfps::TfpsLocator::status).await?;
    Ok(Json(crate::security::tfps::TfpsStatusAnswer::from(reply)))
}

/// `GET /v1/tfps/banned` — every source TFPS holds condemned right now.
#[utoipa::path(
    get,
    path = "/v1/tfps/banned",
    tag = "tfps",
    summary = "List the sources TFPS condemns",
    description = "The sources TFPS currently condemns: address, the rule that condemned it, what that rule saw, when the ban began and lapses, and whether the firewall holds it. Bounded by `--api-max-rows`; `total` and `truncated` say what was withheld.\n\nA machine without TFPS answers `200` with `installed: false`.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "`installed: false` with `reason`, or the bounded page under `rows`.", body = crate::security::tfps::TfpsListAnswer<crate::security::tfps::TfpsBanned>),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 502, description = "`tfps_ctl` failed; `detail` carries its standard error verbatim.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_tfps_banned(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let reply = ask_tfps(&state, crate::security::tfps::TfpsLocator::banned).await?;
    Ok(Json(crate::security::tfps::TfpsListAnswer::bounded(
        reply,
        state.max_rows,
    )))
}

/// `GET /v1/tfps/dropped` — what the enforcement has dropped, per source.
#[utoipa::path(
    get,
    path = "/v1/tfps/dropped",
    tag = "tfps",
    summary = "Read what TFPS's enforcement dropped",
    description = "Per blocked source, what it kept sending: the packets TFPS's XDP program dropped (`drops`, the kernel's exact count; `events`, the sample it reported), when the first and latest drop were seen, the latest drop's port, length, transport and request line, and why the source is blocked (`reason`, `detail`, and `source` for a manual ban). Needs a `tfps_ctl` with `dropped`, which only TFPS `master` has; an older one answers `502`. Bounded by `--api-max-rows`.\n\nA machine without TFPS answers `200` with `installed: false`.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "`installed: false` with `reason`, or the bounded page under `rows`.", body = crate::security::tfps::TfpsListAnswer<crate::security::tfps::TfpsDropped>),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 502, description = "`tfps_ctl` failed; `detail` carries its standard error verbatim.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_tfps_dropped(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let reply = ask_tfps(&state, crate::security::tfps::TfpsLocator::dropped).await?;
    Ok(Json(crate::security::tfps::TfpsListAnswer::bounded(
        reply,
        state.max_rows,
    )))
}

/// `GET /v1/tfps/labels` — TFPS's verdict log.
#[utoipa::path(
    get,
    path = "/v1/tfps/labels",
    tag = "tfps",
    summary = "Read TFPS's verdict log",
    description = "One row per decision TFPS reached about a source: `blocked`, `would-block` (observing only) or `exempt`, with the rule, what it saw, when, and whether an operator later lifted the block. The same export the label corpus harness scores sipnab's scanner detector against. `limit` passes through to TFPS (`0` is everything); `--api-max-rows` bounds the page.\n\nA machine without TFPS answers `200` with `installed: false`.",
    params(TfpsLabelsQuery),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "`installed: false` with `reason`, or the bounded page under `rows`.", body = crate::security::tfps::TfpsListAnswer<crate::security::tfps::TfpsLabel>),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 502, description = "`tfps_ctl` failed; `detail` carries its standard error verbatim.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_tfps_labels(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<TfpsLabelsQuery>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    // No more than a page is ever asked for; `0` is the default, as on the
    // MCP door.
    let limit = crate::security::tfps::labels_request(query.limit, state.max_rows);
    let reply = ask_tfps(&state, move |l| l.labels(limit)).await?;
    Ok(Json(crate::security::tfps::TfpsListAnswer::bounded(
        reply,
        state.max_rows,
    )))
}

/// `POST /v1/tfps/ban` — relay an operator's decision to condemn a source.
#[utoipa::path(
    post,
    path = "/v1/tfps/ban",
    tag = "tfps",
    summary = "Ask TFPS to condemn a source",
    description = "**Off by default.** Banning changes another system, which sipnab does only when the server was started with `--allow-action tfps:rest` (or `[actions] tfps = [\"rest\"]`) and the caller holds a token minted with scope `actions`. A `full` token and a static `--api-key` read every route and act on none.\n\nAn operator action relayed through sipnab, not a decision sipnab makes. Every ban expires: after `ttl_secs`, or an hour when none is given, and never more than 7 days (`[action_limits]` changes both). The unspecified, broadcast, loopback and multicast addresses are never banned. Actions are rate limited: 10 a minute for the server, 5 for one caller, and one per address a minute.\n\nThe request is recorded in the actions journal before TFPS is asked and its outcome after, under the `id` the answer carries. TFPS refuses its host's own addresses and anything in its `ignoreip`; a refusal is `applied: false` with `refused` saying why, not an error.",
    request_body(content = TfpsBanRequest, description = "The source, and optionally how long. Unknown keys are refused, and so is a JSON array."),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "What TFPS did, with the action's journal `id`.", body = crate::security::actions::ActionDone),
        (status = 400, description = "The body was not a JSON object with an `ip` that is an IPv4 address, or it carried an unknown key.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, one this server does not accept, or one without scope `actions` or `admin`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 403, description = "TFPS actions are not enabled for REST on this server; `detail` names the flag and the config setting that enable them. `tfps_ctl` was not run.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 413, description = "The body is over the 1 MiB request limit.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 422, description = "The address is one sipnab never bans, or the lifetime is `0` (forever) or over the maximum. `tfps_ctl` was not run.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 429, description = "An action rate limit: the server's, the caller's, or the address's. `Retry-After` says when to try again. `tfps_ctl` was not run.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 502, description = "TFPS could not be asked: `tfps_ctl` is not installed or failed; `detail` says which, with its standard error.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP request limit, or no action may run: the actions journal cannot be used, or actions from before a restart are still unresolved because TFPS could not be asked.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn post_tfps_ban(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
) -> Result<impl IntoResponse, Problem> {
    let caller = action_guard(&state, request.headers(), addr.ip())?.name;
    let req: TfpsBanRequest = json_object(request).await?;
    let ip = tfps_ip(&req.ip)?;
    let ttl = req.ttl_secs;
    run_action(&state, move |service, now_unix, now| {
        service.ban(
            crate::security::actions::ActionSurface::Rest,
            &caller,
            ip,
            ttl,
            now_unix,
            now,
        )
    })
    .await
}

/// `POST /v1/tfps/unban` — relay an operator's decision to release a source.
#[utoipa::path(
    post,
    path = "/v1/tfps/unban",
    tag = "tfps",
    summary = "Ask TFPS to release a source sipnab banned",
    description = "**Off by default.** Unbanning changes another system, which sipnab does only when the server was started with `--allow-action tfps:rest` (or `[actions] tfps = [\"rest\"]`) and the caller holds a token minted with scope `actions`. A `full` token and a static `--api-key` read every route and act on none.\n\nsipnab lifts only a ban it placed and still holds, as its actions journal records; a ban TFPS placed itself, or anyone else did, is refused with `409`. A ban belongs to the caller that placed it: another caller is refused with `403` naming the owner, unless its token holds scope `admin`. The same rate limits as `ban` apply, so an address banned a moment ago rests for its cooldown first. The request is journaled before TFPS is asked and its outcome after.",
    request_body(content = TfpsUnbanRequest, description = "The source to release. Unknown keys are refused, and so is a JSON array."),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "What TFPS did, with the action's journal `id`.", body = crate::security::actions::ActionDone),
        (status = 400, description = "The body was not a JSON object with an `ip` that is an IPv4 address, or it carried an unknown key.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, one this server does not accept, or one without scope `actions` or `admin`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 403, description = "TFPS actions are not enabled for REST on this server, and `detail` names the flag and the config setting that enable them; or another caller placed this ban and this token does not hold scope `admin`, and `detail` names the owner. `tfps_ctl` was not run.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 409, description = "sipnab did not place this ban, or it has already ended, so sipnab will not lift it. `tfps_ctl` was not run.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 413, description = "The body is over the 1 MiB request limit.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 429, description = "An action rate limit: the server's, the caller's, or the address's. `Retry-After` says when to try again. `tfps_ctl` was not run.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 502, description = "TFPS could not be asked: `tfps_ctl` is not installed or failed; `detail` says which, with its standard error.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP request limit, or no action may run: the actions journal cannot be used, or actions from before a restart are still unresolved because TFPS could not be asked.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn post_tfps_unban(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
) -> Result<impl IntoResponse, Problem> {
    let caller = action_guard(&state, request.headers(), addr.ip())?;
    let req: TfpsUnbanRequest = json_object(request).await?;
    let ip = tfps_ip(&req.ip)?;
    run_action(&state, move |service, now_unix, now| {
        service.unban(
            crate::security::actions::ActionSurface::Rest,
            caller.as_caller(),
            ip,
            now_unix,
            now,
        )
    })
    .await
}

/// `POST /v1/actions/revert` — back out what sipnab did: one action, or all.
#[utoipa::path(
    post,
    path = "/v1/actions/revert",
    tag = "tfps",
    summary = "Back out a ban sipnab placed, or every one",
    description = "**Off by default**, behind the same two locks as `POST /v1/tfps/ban`: TFPS actions enabled for REST (`--allow-action tfps:rest`) and a token with scope `actions`.\n\nLifts the ban one action placed (`{\"id\": \"a-...\"}`), or every ban sipnab placed that is still in force, newest first (`{\"all\": true}`). Without scope `admin`, a caller lifts only the bans it placed: `all` backs out those, and another caller's `id` is refused with `403` naming the owner. Each unban is journaled as a revert naming the action it backs out, and counts against the same rate limits as any action, so a stolen token cannot use revert-all to exceed them. TFPS is asked first what it holds: a ban it already dropped is reported under `lapsed`, not unbanned, and a ban sipnab cannot prove it placed is left alone and listed under `skipped_unknown`.\n\nOn the TFPS host, `sipnab --revert-actions all` does the same without a server, and works with actions switched off.",
    request_body(content = ActionsRevertRequest, description = "Exactly one of `id` or `all: true`. Unknown keys are refused, and so is a JSON array."),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "What was backed out, what had already ended, what was left alone, and what TFPS refused.", body = crate::security::actions::RevertReport),
        (status = 400, description = "The body did not name exactly one of a non-empty `id` or `all: true`, or carried an unknown key.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, one this server does not accept, or one without scope `actions` or `admin`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 403, description = "TFPS actions are not enabled for REST on this server, and `detail` names the flag and the config setting that enable them; or `id` names a ban another caller placed and this token does not hold scope `admin`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 409, description = "`id` names no ban sipnab holds. `tfps_ctl` was not run.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 413, description = "The body is over the 1 MiB request limit.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 429, description = "An action rate limit refused the first unban. `Retry-After` says when to try again. A limit reached part way through `all` is a `200` listing what was `left`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 502, description = "TFPS could not be asked what it holds; nothing was reverted.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP request limit, or no action may run: the actions journal cannot be used, or actions from before a restart are unresolved.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn post_actions_revert(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
) -> Result<impl IntoResponse, Problem> {
    let caller = action_guard(&state, request.headers(), addr.ip())?;
    let req: ActionsRevertRequest = json_object(request).await?;
    let target = revert_target(req)?;
    run_action(&state, move |service, now_unix, now| {
        service.revert(
            crate::security::actions::Reverter::Surface {
                surface: crate::security::actions::ActionSurface::Rest,
                caller: caller.as_caller(),
            },
            target,
            now_unix,
            now,
        )
    })
    .await
}

/// `GET /v1/streams` — list RTP streams with optional filtering and pagination.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — Offset/limit pagination plus `orphaned` (exact match) and
///   `mos_below` (streams whose GROUNDED estimated MOS is strictly below the
///   threshold) filters.
///
/// `mos_below` admits only streams whose MOS is a measurement. A codec with no
/// published impairment value scores a placeholder that means "unknown", and
/// the placeholder is low, so a bound applied without that test returns every
/// unscoreable stream dressed as a bad one. How many were held back is
/// reported rather than hidden — see `ungrounded_excluded` below.
///
/// # Returns
///
/// 200 with `{schema_version, total, offset, limit, ungrounded_excluded,
/// streams}` where `total` is the FILTERED result-set size (the count the
/// returned rows are drawn from, after `orphaned`/`mos_below` filters), so
/// paging by `total` terminates correctly, and `ungrounded_excluded` is how
/// many streams `mos_below` skipped for want of a grounded score (always 0
/// when `mos_below` is absent, because nothing was bounded); 401/503 from the
/// guard. `limit` is clamped to `--api-max-rows` (default 1000).
///
/// `schema_version` is 2. Version 1 served a `mos` with no grounding beside it
/// and a `mos_below` that selected placeholders; each row now carries
/// `mos_grounded`, `mos_grounding` and, when there is a caveat, `mos_note`.
///
/// # Side effects
///
/// Holds the stream-store read lock while filtering; mutates the rate
/// limiter.
#[utoipa::path(
    get,
    path = "/v1/streams",
    tag = "streams",
    summary = "List RTP streams",
    description = "One page of stream summaries.\n\n`mos_below` admits only streams whose MOS is a measurement. A codec with no published impairment value scores a placeholder that stands in for a missing measurement, and the placeholder is low, so a bound applied without that test would return every unscoreable stream dressed as a bad one. How many were held back is reported in `ungrounded_excluded` rather than hidden.",
    params(StreamListParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One page of stream summaries. `ungrounded_excluded` \
                                      reports how many streams a `mos_below` bound skipped for \
                                      want of a grounded score, rather than dropping them \
                                      silently.", body = schema::StreamList),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn list_streams(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<StreamListParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    let offset = params.offset.unwrap_or(0);
    let limit = resolve_page_limit(params.limit, state.max_rows);
    let orphaned_filter = params.orphaned;
    let mos_threshold = params.mos_below;

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();

    // The delay every MOS on this response is scored with — the `mos_below`
    // test below and the `mos` field of each row it admits.
    let delay = quality::MosDelay::from_capture(&ss);
    // Materialize the FILTERED set first so `total` reflects what the page is
    // drawn from (see `list_dialogs`); the unfiltered store size would break a
    // client paging by `total`.
    // Streams a `mos_below` bound would have selected on a placeholder, and
    // did not. Counted rather than silently dropped: a caller asking "show me
    // bad calls" who gets four rows must be able to tell that from the same
    // four rows out of a store where sixty streams could not be scored at all.
    let mut ungrounded_excluded = 0usize;
    let filtered: Vec<&crate::rtp::stream::RtpStream> = ss
        .iter()
        .filter(|s| {
            if let Some(orphaned) = orphaned_filter
                && s.orphaned() != orphaned
            {
                return false;
            }
            if let Some(threshold) = mos_threshold {
                // Grounding first, and independently of the bound. An
                // unpublished codec scores the placeholder, the placeholder is
                // low, and a `mos_below` filter without this test returns every
                // stream sipnab could not score AS IF it had scored them badly
                // -- which is the one answer worse than returning nothing. MCP
                // has tested this since `min_mos` existed; REST had not, and
                // both now decide through `quality::mos_is_grounded`.
                if !quality::mos_is_grounded(s.codec.as_deref()) {
                    ungrounded_excluded += 1;
                    return false;
                }
                let mos = approximate_mos(s, delay);
                if mos >= threshold {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = filtered.len();
    let streams: Vec<Value> = filtered
        .iter()
        .skip(offset)
        .take(limit)
        .map(|&s| stream_summary(s, &ss))
        .collect();
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    drop(ss);
    drop(ds);
    drop(capture);

    Ok(Json(json!({
        "schema_version": 2,
        "total": total,
        "offset": offset,
        "limit": limit,
        "ungrounded_excluded": ungrounded_excluded,
        "streams": streams,
        // Which capture this page was drawn from; see `/v1/dialogs`.
        "capture_identity": capture_identity,
    })))
}

/// `GET /v1/streams/:id` — get a single RTP stream by SSRC hex string.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `id` — SSRC as hex, with or without a `0x` prefix.
///
/// # Returns
///
/// 200 with the `stream_to_json` object; 400 for a non-hex id; 404 when no
/// stream has that SSRC; 500 if the JSON round-trip fails; 401/503 from
/// the guard.
///
/// # Side effects
///
/// Holds the stream-store read lock during lookup; mutates the rate
/// limiter.
#[utoipa::path(
    get,
    path = "/v1/streams/{id}",
    tag = "streams",
    summary = "Get one RTP stream",
    description = "The stream in full, including the burst/gap and quality-interval detail the list summary omits.",
    params(("id" = String, Path, description = "SSRC as hex, with or without a `0x` prefix. An \
                                                SSRC is not unique — the stream key is SSRC plus \
                                                source plus destination — so the busiest match \
                                                is returned, deterministically, rather than an \
                                                arbitrary first one.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The stream in full.", body = schema::RtpStream),
        (status = 400, description = "The id is not hexadecimal.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 404, description = "No stream carries that SSRC in this capture.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 500, description = "The stream would not serialize.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_stream(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // Find stream by SSRC hex string (e.g., "0x12345678" or "12345678")
    // The one SSRC parse, which the audio export's `ssrc` reads by too.
    let ssrc = crate::rtp::stream_select::parse_ssrc(&id)
        .map_err(|why| Problem::detailed(StatusCode::BAD_REQUEST, why))?;

    // SSRC is not unique (the stream key is ssrc + src + dst), so several
    // streams can share it. Return the most-active one deterministically
    // instead of an arbitrary first match, so a colliding orphan doesn't
    // shadow the real media stream.
    let stream = ss
        .iter()
        .filter(|s| s.key.ssrc == ssrc)
        .max_by_key(|s| s.packet_count)
        .ok_or(Problem::new(StatusCode::NOT_FOUND))?;

    let json_str = output::json::stream_to_json(stream, quality::MosDelay::from_capture(&ss));
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    drop(ss);
    drop(ds);
    drop(capture);

    let parsed: Value =
        serde_json::from_str(&json_str).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(with_capture_identity(parsed, capture_identity)))
}

/// `GET /v1/report` — the whole-capture analysis report.
///
/// The capture-level view: findings across every dialog and stream, orphaned
/// media, STUN and ICMP evidence, and what the retention caps shed.
/// `GET /v1/dialogs/{call_id}/report` answers for one Call-ID; this answers for
/// the capture. The CLI has it as `--analyze` and `--json-analyze`, and MCP as
/// `get_capture_report`; REST could not answer the question at all, so a
/// client wanting it had to reimplement the analysis it came here for. (Not
/// `--report`: that is the tabular per-dialog summary, and it ranks nothing.)
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — optional `format`: `json` (the default) or `yang-json`.
///
/// # Returns
///
/// 200 with the analysis object — `application/json`, or for `yang-json` the
/// same analysis RFC 7951-encoded as `application/yang-data+json`, the media
/// type [RFC 8040 section 11.3.2](https://www.rfc-editor.org/rfc/rfc8040.html#section-11.3.2) registers for YANG data outside a RESTCONF
/// server too; 400 for any other `format`; 401/503 from the guard. Frames read
/// comes from [`crate::capture::captured_packets`], the same process-global the
/// Prometheus scrape reports, so the denominator here is the one every other
/// number in the run is read against.
///
/// # Side effects
///
/// Holds both store read locks while building the report; mutates the rate
/// limiter.
#[utoipa::path(
    get,
    path = "/v1/report",
    tag = "capture",
    summary = "Analyze the whole capture",
    description = "The capture-level view: findings across every dialog and stream, orphaned media, STUN and ICMP evidence, and what the retention caps shed.\n\n`GET /v1/dialogs/{call_id}/report` answers for one Call-ID; this answers for the capture. `complete: false` means sipnab did not read all of its input -- frames no decoder could read, SIP a port gate discarded, records a retention cap dropped -- and every count beside it is a floor.",
    params(CaptureReportParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The whole-capture analysis. `application/json` is sipnab's own encoding. `application/yang-data+json`, answered for `format=yang-json`, is the same analysis RFC 7951-encoded against the YANG module `sipnab-diagnosis` (https://sipnab.com/yang/sipnab-diagnosis@2026-12-23.yang, or `sipnab --print-yang-module`); the module is its schema.", content(
            (schema::CaptureReport = "application/json"),
            ("application/yang-data+json"),
        )),
        (status = 400, description = "A `format` other than `json` or `yang-json`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 500, description = "The analysis would not serialize.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_capture_report(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<CaptureReportParams>,
) -> Result<axum::response::Response, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Decided before the analysis runs, so a misspelled format costs nothing
    // but the refusal. The vocabulary is MCP's; REST serves the two formats a
    // program integrates, and not MCP's rendered `markdown` and `text`.
    let yang = match params.format.as_deref() {
        None | Some("json") => false,
        Some("yang-json") => true,
        Some(other) => {
            return Err(Problem::detailed(
                StatusCode::BAD_REQUEST,
                format!("unknown format '{other}': expected json or yang-json"),
            ));
        }
    };

    let (analysis, capture_identity) = {
        // Capture lock, then dialogs, then streams, the order `CaptureState`
        // documents and the order MCP's `get_capture_report` takes them in, so
        // the two halves of one analysis and the identity stamped on it
        // describe one store revision -- and so the two doors can never
        // deadlock against each other.
        let capture = state.capture.as_ref().map(|c| c.read());
        let ds = state.dialog_store.read();
        let ss = state.stream_store.read();
        let analysis = crate::analysis::analyze(&ds, &ss, None, crate::capture::captured_packets());
        (analysis, capture_etag(capture.as_deref(), &ds, &ss))
    };

    // Serialized from the ANALYSIS, not re-parsed out of a rendered report.
    // `print_analysis_report_as` looks like it has a JSON arm and does not: its
    // `format` argument only chooses between markdown headings and plain text,
    // so `ReportFormat::Json` returns prose. Asking it for JSON and parsing the
    // result is how this endpoint first returned 500 -- and how MCP's tool of
    // the same name had been quietly serving text under a `format: "json"`
    // default, because its parse failure fell through to a text block.
    if yang {
        // A transform of the same analysis's serialization, so the two formats
        // of one request are one value. See `crate::analysis::yang`.
        let body = crate::analysis::yang::to_rfc7951(&analysis)
            .ok()
            .and_then(|doc| serde_json::to_vec(&doc).ok())
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        return Ok((
            [(
                axum::http::header::CONTENT_TYPE,
                "application/yang-data+json",
            )],
            body,
        )
            .into_response());
    }
    // `capture_identity` in sipnab's own encoding only. The RFC 7951 document
    // above is validated by its YANG module, which declares no such leaf, so
    // the identity there would make it invalid; MCP carries it in a separate
    // envelope block for the same reason, and an HTTP body has no second block.
    let parsed = serde_json::to_value(&analysis).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(with_capture_identity(parsed, capture_identity)).into_response())
}

/// Resolve a REST caller's rate window: the shared rule, narrowed to what this
/// transport can wait out.
///
/// Extracted rather than written inline because the narrowing is the half no
/// HTTP test can afford to prove — driving it over the wire means waiting out
/// the cap — and an unexercised clamp is one somebody deletes.
///
/// # Arguments
///
/// * `requested` — the `sample_seconds` the caller sent.
///
/// # Errors
///
/// Propagates the shared refusal for a zero window.
fn rest_sample_seconds(requested: u32) -> Result<u32, &'static str> {
    Ok(crate::output::runtime::resolve_sample_seconds(requested)?.min(MAX_REST_SAMPLE_SECONDS))
}

/// `GET /v1/hep/senders` — who is feeding this run's HEP listener, who went
/// silent, and who it is turning away.
///
/// 200 with the [`crate::output::model::HepSendersReport`] every surface
/// returns: the same bytes as the MCP `hep_senders` tool for one roster. Full
/// scope only, through [`guard`]: sender addresses describe the estate, and a
/// `metrics` token reaches `/metrics` and nothing else.
#[cfg(feature = "hep")]
#[utoipa::path(
    get,
    path = "/v1/hep/senders",
    tag = "capture",
    description = "The HEP listener's sender roster: each sender keyed by the capture id it claims and the address it sent from, with its admitted packet count, when it was first and last heard, its idle seconds and whether it has been silent for the `--hep-silence-warn` threshold; the addresses the listener refused, with counts by reason; and refusal totals by reason that nothing evicts.\n\nThe capture id is the sender's claim, never proven, and every row says so in `identity`. A run with no HEP listener answers 200 with `listening: false` and a note, never an empty roster that would read as \"nobody is sending\".\n\nRequires a full-scope token: sender addresses describe the estate.",
    params(HepSendersParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The sender roster.", body = crate::output::model::HepSendersReport),
        (status = 401, description = "No bearer credential, one this server does not accept, or one scoped narrower than full.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_hep_senders(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<HepSendersParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let limit = resolve_page_limit(params.limit, state.max_rows);
    // The one builder the MCP tool and `--hep-senders` call too, over the
    // roster the listener hung on the SAME meter.
    Ok(Json(crate::capture::hep_roster::senders_report(
        state.capture_meter.as_ref().and_then(|m| m.hep_roster()),
        limit,
    )))
}

/// `GET /v1/th-mappings` — the OpenSIPS topology-hiding mappings held, one
/// row each, with the counts they belong to.
///
/// 200 with the [`crate::output::query::th_mappings::ThMappings`] answer the
/// MCP `th_mappings` tool and `--th-mappings` return, built by the one
/// function they call.
#[cfg(feature = "hep")]
#[utoipa::path(
    get,
    path = "/v1/th-mappings",
    tag = "capture",
    description = "The OpenSIPS topology-hiding mappings sipnab holds from `E_SIPNAB_TH_MAP` events, one row each: the caller-side and callee-side Call-IDs, the state (`conflict`: another event named one of its Call-IDs with a different partner, so it joins nothing; `pending`: a leg is not captured yet; `joined`: both legs are captured and it joins them), and whether each leg is captured. Conflicts come first, then pending, then joined.\n\nBeside the rows: `counts`, the object `/v1/stats` returns as `th_mappings`, and `th_callid`, the hidden legs held now by status, as `/v1/stats` returns it.\n\nTo find why one call did not join, pass `call_id` (either leg): no row means no event named it.",
    params(ThMappingsParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The mappings held.", body = crate::output::query::th_mappings::ThMappings),
        (status = 400, description = "A `state` other than `conflict`, `pending` or `joined`.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_th_mappings(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<ThMappingsParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let wanted = params
        .state
        .as_deref()
        .map(crate::sip::th_mapping::ThMappingState::parse)
        .transpose()
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    let limit = resolve_page_limit(params.limit, state.max_rows);
    // Capture lock, then dialogs, then streams -- the order `CaptureState`
    // documents -- held until the answer and its identity are both built.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    Ok(Json(crate::output::query::th_mappings::th_mappings(
        &ds,
        params.call_id.as_deref(),
        wanted,
        limit,
        capture_identity,
    )))
}

/// `GET /v1/runtime` — what sipnab is doing and what it is costing the host.
///
/// 200 with the [`schema::Runtime`] envelope: process resources, the host's
/// totals and which basis they came from, sipnab's share of them, per-interface
/// counters, store occupancy against the caps, and the capture-path counters.
#[utoipa::path(
    get,
    path = "/v1/runtime",
    tag = "runtime",
    description = "Runtime statistics: sipnab's own resource use, the host's totals and which basis they came from, its share of them, per-interface counters read from the interface rather than from the capture handle, and store occupancy against the caps that bound it.\n\nEvery process and host field is optional: absent means \"not readable on this platform\", which is a different fact from zero and must not be rendered as one.\n\nRates are opt-in via `sample_seconds`, because measuring one costs a wait of that length. The reply carries the window that was actually applied, not the one requested.",
    params(RuntimeParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Runtime statistics.", body = schema::Runtime),
        (status = 400, description = "A sample window of zero, or one that is not a number.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_runtime(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<RuntimeParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Rates cost a wait, so they are opt-in — every counter below is
    // cumulative without them, and a cumulative total answers a different
    // question from a rate. The refusal and the clamp come from the same
    // function MCP calls, so a window one surface takes is not one the other
    // rejects.
    let sampled = match params.sample_seconds {
        Some(n) => {
            let applied = rest_sample_seconds(n)
                .map_err(|why| Problem::detailed(StatusCode::BAD_REQUEST, why.to_string()))?;
            // Sampled without holding a store lock across the wait: a reader
            // held for thirty seconds is a stall in the capture path, which is
            // the exact harm this route exists to report.
            let before = {
                let ds = state.dialog_store.read();
                crate::output::runtime::RateSample::read(&ds)
            };
            tokio::time::sleep(std::time::Duration::from_secs(u64::from(applied))).await;
            let after = {
                let ds = state.dialog_store.read();
                crate::output::runtime::RateSample::read(&ds)
            };
            Some(crate::output::runtime::rates(&before, &after))
        }
        None => None,
    };

    // Capture lock, then dialogs, then streams: `dialogs.used` and
    // `streams.used` count this capture's stores, so the occupancy and the
    // identity stamped on it must describe one capture.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    // One collector, shared with the MCP tool, so the two surfaces cannot
    // report different numbers for the same process.
    let mut stats = crate::output::runtime::collect(
        &ds,
        &ss,
        state.capture_meter.as_ref(),
        &state.capture_interfaces,
        state.started_at.elapsed().as_secs(),
        crate::output::runtime::SIGNIFICANT_MEMORY_PCT,
    );
    stats.rates = sampled;
    stats.capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    drop(ss);
    drop(ds);
    drop(capture);
    Ok(Json(serde_json::to_value(stats).unwrap_or_else(
        |e| json!({"error": format!("serialization failed: {e}")}),
    )))
}

/// Which capture an answer describes, at which revision of its two stores.
///
/// Every route that answers about the loaded capture calls this while it holds
/// the capture lock and both store read guards its answer is built from, taken
/// in the order `CaptureState` documents: capture, then dialogs, then streams.
/// The answer and the identity stamped on it then describe one capture at one
/// revision. Stamped after the guards are released, a swap or a write in
/// between would give a page an identity it does not belong to.
///
/// The SAME identity MCP stamps on the tool that answers the same question, so
/// an agent and an HTTP client polling one process can tell they are describing
/// one capture.
///
/// # Arguments
///
/// * `capture` — the capture guard's target, `None` when this server was
///   started without capture context.
/// * `ds` — the dialog store, read under the guard the answer was built from.
/// * `ss` — the stream store, likewise.
///
/// # Returns
///
/// `None` when nobody supplied a capture: the same admission `capture_status`
/// makes, rather than an identity for a capture this server cannot describe.
fn capture_etag(
    capture: Option<&crate::capture::session::CaptureState>,
    ds: &DialogStore,
    ss: &StreamStore,
) -> Option<crate::provenance::CaptureEtag> {
    capture.map(|c| c.identity.etag(ds.generation(), ss.generation()))
}

/// Add `capture_identity` to an answer serialized from a shared builder.
///
/// For the routes whose body is the object another door also writes
/// (`--call-report --json`, `--json-analyze`, a `--json-dialogs` dialog, a
/// stream): the builder stays the one every door calls, and only this door
/// adds the member that names the capture it answered from.
///
/// # Arguments
///
/// * `body` — the serialized answer; left unchanged when it is not an object.
/// * `identity` — from [`capture_etag`], computed under the answer's guards.
fn with_capture_identity(
    mut body: Value,
    identity: Option<crate::provenance::CaptureEtag>,
) -> Value {
    if let Some(obj) = body.as_object_mut() {
        obj.insert("capture_identity".to_string(), json!(identity));
    }
    body
}

/// `GET /v1/stats` — aggregate statistics across dialogs and streams.
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
///
/// # Returns
///
/// 200 with `{schema_version, dialogs{total,active,completed,failed,
/// canceled}, streams{total,orphaned}, timing{pdd_p50_ms,pdd_p95_ms,
/// pdd_p99_ms}, capture_quality{kernel_dropped_packets,
/// interface_dropped_packets, unwritten_packets, invalid_timestamps, undecodable_frames,
/// degraded}}`; the percentiles are `null` when no dialog has a PDD. 401/503
/// from the guard.
///
/// `capture_quality` says how much of the wire the counts above are drawn
/// from. Without it every number here reads as a total when it may be a
/// floor, and the timing percentiles read as measured when the clock they
/// came from may have been substituted. `undecodable_frames` answers the
/// question one layer further in: whether the counts describe traffic sipnab
/// READ, or a capture it could not decode at all — a zero dialog count means
/// opposite things in the two cases and used to render identically.
///
/// # Side effects
///
/// Takes the dialog- then stream-store read locks (sequentially, not
/// overlapping); mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/stats",
    tag = "capture",
    summary = "Aggregate statistics",
    description = "Counts across dialogs and streams, with post-dial-delay percentiles — and, beside them, what they are drawn from.\n\n`capture_quality` says how much of the wire went missing and `unanalysed_sip_messages` how much the port gate set aside before anything analyzed it. Without those two, every total here reads as a total when it may be a floor: measured on one corpus the port gate alone excluded 37.7% of the SIP.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Aggregate counts, plus what they are drawn from: \
                                      `capture_quality` says how much of the wire was lost and \
                                      `unanalysed_sip_messages` how much the port gate set \
                                      aside. Without those, every total here reads as a total \
                                      when it may be a floor.", body = schema::Stats),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_stats(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;

    // Capture lock first, then dialogs, then streams -- the order
    // `CaptureState` documents and MCP's `capture_status` takes. Two doors
    // taking one set of locks in two orders is a deadlock waiting for load,
    // and `open_capture` clears both stores while holding the capture lock.
    //
    // Held ACROSS both stores, which this handler did not do: it released the
    // dialog guard before taking the stream guard, so its dialog counts and
    // stream counts described two different instants. That was survivable
    // while nothing tied them together. It stops being survivable the moment
    // the response carries an identity, because the etag pairs the instance
    // with BOTH generations and would assert a consistency the code did not
    // provide.
    let capture = state.capture.as_ref().map(|c| c.read());
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();

    let total_dialogs = ds.len();
    let th_mappings = ds.th_mapping_counts();
    let th_callid = ds.th_callid_summary();
    let active_dialogs = ds.active_dialog_count();
    let active_calls = ds.active_call_count();

    // Collect PDD values for percentile computation
    let mut pdd_values: Vec<i64> = ds.iter().filter_map(|d| d.timing.pdd_ms()).collect();
    pdd_values.sort_unstable();

    // Diagnosis counts
    let mut failed_count = 0usize;
    let mut completed_count = 0usize;
    let mut canceled_count = 0usize;
    for d in ds.iter() {
        match d.state() {
            DialogState::Failed => failed_count += 1,
            DialogState::Completed => completed_count += 1,
            DialogState::Canceled => canceled_count += 1,
            _ => {}
        }
    }
    let total_streams = ss.len();
    let orphaned_count = ss.orphaned_count();

    // Stamped while all three guards are held, so the instance and the two
    // generations name one moment. `None` when nobody supplied a capture --
    // the same admission `capture_status` makes, rather than an identity for a
    // capture this server cannot describe.
    let capture_identity = capture_etag(capture.as_deref(), &ds, &ss);
    let source = crate::capture::session::CaptureContext::source_label(
        capture.as_ref().and_then(|c| c.context.as_ref()),
    );
    let (capture_name, uptime_sec, writing_to) = capture
        .as_ref()
        .and_then(|c| c.context.as_ref())
        .map_or((None, None, None), |c| {
            (
                Some(c.name.clone()),
                Some(c.started.elapsed().as_secs()),
                c.writing_to.clone(),
            )
        });
    let unsaved = crate::capture::session::CaptureContext::unsaved(
        capture.as_ref().and_then(|c| c.context.as_ref()),
    );
    let source_exhausted = state
        .source_exhausted
        .as_ref()
        .is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire));

    drop(ss);
    drop(ds);
    drop(capture);

    let pdd_p50 = percentile(&pdd_values, 50);
    let pdd_p95 = percentile(&pdd_values, 95);
    let pdd_p99 = percentile(&pdd_values, 99);

    // Read after the store locks are released: these are process-global
    // atomics with no relationship to either store's revision, so holding a
    // lock across the read would buy nothing and cost contention.
    let quality = output::prometheus::CaptureQuality::current();
    // What the capture DECLINED, beside what it lost. `capture_quality` below
    // counts packets that went missing; this counts work sipnab chose not to
    // do and owes the reader a number for. Same projection MCP's
    // `capture_status` embeds, so the two doors cannot disagree about it.
    let caveats = output::json::CaptureCaveats::current();
    // SIP the PORT GATE excluded, before anything analyzed it. A different loss
    // from `capture_quality` above -- nothing was dropped and nothing failed to
    // decode; the bytes were read and then set aside because both ports fell
    // outside the configured range.
    //
    // Measured on the corpus: 2,311 dialogs against 3,712 real, 37.7% lost,
    // because a third of the SIP never touches 5060/5061. `dialogs.total` alone
    // reads as "how much was there", and a capture missing a third of its calls
    // renders identically to one that only had two-thirds.
    //
    // Same keys and same names as MCP `capture_status`, deliberately: a client
    // that learned this from one door must not have to learn it again at the
    // other.
    let skipped = crate::pipeline::portrange_skip_report();
    let ws_skipped = crate::pipeline::ws_port_skip_report();
    // Top five, because the answer names its own remedy and an operator writes
    // a `--portrange` from it. A full table would bury that.
    // Takes the port slice rather than either report type: the two reports are
    // separate structs that happen to carry the same `Vec<SkippedPort>`, and a
    // closure over the slice serves both without a trait or a second copy.
    let port_rows = |ports: &[crate::pipeline::SkippedPort]| -> Vec<Value> {
        ports
            .iter()
            .take(5)
            .map(|p| json!({ "port": p.port, "messages": p.messages }))
            .collect()
    };

    Ok(Json(json!({
        // 2: `dialogs.in_call` added. `dialogs.active` is unchanged — it
        // always named dialogs, not calls — but a reader that had been using
        // it as a call count needs the version to notice the better key.
        "schema_version": 2,
        "dialogs": {
            "total": total_dialogs,
            // Six states, two of which are SUBSCRIBE dialogs carrying no
            // media. Not a count of calls.
            "active": active_dialogs,
            // Calls that are up: InCall only.
            "in_call": active_calls,
            "completed": completed_count,
            "failed": failed_count,
            // WIRE FORMAT, not prose: this key shipped as `canceled` and
            // dashboards read it by name. The US-English sweep renamed the
            // Rust identifiers around it; the key a consumer matches on
            // does not move for a spelling preference.
            "canceled": canceled_count,
        },
        "streams": {
            "total": total_streams,
            "orphaned": orphaned_count,
        },
        // OpenSIPS E_SIPNAB_TH_MAP events, by outcome, and the mappings held
        // and pending now. The same object MCP `capture_status` returns.
        "th_mappings": th_mappings,
        // The hidden legs held now, by topology-hiding status. The same
        // object MCP `capture_status` returns.
        "th_callid": th_callid,
        // Always present, always complete, and zero is a real answer. A key
        // that shows up only on a bad run is a key no client learns exists.
        "caveats": caveats.to_json(),
        // WHICH capture these counts came from, and which revision of its
        // stores. Compare it across calls: a higher generation on the same
        // instance means the capture grew; a different instance means the file
        // was swapped and every count you were holding describes something
        // else. `null` when nobody told this server what it is attached to.
        //
        // The SAME identity MCP `capture_status` stamps its answers with, from
        // the same object, so an agent and an HTTP client polling one process
        // can tell they are describing one capture.
        "capture_identity": capture_identity,
        // What this server is attached to. `unknown` is a real answer and not
        // a default: it is the field consulted before deciding whether
        // stopping is destructive, and a wrong `live` would be worse than an
        // admission of ignorance.
        "source": source,
        "capture_name": capture_name,
        "uptime_sec": uptime_sec,
        "source_exhausted": source_exhausted,
        "writing_to": writing_to,
        // True only for a LIVE capture with no output file: packets held in
        // memory and nowhere else. A file replay is already on disk.
        "unsaved": unsaved,
        // Kept at the top level rather than folded into `caveats`, because MCP
        // publishes them at the top level and the whole point is that the two
        // doors name one fact the same way.
        "unanalysed_sip_messages": skipped.messages,
        "unanalysed_busiest_ports": port_rows(&skipped.ports),
        // Counted apart, because the remedies differ and only one of them is
        // `--portrange`. SIP-over-WebSocket outside the WS port set needs
        // `--ws-portrange`; widening `--portrange` recovers none of it.
        "unanalysed_websocket_messages": ws_skipped.messages,
        "unanalysed_websocket_ports": port_rows(&ws_skipped.ports),
        "timing": {
            "pdd_p50_ms": pdd_p50,
            "pdd_p95_ms": pdd_p95,
            "pdd_p99_ms": pdd_p99,
        },
        "capture_quality": {
            "kernel_dropped_packets": quality.kernel_dropped_packets,
            "interface_dropped_packets": quality.interface_dropped_packets,
            "unwritten_packets": quality.unwritten_packets,
            "invalid_timestamps": quality.invalid_timestamps,
            "undecodable_frames": quality.undecodable_frames,
            "snapped_frames": quality.snapped_frames,
            "incomplete_ip_datagrams": quality.incomplete_ip_datagrams,
            "undecrypted_tls_records": quality.undecrypted_tls_records,
            "unanswered_nat_requests": quality.unanswered_nat_requests,
            "lapsed_turn_allocations": quality.lapsed_turn_allocations,
            "lapsed_turn_allocation_streams": quality.lapsed_turn_allocation_streams,
            "ice_role_conflicts": quality.ice_role_conflicts,
            "degraded": quality.degraded(),
        },
    })))
}

// ── Relay statistics over REST (ST5) ─────────────────────────────────────────
//
// Four GET routes that ask the relay named by `--rtpengine-control`. Each
// transmits ONCE per request, behind `--api-allow-relay-query` and a live
// source; polling (C5) is deliberately not offered here. The five ST-S4
// refusals are HTTP 200 with a `classification` in the body, never a 4xx: the
// route exists, the relay is what did not answer. Only auth (401) and the rate
// limit (503) are `Problem` errors, via `guard`.

/// Which relay-statistics answer a REST route asks for.
enum RelayAsk {
    /// The relay's own global counters (C1).
    Wide,
    /// Its per-call counters, by Call-ID (C2).
    Call(String),
    /// Which statistics it knows, by name (C3).
    Names,
    /// Its per-call RTP count beside sipnab's own (C4).
    Compare(String),
    /// Every Call-ID it is holding right now (query_relay list).
    Holdings {
        /// The most Call-IDs to return before the relay marks the rest
        /// truncated, from [`relay_cap`].
        cap: crate::relay::scan_cap::ScanCap,
    },
    /// The ports and tags it holds for one call (query_relay per-call).
    Holding(String),
    /// What it holds and whether media reaches it: `list`, then `query` for
    /// the selected call and, on a scan, the held calls up to the cap.
    Sessions {
        /// The Call-ID to query, if any.
        call_id: Option<String>,
        /// Whether to query the held calls too.
        scan: bool,
        /// The dialog store, to say which calls sipnab saw end in SIP.
        dialogs: Arc<RwLock<DialogStore>>,
        /// The most held calls the ask covers, from [`relay_cap`].
        cap: crate::relay::scan_cap::ScanCap,
        /// The verdicts to keep, from `problems_only` and `verdict`; `None`
        /// keeps every direction.
        keep: Option<Vec<crate::output::query::relay_sessions::MediaVerdict>>,
        /// The `snapshot_id` of an earlier answer to compare with.
        changed_since: Option<String>,
    },
}

/// The cap a REST relay ask applies: the request's `max_calls`, else the
/// operator's `--relay-holdings-max`, by the one rule
/// ([`crate::relay::scan_cap::scan_cap`]).
///
/// # Errors
///
/// A 400 problem when `max_calls` is 0, before anything is sent.
fn relay_cap(
    requested: Option<u32>,
    rq: &RelayRestConfig,
) -> Result<crate::relay::scan_cap::ScanCap, Problem> {
    crate::relay::scan_cap::scan_cap(requested, rq.holdings_max)
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, format!("`max_calls`: {e}")))
}

/// Build the JSON body for a relay-statistics REST route (ST5).
///
/// Sync because it makes a blocking control round trip; handlers run it under
/// `spawn_blocking` so the async runtime is never held for the up-to-timeout
/// wait. Returns a 200 body in every case -- a clean answer wrapped
/// `outcome: "ok"`, or one of the five ST-S4 classifications.
fn relay_rest_answer(
    rq: &RelayRestConfig,
    ask: &RelayAsk,
    stream_store: &Arc<RwLock<StreamStore>>,
) -> Value {
    relay_rest_answer_with(rq, ask, stream_store, None)
}

/// One relay's answer to a question about its own counters: the statistics
/// wrapped `outcome: "ok"`, or the classification envelope.
fn relay_wide_answer(
    relay: &dyn crate::relay::reconcile::ReadOnlyRelay,
    label: &str,
    permit: &crate::security::transmit_guard::TransmitPermit,
    now: chrono::DateTime<chrono::Utc>,
) -> Value {
    use crate::output::relay_statistics as fmt;
    use crate::relay::types::ControlReply;
    use crate::stats_vocab::{relay_reported, resolve_for_wire};
    let text = match relay.statistics(permit) {
        Ok(ControlReply::Statistics(pairs)) => {
            let wire = resolve_for_wire(&relay_reported(&pairs));
            fmt::relay_rest_ok(&fmt::format_relay_statistics_json(
                &wire,
                label,
                now,
                fmt::FetchOrigin::Asked,
            ))
        }
        Ok(other) => {
            fmt::relay_rest_unanswered(&other, crate::relay::types::ReplyKind::Statistics, label)
        }
        Err(e) => {
            let (outcome, detail) = crate::output::query::relay_holdings::fetch_failure(label, &e);
            fmt::relay_rest_outcome(outcome, &detail)
        }
    };
    serde_json::from_str(&text).unwrap_or_else(|_| json!({ "outcome": "suspect" }))
}

/// [`relay_rest_answer`], with the dialog store a question about one call
/// reads that call's SDP from to choose its engine.
fn relay_rest_answer_with(
    rq: &RelayRestConfig,
    ask: &RelayAsk,
    stream_store: &Arc<RwLock<StreamStore>>,
    dialogs: Option<&Arc<RwLock<DialogStore>>>,
) -> Value {
    use crate::output::relay_statistics as fmt;
    use crate::relay::types::ControlReply;
    use crate::stats_vocab::{
        CompareOutcome, RelayCompareValue, StatisticsOutcome as O, known_names, ready_comparison,
        relay_compare_value, relay_reply_refusal, relay_reported, resolve_for_wire,
    };
    let to_value = |s: String| -> Value {
        serde_json::from_str(&s).unwrap_or_else(|_| json!({ "outcome": "suspect" }))
    };

    // The two invocation refusals, told apart: no relay is not_configured, a
    // relay without a permit is not_permitted. Never collapse them.
    let (relay, permit) = match (rq.relay.as_ref(), rq.permit) {
        (None, _) => {
            return to_value(fmt::relay_rest_outcome(
                O::NotConfigured,
                "no relay to ask; start the server with a relay control address",
            ));
        }
        (Some(_), None) => {
            return to_value(fmt::relay_rest_outcome(
                O::NotPermitted,
                "this run may not query the relay; it needs a live capture source and \
                 --api-allow-relay-query",
            ));
        }
        (Some(r), Some(p)) => (r, p),
    };

    // A question about one call goes to the engine that call's newest ng
    // offer or SDP names when an engine rule is configured, and to the one relay otherwise: the rule
    // every relay surface uses. No engine may be asked is not_configured,
    // naming why, and nothing is sent.
    let call_of = match ask {
        RelayAsk::Call(c) | RelayAsk::Compare(c) | RelayAsk::Holding(c) => Some(c.as_str()),
        _ => None,
    };
    let (relay, label) = match call_of {
        Some(call_id) => {
            let sightings = dialogs
                .map(|d| crate::relay::engines::call_sightings(&d.read(), call_id))
                .unwrap_or_default();
            // One list per listed engine, for a call this server has seen
            // nothing for, so the engine whose list names it is asked.
            let lists = crate::relay::engines::EngineLists::new(
                &permit,
                crate::relay::reconcile::DEFAULT_LIST_LIMIT,
            );
            match crate::relay::engines::call_target_listed(
                relay,
                rq.routing.as_deref(),
                &sightings,
                call_id,
                &lists,
            ) {
                crate::relay::engines::CallTarget::Ask { relay, reason, .. } => {
                    let label = crate::output::query::relay_holdings::relay_label(relay.as_ref());
                    let label = match reason {
                        Some(why) => format!("{label}, {why}"),
                        None => label,
                    };
                    (relay, label)
                }
                crate::relay::engines::CallTarget::Unknown(unknown) => {
                    return to_value(fmt::relay_rest_outcome(
                        O::NotConfigured,
                        &format!("call {call_id}: {unknown}"),
                    ));
                }
            }
        }
        None => (
            Arc::clone(relay),
            crate::output::query::relay_holdings::relay_label(relay.as_ref()),
        ),
    };
    let now = chrono::Utc::now();
    // A fetch that did not yield a trustworthy reply. ST-S4: a reply that
    // arrived but could not be trusted (a mismatched cookie) is `suspect` -- the
    // answer's own problem -- and everything else is `unreachable`. Classified
    // through the single seam rule so REST and the CLI agree.
    let fetch_failure = |e: &anyhow::Error| {
        let (outcome, detail) = crate::output::query::relay_holdings::fetch_failure(&label, e);
        to_value(fmt::relay_rest_outcome(outcome, &detail))
    };

    match ask {
        // The relay's own counters, from every listed engine: the top level
        // is `--rtpengine-control`'s answer, as with one relay, and `engines`
        // holds each engine's own.
        RelayAsk::Wide => {
            let Some(routing) = rq.routing.as_deref() else {
                return relay_wide_answer(relay.as_ref(), &label, &permit, now);
            };
            // Every engine at once: an engine that does not answer costs one
            // control timeout, not one per engine, and `engines` stays in the
            // engines' order.
            let each: Vec<Value> = crate::relay::fan_out::ask_each(
                crate::relay::engines::listed_relays(
                    &relay,
                    routing.default_engine(),
                    Some(routing),
                ),
                |(_, engine)| {
                    let label = crate::output::query::relay_holdings::relay_label(engine.as_ref());
                    let mut v = relay_wide_answer(engine.as_ref(), &label, &permit, now);
                    v["relay"] = json!(label);
                    v
                },
            );
            let mut top = each
                .first()
                .cloned()
                .unwrap_or_else(|| json!({ "outcome": "suspect" }));
            if each.len() > 1 {
                top["engines"] = Value::Array(each);
            }
            top
        }
        RelayAsk::Names => match relay.statistics(&permit) {
            Ok(ControlReply::Statistics(pairs)) => {
                let names = known_names(&relay_reported(&pairs));
                to_value(fmt::relay_rest_ok(&fmt::format_relay_stat_names_json(
                    &names,
                    crate::stats_vocab::NameSource::Listed,
                    &label,
                    now,
                )))
            }
            Ok(other) => to_value(fmt::relay_rest_unanswered(
                &other,
                crate::relay::types::ReplyKind::Statistics,
                &label,
            )),
            Err(e) => fetch_failure(&e),
        },
        RelayAsk::Call(call_id) => match relay.call_statistics(&permit, call_id) {
            Ok(ControlReply::Statistics(pairs)) => {
                if let Some(reason) = relay_reply_refusal(&pairs) {
                    return to_value(fmt::relay_rest_outcome(
                        O::Refused,
                        &format!("{label} for call {call_id}: {reason}"),
                    ));
                }
                let wire = resolve_for_wire(&relay_reported(&pairs));
                to_value(fmt::relay_rest_ok(&fmt::format_relay_statistics_json(
                    &wire,
                    &format!("{label}, call {call_id}"),
                    now,
                    fmt::FetchOrigin::Asked,
                )))
            }
            Ok(other) => to_value(fmt::relay_rest_unanswered(
                &other,
                crate::relay::types::ReplyKind::Statistics,
                &format!("{label} for call {call_id}"),
            )),
            Err(e) => fetch_failure(&e),
        },
        RelayAsk::Compare(call_id) => {
            // sipnab's own side: absent (no linked stream) is not measured zero.
            let ss = stream_store.read();
            let sipnab_side = if ss.streams_for(call_id).next().is_some() {
                Some(ss.measured_packet_count_for(call_id))
            } else {
                None
            };
            drop(ss);
            match relay.call_statistics(&permit, call_id) {
                Ok(ControlReply::Statistics(pairs)) => {
                    if let Some(reason) = relay_reply_refusal(&pairs) {
                        return to_value(fmt::relay_rest_outcome(
                            O::Refused,
                            &format!("{label} for call {call_id}: {reason}"),
                        ));
                    }
                    let tiered = relay_reported(&pairs);
                    // ST-S4 condition 11: a per-call total too large for u64 is a
                    // SUSPECT answer carrying its digits, never coerced to an
                    // absent side that reads as "the relay does not hold the call".
                    let relay_side = match relay_compare_value(&tiered, "totals.RTP.packets") {
                        RelayCompareValue::Overflow(digits) => {
                            return to_value(fmt::relay_rest_outcome(
                                O::Suspect,
                                &format!(
                                    "{label} reported {digits} RTP packet(s) for call {call_id}, \
                                     a value too large to compare; carried as received, not \
                                     truncated"
                                ),
                            ));
                        }
                        RelayCompareValue::Counted(n) => Some(n),
                        RelayCompareValue::Absent => None,
                    };
                    match ready_comparison(relay_side, sipnab_side) {
                        CompareOutcome::Compared(c) => to_value(fmt::relay_rest_ok(
                            &fmt::format_relay_comparison_json(&c, call_id, &label, now),
                        )),
                        // The call is on the relay, but sipnab captured no RTP for
                        // it. ST-S4: C4 with no capture reads not_configured, naming
                        // the capture (not the relay).
                        CompareOutcome::SipnabHasNoRtp { relay_value } => {
                            to_value(fmt::relay_rest_outcome(
                                O::NotConfigured,
                                &format!(
                                    "the relay reports {relay_value} RTP packet(s) for call \
                                     {call_id}, but this capture measured none for it; widen the \
                                     capture filter to include the media"
                                ),
                            ))
                        }
                        CompareOutcome::RelayDoesNotHoldCall { .. } => {
                            to_value(fmt::relay_rest_outcome(
                                O::Refused,
                                &format!("{label} does not hold call {call_id}"),
                            ))
                        }
                        CompareOutcome::NeitherSide => to_value(fmt::relay_rest_outcome(
                            O::Refused,
                            &format!(
                                "neither the relay nor this capture has RTP for call {call_id}"
                            ),
                        )),
                    }
                }
                Ok(other) => to_value(fmt::relay_rest_unanswered(
                    &other,
                    crate::relay::types::ReplyKind::Statistics,
                    &format!("{label} for call {call_id}"),
                )),
                Err(e) => fetch_failure(&e),
            }
        }
        // The answer `--relay-sessions` prints too.
        RelayAsk::Sessions {
            call_id,
            scan,
            dialogs,
            cap,
            keep,
            changed_since,
        } => {
            use crate::output::query::relay_sessions::{
                Routed, SessionsAsk, relay_sessions_routed,
            };
            let ask = SessionsAsk::capped(call_id.as_deref(), *scan, *cap).with_budget(
                crate::relay::ask_budget::AskBudget {
                    budgets: &rq.ask_budgets,
                    now: std::time::Instant::now(),
                },
            );
            let ended =
                |c: &str| crate::output::query::relay_sessions::sip_saw_end(&dialogs.read(), c);
            let sdp_of = |c: &str| crate::relay::engines::call_sightings(&dialogs.read(), c);
            let routed = rq.routing.as_deref().map(|routing| Routed {
                routing,
                sdp_of: &sdp_of,
            });
            let mut snapshot = relay_sessions_routed(
                relay.as_ref(),
                routed.as_ref(),
                &permit,
                &ask,
                &ended,
                &chrono::Utc::now,
            );
            {
                let ss = stream_store.read();
                let counts = crate::output::query::relay_capture::counts_in(&ss);
                snapshot.attach_capture(
                    &mut rq.rates.lock(),
                    Some(&counts),
                    crate::relay::rate::monotonic_now(),
                );
            }
            {
                let dialogs = dialogs.read();
                snapshot.attach_sip(&|c: &str| {
                    crate::output::query::relay_join::sip_parties(&dialogs, c)
                });
            }
            // Compared and kept whole, before a filter leaves calls out.
            rq.history
                .lock()
                .observe(&mut snapshot, changed_since.as_deref());
            if let Some(keep) = keep {
                snapshot.apply_filter(keep);
            }
            snapshot.body()
        }
        // The answer `--relay-holdings` prints too.
        RelayAsk::Holdings { cap } => crate::output::query::relay_holdings::ask_engines(
            relay.as_ref(),
            rq.routing.as_deref(),
            &permit,
            cap.cap,
            now,
        )
        .body_capped(cap.clamped.as_ref()),
        RelayAsk::Holding(call_id) => match relay.query(&permit, call_id) {
            Ok(ControlReply::Call(view)) => to_value(fmt::relay_rest_ok(
                &json!({
                    "kind": "call",
                    "call_id": view.call_id,
                    // Raw: the tags and Call-IDs are the relay's own words. The
                    // relay is operator-configured, and the untrusted-content note
                    // rides on the response the way it does for the stats routes.
                    "tags": view
                        .tags
                        .iter()
                        .map(|t| json!({
                            "tag": t.tag,
                            "in_dialogue_with": t.in_dialogue_with,
                            "media_subscriptions": t.media_subscriptions,
                            "is_media_subscriber": t.is_media_subscriber(),
                            "codec": t.codec,
                            "streams": t
                                .streams
                                .iter()
                                .map(|s| json!({
                                    "local_address": s.local_address,
                                    "local_port": s.local_port,
                                    "endpoint": s.endpoint,
                                    "advertised_endpoint": s.advertised_endpoint,
                                    "is_rtcp": s.is_rtcp,
                                    "ssrcs": s.ssrcs,
                                }))
                                .collect::<Vec<_>>(),
                        }))
                        .collect::<Vec<_>>(),
                    "relay": label,
                    "obtained_at": now.to_rfc3339(),
                    "origin": "asked",
                })
                .to_string(),
            )),
            Ok(other) => to_value(fmt::relay_rest_unanswered(
                &other,
                crate::relay::types::ReplyKind::CallView,
                &format!("{label} for call {call_id}"),
            )),
            Err(e) => fetch_failure(&e),
        },
    }
}

/// `GET /v1/relay/stats` — the relay's own global counters (ST5 / C1).
#[utoipa::path(
    get,
    path = "/v1/relay/stats",
    tag = "relay",
    summary = "The relay's own global statistics",
    description = "The counters the configured relay keeps about itself, tiered relay_reported. \
                   Transmits once, behind --api-allow-relay-query on a live run. When no clean \
                   answer is obtained the body carries an ST-S4 classification and is still 200 \
                   -- the route exists, the relay is what did not answer.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "outcome=ok with the relay's counters, or a classification (not_configured/not_permitted/unreachable/refused/suspect).", body = schema::RelayStatsResponse),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_relay_stats(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let rq = state.relay_query.clone();
    let ss = Arc::clone(&state.stream_store);
    let body = tokio::task::spawn_blocking(move || relay_rest_answer(&rq, &RelayAsk::Wide, &ss))
        .await
        .unwrap_or_else(|_| json!({ "outcome": "suspect" }));
    Ok(Json(body))
}

/// `GET /v1/relay/stats/names` — which statistics the relay knows (ST5 / C3).
#[utoipa::path(
    get,
    path = "/v1/relay/stats/names",
    tag = "relay",
    summary = "Which statistics the relay knows",
    description = "The names the relay can report, obtained by asking it (never a built-in \
                   table), so a caller learns what to ask for before a request fails on a name \
                   this build lacks. Names only, no values. Same gate and 200-classification \
                   rule as /v1/relay/stats.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "outcome=ok with the name list, or a classification.", body = schema::RelayStatsResponse),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_relay_stat_names(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let rq = state.relay_query.clone();
    let ss = Arc::clone(&state.stream_store);
    let body = tokio::task::spawn_blocking(move || relay_rest_answer(&rq, &RelayAsk::Names, &ss))
        .await
        .unwrap_or_else(|_| json!({ "outcome": "suspect" }));
    Ok(Json(body))
}

/// `GET /v1/relay/stats/polled` — the newest reading this run's
/// `--relay-stats-interval` poll obtained (C5).
///
/// Answers [`crate::output::relay_polled::PolledStore::answer`], the answer
/// the MCP `relay_stats_polled` tool returns. It transmits nothing, so unlike
/// the other relay routes it needs no `--api-allow-relay-query`.
#[utoipa::path(
    get,
    path = "/v1/relay/stats/polled",
    tag = "relay",
    summary = "The relay statistics this run last polled",
    description = "The newest reading of the relay's own statistics that this run's \
                   --relay-stats-interval poll obtained, tiered relay_reported, in the form \
                   /v1/relay/stats returns with origin polled, interval_secs, obtained_at and \
                   age_secs. Reading it sends nothing to the relay, so it needs no \
                   --api-allow-relay-query; starting a poll is CLI only. outcome is ok, \
                   no_reading_yet (the poll has obtained nothing; last_poll says why the \
                   last attempt failed) or not_polling (this run does not poll). last_poll \
                   is present when the newest attempt failed after the reading.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "outcome=ok with the polled reading, or no_reading_yet / not_polling.", body = crate::output::relay_polled::PolledAnswer),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_relay_stats_polled(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let now = chrono::Utc::now();
    let body = state.relay_query.polled.as_ref().map_or_else(
        || crate::output::relay_polled::PolledStore::default().answer(now),
        |store| store.answer(now),
    );
    Ok(Json(body))
}

/// `GET /v1/relay/stats/call/{call_id}` — the relay's per-call counters (C2).
#[utoipa::path(
    get,
    path = "/v1/relay/stats/call/{call_id}",
    tag = "relay",
    summary = "The relay's per-call statistics",
    description = "The relay's own counters for one call, by Call-ID, tiered relay_reported. A \
                   relay that does not hold the call answers in its own words, reported as \
                   refused with the relay's reason -- not rendered as counters. Same gate and \
                   200-classification rule as /v1/relay/stats.",
    params(("call_id" = String, Path, description = "The SIP Call-ID, as the relay knows it.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "outcome=ok with the per-call counters, or a classification.", body = schema::RelayStatsResponse),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_relay_stats_call(
    State(state): State<ApiState>,
    axum::extract::Path(call_id): axum::extract::Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let rq = state.relay_query.clone();
    let ss = Arc::clone(&state.stream_store);
    let ds = Arc::clone(&state.dialog_store);
    let body = tokio::task::spawn_blocking(move || {
        relay_rest_answer_with(&rq, &RelayAsk::Call(call_id), &ss, Some(&ds))
    })
    .await
    .unwrap_or_else(|_| json!({ "outcome": "suspect" }));
    Ok(Json(body))
}

/// `GET /v1/relay/compare/{call_id}` — relay's count vs sipnab's capture (C4).
#[utoipa::path(
    get,
    path = "/v1/relay/compare/{call_id}",
    tag = "relay",
    summary = "Compare the relay's per-call count against this capture",
    description = "The relay's totals.RTP.packets for one call beside sipnab's own measured \
                   count, both tiers named, with a word verdict and a note -- never summed. A \
                   call this capture measured no RTP for reads not_configured (naming the \
                   capture), a relay that does not hold it reads refused. Same gate and \
                   200-classification rule as /v1/relay/stats.",
    params(("call_id" = String, Path, description = "The SIP Call-ID to compare.")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "outcome=ok with the comparison, or a classification.", body = schema::RelayStatsResponse),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_relay_compare(
    State(state): State<ApiState>,
    axum::extract::Path(call_id): axum::extract::Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let rq = state.relay_query.clone();
    let ss = Arc::clone(&state.stream_store);
    let ds = Arc::clone(&state.dialog_store);
    let body = tokio::task::spawn_blocking(move || {
        relay_rest_answer_with(&rq, &RelayAsk::Compare(call_id), &ss, Some(&ds))
    })
    .await
    .unwrap_or_else(|_| json!({ "outcome": "suspect" }));
    Ok(Json(body))
}

/// Query parameters for `GET /v1/relay/holdings`.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RelayHoldingsParams {
    /// The most Call-IDs to ask for; the relay marks the rest `truncated`.
    /// Omitted takes `--relay-holdings-max`, or 32. Above 1024 it is lowered
    /// to 1024 and the answer says so in `cap_clamped`; 0 is a 400.
    pub max_calls: Option<u32>,
}

/// `GET /v1/relay/holdings` — the Call-IDs the live relay is holding now (ST5,
/// query_relay list on REST).
///
/// # Arguments
///
/// * `state` — Shared application state (carries the relay access).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — an optional `max_calls`.
///
/// # Returns
///
/// 200 with `outcome: ok` and the Call-IDs, or an ST-S4 classification
/// (`not_configured` / `not_permitted` / `unreachable` / `refused` /
/// `suspect`); 400 for `max_calls=0`; 401/503 from the guard.
///
/// # Side effects
///
/// Transmits one control request to the relay on a blocking task; mutates the
/// rate limiter.
#[utoipa::path(
    get,
    path = "/v1/relay/holdings",
    tag = "relay",
    summary = "What the relay is holding now",
    description = "Asks the configured relay for every Call-ID it is holding right now, up to `max_calls` (omitted: `--relay-holdings-max`, or 32; above 1024 it is lowered to 1024 and `cap_clamped` names the number asked for and the ceiling). This TRANSMITS: it puts one control request on the network, so it is off unless `--api-allow-relay-query` is set on a live source, and answers `not_permitted`/`not_configured` otherwise. It closes the gap a passive decoder cannot — a call already in progress when sipnab started has no control exchange left to read — which is exactly the case during incident response. The same holdings the MCP `query_relay` tool lists. `outcome` is `ok` or one of five classifications; a refusal is content, not a 4xx. `max_calls=0` is a 400.",
    params(RelayHoldingsParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "outcome=ok with the held Call-IDs, or a classification.", body = schema::RelayStatsResponse),
        (status = 400, description = "`max_calls` is 0. Nothing was sent.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_relay_holdings(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<RelayHoldingsParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let rq = state.relay_query.clone();
    let ss = Arc::clone(&state.stream_store);
    let cap = relay_cap(params.max_calls, &rq)?;
    let body = tokio::task::spawn_blocking(move || {
        relay_rest_answer(&rq, &RelayAsk::Holdings { cap }, &ss)
    })
    .await
    .unwrap_or_else(|_| json!({ "outcome": "suspect" }));
    Ok(Json(body))
}

/// `GET /v1/relay/holdings/{call_id}` — the ports and tags the live relay holds
/// for one call (ST5, query_relay per-call on REST).
///
/// # Arguments
///
/// * `state` — Shared application state (carries the relay access).
/// * `call_id` — the Call-ID to ask about, from the path.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
///
/// # Returns
///
/// 200 in every case — `outcome: ok` with the call's tags and streams, or an
/// ST-S4 classification; 401/503 from the guard.
///
/// # Side effects
///
/// Transmits one control request to the relay on a blocking task; mutates the
/// rate limiter.
#[utoipa::path(
    get,
    path = "/v1/relay/holdings/{call_id}",
    tag = "relay",
    summary = "What the relay holds for one call",
    description = "Asks the relay what it holds for one Call-ID: the tags, negotiated ports and SSRCs of every leg it is bridging. Same gate and 200-classification rule as `/v1/relay/holdings`; it TRANSMITS one control request. The same per-call view the MCP `query_relay` tool returns.",
    params(
        ("call_id" = String, Path, description = "The Call-ID to ask the relay about."),
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "outcome=ok with the call's tags and streams, or a classification.", body = schema::RelayStatsResponse),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_relay_holdings_call(
    State(state): State<ApiState>,
    axum::extract::Path(call_id): axum::extract::Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let rq = state.relay_query.clone();
    let ss = Arc::clone(&state.stream_store);
    let ds = Arc::clone(&state.dialog_store);
    let body = tokio::task::spawn_blocking(move || {
        relay_rest_answer_with(&rq, &RelayAsk::Holding(call_id), &ss, Some(&ds))
    })
    .await
    .unwrap_or_else(|_| json!({ "outcome": "suspect" }));
    Ok(Json(body))
}

/// Query parameters for `GET /v1/relay/sessions`.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RelaySessionsParams {
    /// A Call-ID to query on this ask, listed or not.
    pub call_id: Option<String>,
    /// `true` to query every held call too, up to the cap including
    /// `call_id`.
    pub scan: Option<bool>,
    /// The most held calls to cover: the `list` limit and the most calls a
    /// scan queries. Omitted takes `--relay-holdings-max`, or 32. Above 1024
    /// it is lowered to 1024 and the answer says so in `cap_clamped`; 0 is a
    /// 400.
    pub max_calls: Option<u32>,
    /// `true` to keep only the directions `never_received` or `stalled`, and
    /// the calls that have one.
    pub problems_only: Option<bool>,
    /// Keep only directions with these verdicts, comma-separated:
    /// `never_received`, `stalled`, `flowing`, `not_reported`. With
    /// `problems_only`, both apply. An unknown word is a 400.
    pub verdict: Option<String>,
    /// The `snapshot_id` of an earlier answer: `changes` then says what
    /// changed since it, or `cursor_expired` once sipnab no longer keeps it.
    pub changed_since: Option<String>,
}

/// `GET /v1/relay/sessions` — what the live relay holds and whether media
/// reaches it each way (SG2).
///
/// # Arguments
///
/// * `state` — Shared application state (carries the relay access and the
///   dialog store).
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
/// * `params` — an optional `call_id`, `scan`, `max_calls`, `problems_only`
///   and `verdict`.
///
/// # Returns
///
/// 200 with `outcome: ok` and the snapshot, or an ST-S4 classification; 400
/// for `max_calls=0` or a `verdict` that keeps nothing; 401/503 from the
/// guard.
///
/// # Side effects
///
/// Transmits one `list` and up to the cap of `query` requests (at most
/// 1024) to the relay on a blocking task; mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/v1/relay/sessions",
    tag = "relay",
    summary = "What the relay holds, and whether media reaches it",
    description = "Asks the configured relay for its held calls (`list`), then `query` for `call_id` and, with `scan=true`, for every held call up to the cap, `call_id` included: `max_calls`, or `--relay-holdings-max`, or 32. A cap above 1024 is lowered to 1024 and `cap_clamped` names the number asked for and the ceiling; `max_calls=0` is a 400 and sends nothing. For each party's RTP socket it returns a verdict from the relay's own counters and clock: `never_received` (0 packets in and the socket never `confirmed`), `stalled` (its `last packet` more than 2 s behind the newest in the same reply), `flowing`, or `not_reported`. A call with an early media branch has its sockets shown and no verdict. Calls listed and not queried are named in `not_queried`; `truncated` is true when `list` returned as many as asked for. Each direction names its SIP `party` and `user`, what this server captured on the socket (`captured`), and `agreement` (`both_counted`, `relay_only`, `capture_only`, `neither`). `problems_only=true` keeps the directions `never_received` or `stalled` and the calls that have one, and `verdict` keeps the verdicts named, comma-separated; a kept call has no sockets, and `filter` counts what was left out. Each answer carries a `snapshot_id`; `changed_since=<id>` adds `changes` (calls `added` and `gone`, `verdicts` that changed, `moved`, engines `not_compared`), or `cursor_expired` once the server no longer keeps that answer (it keeps 16). Every value is `relay_reported`, and an absent value is absent, never 0. This TRANSMITS, so it is off unless `--api-allow-relay-query` is set on a live source, and answers `not_permitted`/`not_configured` otherwise. The same snapshot `--relay-sessions --json` prints and the MCP `query_relay` tool returns with `sessions: true`. `outcome` is `ok` or one of five classifications; a refusal is content, not a 4xx.",
    params(RelaySessionsParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "outcome=ok with the snapshot, or a classification.", body = schema::RelaySessionsResponse),
        (status = 400, description = "`max_calls` is 0, or `verdict` names no verdict or nothing `problems_only` keeps. Nothing was sent.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_relay_sessions(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<RelaySessionsParams>,
) -> Result<impl IntoResponse, Problem> {
    guard(&state, &headers, addr.ip())?;
    let rq = state.relay_query.clone();
    let ss = Arc::clone(&state.stream_store);
    let cap = relay_cap(params.max_calls, &rq)?;
    let keep = crate::output::query::relay_join::verdict_filter(
        params.problems_only == Some(true),
        params.verdict.as_deref(),
    )
    .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    let ask = RelayAsk::Sessions {
        call_id: params.call_id,
        scan: params.scan.unwrap_or(false),
        dialogs: Arc::clone(&state.dialog_store),
        cap,
        keep,
        changed_since: params.changed_since,
    };
    let body = tokio::task::spawn_blocking(move || relay_rest_answer(&rq, &ask, &ss))
        .await
        .unwrap_or_else(|_| json!({ "outcome": "suspect" }));
    Ok(Json(body))
}

/// `GET /metrics` — Prometheus-compatible metrics endpoint.
///
/// Populates a `PrometheusMetrics` from the process-wide capture counters
/// (`PrometheusMetrics::for_scrape`) plus the shared stores, and formats via
/// `prometheus::format_metrics` for full metric coverage. The per-dialog
/// media diagnosis is computed here, so scrape cost scales with the number
/// of tracked dialogs (bounded by `-l`/`--limit`).
///
/// # Arguments
///
/// * `state` — Shared application state.
/// * `addr` — Client socket address used for rate limiting.
/// * `headers` — Request headers (auth).
///
/// # Returns
///
/// 200 with a `text/plain; version=0.0.4; charset=utf-8` body in
/// Prometheus text exposition format; 401/503 from the guard.
///
/// # Side effects
///
/// Takes the dialog- then stream-store read locks (both held while the
/// per-dialog diagnosis is computed, in the same order as every other
/// handler); mutates the rate limiter.
#[utoipa::path(
    get,
    path = "/metrics",
    tag = "operations",
    summary = "Prometheus metrics",
    description = "The Prometheus text exposition format, over the same stores every other route reads.\n\nThe only route a metrics-scoped bearer token reaches — which is the point of that scope: a scrape credential on a capture tool that can decrypt TLS should not also open `/v1/dialogs`. A full-scope token works here too.",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Prometheus text exposition format. The only route a \
                                      metrics-scoped token reaches; a full-scope token also \
                                      works.", body = String, content_type = "text/plain; version=0.0.4; charset=utf-8"),
        (status = 401, description = "No bearer credential, or one this server does not accept.", body = schema::ProblemJson, content_type = "application/problem+json"),
        (status = 503, description = "Over the per-source-IP rate limit of 100 requests per second.", body = schema::ProblemJson, content_type = "application/problem+json"),
    )
)]
async fn get_metrics(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    // The only route a SCOPE_METRICS token reaches. A `full` token still works
    // here — full satisfies every requirement — so this narrows nothing for an
    // existing deployment.
    guard_scoped(&state, &headers, addr.ip(), crate::auth::SCOPE_METRICS)?;

    // `for_scrape`, never `default`: it loads the counters the capture path
    // and the alerting engine feed, and initializes the closed label sets so
    // a rule over an unseen response class reads zero rather than no-data.
    let mut metrics = PrometheusMetrics::for_scrape();

    // The capture meter, same as the standalone server. Without it these two
    // read a flat `0` -- "the queue is clear" on a box whose queue is full --
    // which is what this door published until `ApiState` started carrying the
    // meter.
    if let Some(meter) = state.capture_meter.as_ref() {
        metrics.apply_meter(meter);
    }

    // Populate from dialog store. The stream store is read alongside it (in
    // that order, matching every other handler) because the per-dialog media
    // diagnosis needs both.
    //
    // One assembler, shared with the standalone `--metrics` server. They used
    // to be two, and they disagreed about the dialog-state label's case and
    // about what `rtp_streams_active` counts.
    let ds = state.dialog_store.read();
    let ss = state.stream_store.read();
    prometheus::populate_from_stores(&mut metrics, &ds, &ss);
    drop(ss);
    drop(ds);

    let body = prometheus::format_metrics(&metrics);

    Ok((
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    ))
}

// ── Helper functions ────────────────────────────────────────────────

/// Build a JSON summary of a dialog (lighter than the full dialog_to_json).
///
/// Projects through the canonical `crate::output::model::DialogSummary`
/// so this endpoint cannot drift from the CLI/MCP surfaces. WS3 wire
/// change: the `from`/`to` keys became `from_user`/`to_user` (they always
/// carried the URI user parts). Returns an `{"error": ...}` object if
/// serialization fails.
fn dialog_summary(d: &crate::sip::dialog::SipDialog) -> Value {
    serde_json::to_value(crate::output::model::DialogSummary::from(d))
        .unwrap_or_else(|e| json!({"error": format!("serialization failed: {e}")}))
}

/// Build a JSON summary of an RTP stream via the canonical
/// `crate::output::model::StreamSummary` projection. Returns an
/// `{"error": ...}` object if serialization fails.
fn stream_summary(
    s: &crate::rtp::stream::RtpStream,
    store: &crate::rtp::stream_store::StreamStore,
) -> Value {
    serde_json::to_value(crate::output::model::StreamSummary::of(
        s,
        quality::MosDelay::from_capture(store),
    ))
    .unwrap_or_else(|e| json!({"error": format!("serialization failed: {e}")}))
}

/// Approximate MOS score for a stream, on the delay the capture supports.
///
/// Delegates to [`quality::MosDelay::score`] for a single MOS implementation.
/// `delay` is not optional and not defaulted: this number decides which
/// streams `?mos_below=` returns, and while it was scored on the assumed
/// 100 ms path it disagreed with the `mos` field in the very rows it
/// selected — one endpoint, two numbers.
fn approximate_mos(stream: &crate::rtp::stream::RtpStream, delay: quality::MosDelay<'_>) -> f64 {
    delay.score(stream)
}

/// Compute the p-th percentile of a sorted slice by nearest rank (no
/// interpolation).
///
/// Delegates to `group_metrics::percentile_nearest_rank` so this door (used by
/// `/v1/stats`) quotes the same percentile as `/v1/dialogs/rates` and MCP
/// `group_dialogs` for the same sample. It used to round an index over `n - 1`,
/// which disagreed with the ceil-based nearest rank the other doors use.
///
/// Returns `None` if the slice is empty.
fn percentile(sorted: &[i64], p: u8) -> Option<i64> {
    crate::sip::group_metrics::percentile_nearest_rank(sorted, f64::from(p))
}

// ── OpenAPI document ────────────────────────────────────────────────

/// The response and request bodies the OpenAPI document names.
///
/// # Why these types exist beside the handlers rather than inside them
///
/// Most handlers build their body with `json!`, and several of them delegate
/// the whole body to a serializer that lives in another module
/// (`output::json`, `output::vcon`, `crate::analysis`). A schema derived from
/// the Rust type would therefore have to reach across three modules and force
/// a `ToSchema` derive onto types that have nothing to do with HTTP.
///
/// So the schema is declared here, next to the route that serves it, and
/// `tests/openapi_contract_test.rs` boots the REAL server against a real
/// capture and checks every documented response against the body that comes
/// back. A schema that drifts from the handler fails there — which is the only
/// check worth having, because a schema nobody compares to a response is
/// prose with a `.json` extension.
///
/// Two components are NOT declared here. `CallReport` and `RtpStream` already
/// have canonical JSON Schemas in `tests/schemas/`; the generator splices those
/// files in, so each has one definition and not two. The empty marker types
/// below reserve the component name and the `$ref` that points at it, and
/// `every_documented_response_matches_what_the_server_sends` is what proves the
/// spliced schema still describes the live body. (`call_report.schema.json` is
/// checked a second way, by `tests/json_schema_test.rs` against
/// `--call-report --json`. `stream.schema.json` was not checked against live
/// output by anything until that test.)
///
/// `DialogSummary` is declared here AND has a schema file, because the two are
/// read by different tools and neither can be dropped. They are cross-checked
/// instead: `openapi_dialog_summary_agrees_with_the_shared_schema` fails if
/// either grows a property the other does not have.
pub mod schema {
    use utoipa::ToSchema;

    /// An RFC 9457 `application/problem+json` body: what every 4xx and 5xx
    /// carries.
    ///
    /// Serialized by [`super::Problem`]'s `IntoResponse`, so this is the wire
    /// type itself rather than a description of one.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    #[schema(as = Problem)]
    pub struct ProblemJson {
        /// URI naming the problem KIND. The field a client branches on.
        #[serde(rename = "type")]
        #[schema(rename = "type", example = "https://sipnab.com/problems/not-found")]
        pub kind: String,
        /// Short, human-readable summary of that kind.
        #[schema(example = "Not Found")]
        pub title: String,
        /// The HTTP status, repeated so the body survives being logged apart
        /// from its response.
        #[schema(example = 404)]
        pub status: u16,
        /// What went wrong THIS time. Absent when the kind says it all.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
    }

    /// What this build can do and what the operator turned on: the machine
    /// contract a client reads before it asks, so a refusal it could have
    /// predicted does not read as a dead end. The build fields are the same the
    /// MCP `server_capabilities` tool returns — one canonical `compiled_features`
    /// list — paired with the REST server's own runtime opt-ins.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct Capabilities {
        /// Version of this response's shape.
        #[schema(example = 1)]
        pub schema_version: u32,
        /// The crate version this binary was built from.
        pub version: String,
        /// Compiled-in feature names, sorted. The canonical `compiled_features`
        /// list, shared with `--version` and the MCP tool so no two surfaces
        /// claim different builds of the same binary.
        pub features: Vec<String>,
        /// True when this build can decrypt TLS.
        pub can_decrypt: bool,
        /// True when this build can receive HEP.
        pub can_hep: bool,
        /// True when this build can load WASM plugins.
        pub can_plugins: bool,
        /// The REST server's runtime opt-ins.
        pub runtime: CapabilitiesRuntime,
        /// The libpcap this process runs and the alternate capture backends
        /// its banner names — the report `--version` prints.
        pub libpcap: Libpcap,
    }

    /// The libpcap this server runs, as `pcap_lib_version()` reports it. The
    /// same fields the MCP `server_capabilities` tool returns, from the one
    /// `capture::libpcap::running` report.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct Libpcap {
        /// `pcap_lib_version()` verbatim.
        #[schema(example = "libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap)")]
        pub banner: String,
        /// The version after `libpcap version`, or null when the banner has
        /// none.
        #[schema(example = "1.10.6")]
        pub version: Option<String>,
        /// Alternate capture backends the banner names (`netmap`, `dpdk`,
        /// `dag`, `snf`). Empty means the banner names none, which does not
        /// prove the library has none: libpcap names DPDK only in a DPDK-only
        /// build.
        pub named_backends: Vec<String>,
    }

    impl From<&crate::capture::libpcap::LibpcapReport> for Libpcap {
        fn from(r: &crate::capture::libpcap::LibpcapReport) -> Self {
            Self {
                banner: r.banner.clone(),
                version: r.version.clone(),
                named_backends: r.named_backends.iter().map(|b| (*b).to_string()).collect(),
            }
        }
    }

    /// The REST server's startup opt-ins, each off by default, so a client can
    /// tell a capability this build lacks from one this run did not turn on.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct CapabilitiesRuntime {
        /// Whether this run may transmit a relay query — `--api-allow-relay-query`
        /// on a live source. Off means the `/v1/relay/...` routes answer
        /// `not_configured` or `not_permitted` rather than reaching the relay.
        pub api_allow_relay_query: bool,
        /// Whether `GET /v1/vcon/fetch/{uuid}` can read the operator's vCon
        /// store: `--api-allow-vcon-fetch` with a `[vcon_fetch] url`. Off
        /// means that route answers 503 naming what is missing.
        pub api_allow_vcon_fetch: bool,
    }

    /// The correlation answer, built by
    /// [`crate::output::query::correlated::correlated`] for this route and
    /// `--correlate` alike.
    pub use crate::output::query::correlated::{Correlated, CorrelatedLeg};

    /// The call tree's answer, built by
    /// [`crate::output::query::tree::call_tree`] for this route and
    /// `--call-tree` alike.
    pub use crate::output::query::tree::{CallTree, CallTreeLeg};

    /// The group-by count's answer, built by
    /// [`crate::output::query::aggregate::aggregate`] for this route and
    /// `--count-by` alike.
    pub use crate::output::query::aggregate::{Aggregate, AggregateBucket};

    /// One RFC-conformance finding: the rule, its severity and basis, the RFC
    /// section it reads from, and what the message held against what the section
    /// calls for. The same fields the MCP `lint_dialog` tool reports.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct LintFinding {
        /// The rule that fired.
        pub rule_id: String,
        /// How loudly to report it: `error`, `warning` or `info`.
        pub severity: String,
        /// What kind of claim the rule makes: `must`, `should`, `interop` or
        /// `observation`. A `must` violation and an interop wart are not the
        /// same finding, and the word keeps them apart.
        pub basis: String,
        /// RFC number the rule reads from.
        pub rfc: u32,
        /// Section within that RFC.
        pub section: String,
        /// Index into the dialog's messages of the message the finding is drawn
        /// from.
        pub message_index: usize,
        /// What the capture actually holds.
        pub observed: String,
        /// What the cited section calls for.
        pub expected: String,
        /// Why the difference matters, in the terms an operator acts on.
        pub explanation: String,
    }

    /// The RFC-conformance findings for one dialog.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct Lint {
        /// Version of this response's shape.
        #[schema(example = 1)]
        pub schema_version: u32,
        /// The Call-ID the findings are for.
        pub call_id: String,
        /// How many findings the dialog tripped.
        pub finding_count: usize,
        /// The findings, in the linter's own order.
        pub findings: Vec<LintFinding>,
        /// WHICH capture this answer came from, and which revision of its
        /// stores, stamped under the locks the answer was built with. A
        /// different `instance` from an earlier answer means a different
        /// capture. The same identity the MCP tool answering this question
        /// carries. `null` when nobody told this server what it is attached to.
        #[schema(value_type = Option<CaptureIdentity>)]
        pub capture_identity: Option<crate::provenance::CaptureEtag>,
    }

    /// The vCon validation answer, built by
    /// [`crate::output::query::vcon_validate::validate_bytes`] for this route
    /// and `--vcon-validate` alike.
    pub use crate::output::query::vcon_validate::{VconFinding, VconValidation};

    /// The call-volume histogram's answer, built by
    /// [`crate::output::query::timeline::timeline`] for this route and
    /// `--timeline` alike.
    pub use crate::output::query::timeline::{Timeline, TimelineBucket};

    /// The comparison's answer, built by
    /// [`crate::output::query::compare::comparison`] for this route and
    /// `--compare-dialogs` alike.
    pub use crate::output::query::compare::{Comparison, ComparisonSide};

    /// A page of dialogs updated since a cursor, for change-tracking pollers.
    /// Doc-only, like [`DialogList`]: the route answers with the same untyped
    /// summaries `/v1/dialogs` builds, so this mirrors the shape for the
    /// contract test rather than being serialized directly.
    #[derive(Debug, Clone, ToSchema)]
    pub struct TailPage {
        /// Version of this response's shape.
        #[schema(example = 1)]
        pub schema_version: u32,
        /// The dialogs updated strictly after the request cursor, oldest update
        /// first, ties broken by Call-ID.
        pub dialogs: Vec<DialogSummary>,
        /// Opaque cursor (`<RFC 3339>|<Call-ID>` of the last row) to pass back
        /// as `since` to resume. Null when no dialogs matched.
        pub next_cursor: Option<String>,
        /// Rows in `dialogs`.
        pub returned: usize,
        /// WHICH capture this answer came from, and which revision of its
        /// stores, stamped under the locks the answer was built with. A
        /// different `instance` from an earlier answer means a different
        /// capture. The same identity the MCP tool answering this question
        /// carries. `null` when nobody told this server what it is attached to.
        pub capture_identity: Option<CaptureIdentity>,
    }

    /// The carrier-metrics answer, built by
    /// [`crate::output::query::rates::rates`] for this route and `--rates-by`
    /// alike.
    pub use crate::output::query::rates::{RateGroup, RatePopulation, Rates};

    /// The talker ranking's answer, built by
    /// [`crate::output::query::talkers::talkers`] for this route and
    /// `--talkers` alike.
    pub use crate::output::query::talkers::{Talker, Talkers};

    /// A `User-Agent` or `Server` banner an endpoint sent, and how often.
    #[derive(Debug, Clone, ToSchema)]
    pub struct EndpointBannerRow {
        /// The header that carried it — `User-Agent` on a request, `Server` on
        /// a response.
        pub header: String,
        /// The banner text, as the sender wrote it (raw, unfenced).
        pub value: String,
        /// Messages carrying it.
        pub count: usize,
    }

    /// INVITE outcomes for an endpoint.
    #[derive(Debug, Clone, ToSchema)]
    pub struct EndpointCalls {
        /// INVITE dialogs involving the endpoint.
        pub invites: usize,
        /// Of those, how many reached a final INVITE response.
        pub with_final_status: usize,
        /// Of those, how many ended 4xx, 5xx or 6xx.
        pub failed: usize,
        /// `failed` over `with_final_status`, as a percent. Null when nothing
        /// has reached a final status.
        pub failure_rate_pct: Option<f64>,
        /// Count per final INVITE status code.
        pub by_final_status: std::collections::BTreeMap<String, usize>,
    }

    /// REGISTER activity for an endpoint.
    #[derive(Debug, Clone, ToSchema)]
    pub struct EndpointReg {
        /// False when the endpoint sent no REGISTER at all.
        pub applicable: bool,
        /// Dialogs carrying a REGISTER request.
        pub dialogs: usize,
        /// Of those, how many drew a 2xx.
        pub succeeded: usize,
        /// Of those, how many the diagnosis calls a registration failure.
        pub failed: usize,
        /// Of those, how many are looping on authentication.
        pub auth_loops: usize,
        /// Call-IDs of the REGISTER dialogs that failed or looped.
        pub problem_call_ids: Vec<String>,
    }

    /// RTP an endpoint sent or received. Codecs are raw.
    #[derive(Debug, Clone, ToSchema)]
    pub struct EndpointStreamsView {
        /// Streams attributed to the endpoint.
        pub count: usize,
        /// Of those, how many are not linked to any dialog.
        pub orphaned: usize,
        /// Total RTP packets across them.
        pub packets: u64,
        /// Total packets the sequence gaps say were lost.
        pub lost_packets: u64,
        /// Worst interarrival jitter seen on any of them, milliseconds.
        pub max_jitter_ms: Option<f64>,
        /// Codecs observed, sorted, unfenced.
        pub codecs: Vec<String>,
    }

    /// Everything one endpoint did, selected by ip or user. The same facets the
    /// MCP `describe_endpoint` tool reports, minus its security findings — those
    /// are the separate security-findings capability, not this route.
    #[derive(Debug, Clone, ToSchema)]
    pub struct EndpointDescription {
        /// Version of this response's shape.
        #[schema(example = 1)]
        pub schema_version: u32,
        /// Which selector was used — `ip` or `user`.
        pub endpoint_kind: String,
        /// The selector's value, echoed verbatim.
        pub endpoint: String,
        /// Dialogs the endpoint took part in.
        pub dialogs: usize,
        /// Dialog count per method.
        pub by_method: std::collections::BTreeMap<String, usize>,
        /// Dialog count per state.
        pub by_state: std::collections::BTreeMap<String, usize>,
        /// Messages the endpoint SENT (zero for a user lookup).
        pub messages_sent: usize,
        /// Messages addressed TO the endpoint (zero for a user lookup).
        pub messages_received: usize,
        /// Call outcomes.
        pub calls: EndpointCalls,
        /// Registration state.
        pub registration: EndpointReg,
        /// Banners the endpoint sent, most frequent first, raw.
        pub user_agents: Vec<EndpointBannerRow>,
        /// The signaling stack fingerprint, read off request syntax.
        #[schema(value_type = Object)]
        pub stack: serde_json::Value,
        /// Whether a private `Contact` this endpoint registered was rewritten.
        /// Null when the endpoint sent no REGISTER.
        #[schema(value_type = Option<Object>)]
        pub contact_rewrite: Option<serde_json::Value>,
        /// Media attributed to the endpoint.
        pub streams: EndpointStreamsView,
        /// The most recent dialogs, newest first, bounded by `limit`.
        pub recent_dialogs: Vec<DialogSummary>,
        /// True when `dialogs` exceeds what `recent_dialogs` carries.
        pub truncated: bool,
        /// WHICH capture this answer came from, and which revision of its
        /// stores, stamped under the locks the answer was built with. A
        /// different `instance` from an earlier answer means a different
        /// capture. The same identity the MCP tool answering this question
        /// carries. `null` when nobody told this server what it is attached to.
        pub capture_identity: Option<CaptureIdentity>,
    }

    /// One security finding an armed detector recorded. The `detail` is raw.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct SecurityFinding {
        /// The rule that fired — `scanner`, `fraud`, `digest` or `reg_flood`.
        pub rule_name: String,
        /// The source address the finding is about.
        pub src_ip: String,
        /// The detector's own detail line, raw (the MCP surface fences it).
        pub detail: String,
        /// RFC 3339 timestamp of when the finding fired.
        pub timestamp: String,
    }

    /// The armed detectors' recorded findings, with the armed-state distinction.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct SecurityFindings {
        /// Version of this response's shape.
        #[schema(example = 1)]
        pub schema_version: u32,
        /// This page of findings, newest first, raw.
        pub findings: Vec<SecurityFinding>,
        /// Rows in `findings`, so counting the array is never necessary.
        pub returned: usize,
        /// Findings matching the filter across the whole retained ring,
        /// independent of `limit`.
        pub total_matched: usize,
        /// True when matches remain after this page. Narrow with `since` or
        /// raise `limit`.
        pub truncated: bool,
        /// The detectors armed on this server, by the rule name each files
        /// under. Empty means nothing is armed.
        pub armed_kinds: Vec<String>,
        /// True when at least one detector is armed. An empty `findings` with
        /// this false means nothing was watching, NOT that traffic was clean.
        pub detection_armed: bool,
        /// Whether sipnab answers the scanners it detects. `off`: no scanner
        /// detection is armed. `detect_only`: `--kill-scanner-detect-only`
        /// is set, so scanners are detected and never answered.
        /// `not_answering`: scanners are detected and not answered, because
        /// the run reads a capture file, is the interactive TUI, or the
        /// scanner-kill worker could not start. `answering`: the scanner-kill
        /// worker is running and sends a SIP reply to each detected scanner.
        #[schema(example = "detect_only")]
        pub scanner_response: String,
        /// Present only when nothing is armed, saying so in words.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
        /// What an armed detector says it cannot establish from this capture,
        /// narrowed by `kinds`. Always present, empty when there is nothing to
        /// say. An empty `findings` beside an entry here means the detector
        /// could not tell, NOT that traffic was clean.
        pub observation_gaps: Vec<SecurityObservationGap>,
        /// WHICH capture this answer came from, and which revision of its
        /// stores, stamped under the locks the answer was built with. A
        /// different `instance` from an earlier answer means a different
        /// capture. The same identity the MCP tool answering this question
        /// carries. `null` when nobody told this server what it is attached to.
        #[schema(value_type = Option<CaptureIdentity>)]
        pub capture_identity: Option<crate::provenance::CaptureEtag>,
    }

    /// A standing statement that an armed detector cannot establish, from
    /// this capture, the evidence it decides on. Names no source.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct SecurityObservationGap {
        /// The detector — `reg_flood` today.
        pub rule_name: String,
        /// `no_answers`: requests seen and no final response to any captured.
        /// `unanswered`: some requests drew no final response before their
        /// transaction timeout.
        pub reason: String,
        /// Requests the statement is about.
        pub seen: u64,
        /// Of those, how many have no established outcome.
        pub unestablished: u64,
        /// One sentence for a human: what is missing and what to change.
        pub detail: String,
    }

    /// The capture comparison's answer, built by
    /// [`crate::output::query::capture_compare::view`] for this route and
    /// `--compare-captures` alike.
    pub use crate::output::query::capture_compare::{
        BucketDeltaView, CaptureComparisonView, CaptureSideView, DimensionDiffView,
    };

    /// Transaction timing, as carried by every dialog summary.
    #[derive(Debug, Clone, ToSchema)]
    pub struct TimingSummary {
        /// Post-dial delay: INVITE to first ringing response, milliseconds.
        pub pdd_ms: Option<i64>,
        /// INVITE to 200 OK, milliseconds.
        pub setup_ms: Option<i64>,
        /// Retransmitted requests and responses seen in this dialog.
        #[schema(minimum = 0)]
        pub retransmits: u32,
        /// Answer to BYE, milliseconds. Absent for unanswered or live calls.
        pub duration_ms: Option<i64>,
    }

    /// One row of `GET /v1/dialogs`.
    ///
    /// Marker only: the component is spliced from
    /// `tests/schemas/dialog.schema.json`, which
    /// `tests/openapi_contract_test.rs` also checks against this declaration,
    /// so the two cannot disagree about a property name.
    #[derive(Debug, Clone, ToSchema)]
    pub struct DialogSummary {
        /// Call-ID identifying the dialog.
        pub call_id: String,
        /// Current dialog state, e.g. `InCall`, `Completed`.
        pub state: String,
        /// SIP method that opened the dialog, canonical form.
        pub method: String,
        /// User part of the From URI.
        pub from_user: Option<String>,
        /// User part of the To URI.
        pub to_user: Option<String>,
        /// SIP messages in the dialog.
        #[schema(minimum = 0)]
        pub msg_count: usize,
        /// Final response code of the dialog's INVITE, or of the request that
        /// opened a dialog without one. Absent — never zero — while it has none.
        pub final_status_code: Option<u16>,
        /// The oldest message (`earliest_message_at`) to the newest one
        /// (`latest_message_at`), seconds. `0` for a single-message dialog.
        pub duration_sec: f64,
        /// RFC 3339 timestamp of the first message sipnab read for the
        /// dialog. On a set of capture files that overlap in time that is not
        /// always the oldest message; it never changes, so it is the key to
        /// page and sort on.
        #[schema(format = DateTime)]
        pub created_at: String,
        /// RFC 3339 timestamp of the message processed last. On a set of
        /// capture files that overlap in time that is not always the newest
        /// message; it changes on every message, so it is the field to watch
        /// for change.
        #[schema(format = DateTime)]
        pub updated_at: String,
        /// RFC 3339 timestamp of the newest message, whatever order the
        /// messages were read in. Never earlier than `created_at`.
        #[schema(format = DateTime)]
        pub latest_message_at: String,
        /// RFC 3339 timestamp of the oldest message, whatever order the
        /// messages were read in. Never later than `created_at`.
        #[schema(format = DateTime)]
        pub earliest_message_at: String,
        /// Transaction timing metrics.
        pub timing: TimingSummary,
        /// `<source>#<ordinal>` pointer to the frame this dialog opened in.
        pub frame: Option<String>,
        /// Which capture source delivered the opening message — `wire`, `hep`
        /// or `uprobe`.
        pub input_origin: Option<String>,
        /// The labels `--tag` gave this run's dialogs. Absent when none.
        pub tags: Option<Vec<String>>,
    }

    /// One row of `GET /v1/streams`.
    #[derive(Debug, Clone, ToSchema)]
    pub struct StreamSummary {
        /// SSRC as a `0x`-prefixed hex string.
        #[schema(example = "0x1a2b3c4d")]
        pub ssrc: String,
        /// Payload codec, when one was identified.
        pub codec: Option<String>,
        /// Source `address:port`.
        pub src: String,
        /// Destination `address:port`.
        pub dst: String,
        /// RTP packets counted on this stream.
        #[schema(minimum = 0)]
        pub packets: u64,
        /// Interarrival jitter, milliseconds.
        pub jitter_ms: f64,
        /// Loss as a percentage of expected packets.
        pub loss_pct: f64,
        /// No dialog claims this stream.
        pub orphaned: bool,
        /// Call-ID of the dialog that does claim it.
        pub associated_dialog: Option<String>,
        /// Estimated MOS. Read `mos_grounded` before comparing it.
        pub mos: f64,
        /// The E-model R-factor the MOS was converted from, same delay basis
        /// and same grounding caveat. An SLA is written in R, and R is the
        /// linear scale.
        pub r_factor: f64,
        /// Whether `mos` is a measurement or a placeholder standing in for a
        /// codec with no published impairment value. `?mos_below=` admits only
        /// grounded scores.
        pub mos_grounded: bool,
        /// What `mos` was computed from.
        pub mos_grounding: String,
        /// Caveat attached to this particular score.
        pub mos_note: Option<String>,
        /// `<source>#<ordinal>` pointer to the first frame of the stream.
        pub frame: Option<String>,
        /// Round-trip time, milliseconds, when one could be measured.
        pub round_trip_ms: Option<f64>,
        /// What the round trip was measured from.
        pub round_trip_source: Option<String>,
        /// Capture source that delivered the first packet.
        pub input_origin: Option<String>,
        /// Capture source that delivered the owning dialog.
        pub dialog_origin: Option<String>,
        /// WHO asserted the SDP media endpoint that named the dialog:
        /// `signaled` or `media-relay`.
        ///
        /// Missing from this document until 0.5.161 while the response
        /// carried it, because nothing compares this schema against the model
        /// it describes — see the backlog's DUP section.
        pub dialog_assertion: Option<String>,
        /// The single AMR or AMR-WB mode, kbit/s, that every readable frame of
        /// this stream was coded at. Absent when the sender switched mode, and
        /// absent when the payloads could not be read at all.
        pub amr_mode_kbps: Option<f64>,
        /// How many DISTINCT AMR speech modes the payloads carried. Absent,
        /// never zero, when none were read — so a present value always means
        /// sipnab read the wire.
        pub amr_modes_observed: Option<u32>,
    }

    /// One opening method and how many dialogs in the filtered set it opened.
    ///
    /// A list of pairs rather than an object: JSON object key order is not
    /// guaranteed, and the useful reading of this field is "what dominates",
    /// which only an ordered sequence can carry.
    #[derive(Debug, Clone, ToSchema)]
    pub struct MethodCount {
        /// The method that opened the dialogs — `INVITE`, `REGISTER`, and so
        /// on.
        #[schema(example = "OPTIONS")]
        pub method: String,
        /// How many dialogs in the filtered set it opened.
        #[schema(example = 98)]
        pub count: usize,
    }

    /// sipnab's own process, from `/proc/self`.
    ///
    /// Every field is optional: absent means "not readable on this platform",
    /// which is a different fact from zero and must not be rendered as one.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RuntimeProcess {
        /// Resident set size, bytes.
        pub rss_bytes: Option<u64>,
        /// Virtual size, bytes.
        pub virtual_bytes: Option<u64>,
        /// OS threads.
        pub threads: Option<u64>,
        /// Open file descriptors.
        pub open_fds: Option<u64>,
        /// CPU seconds, user plus system.
        pub cpu_seconds: Option<f64>,
    }

    /// The host's totals, or the cgroup's limits inside a container.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RuntimeHost {
        /// Total memory, bytes.
        pub memory_total_bytes: Option<u64>,
        /// Memory available without swapping, bytes.
        pub memory_available_bytes: Option<u64>,
        /// Logical CPUs.
        pub cpus: Option<u64>,
        /// Which denominator the figures came from: `host` or `cgroup`.
        ///
        /// Named rather than assumed. A percentage against the machine's total
        /// is wrong by a large factor inside a container with a small limit.
        #[schema(example = "host")]
        pub basis: String,
    }

    /// sipnab's share of the host, and whether that share is load-bearing.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RuntimeImpact {
        /// Resident set as a percentage of the host total.
        pub memory_pct: Option<f64>,
        /// Whether sipnab is a load-bearing consumer right now.
        pub significant: Option<bool>,
        /// Why, including the threshold and the basis.
        pub note: Option<String>,
    }

    /// What an interface reports about itself, as distinct from what sipnab's
    /// capture handle saw.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RuntimeInterface {
        /// The interface name.
        pub name: String,
        /// Link state.
        pub operstate: Option<String>,
        /// Negotiated speed, Mbit/s. Absent on a virtual interface.
        pub speed_mbps: Option<u64>,
        /// MTU.
        pub mtu: Option<u64>,
        /// Packets received by the interface.
        pub rx_packets: Option<u64>,
        /// Bytes received by the interface.
        pub rx_bytes: Option<u64>,
        /// Receive errors.
        pub rx_errors: Option<u64>,
        /// Packets the interface dropped.
        pub rx_dropped: Option<u64>,
        /// Packets missed because the NIC could not keep up.
        pub rx_missed_errors: Option<u64>,
    }

    /// A store's occupancy against the cap it evicts at.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RuntimeOccupancy {
        /// What the store holds now.
        pub used: u64,
        /// What it can hold.
        pub capacity: u64,
        /// `used` over `capacity`, absent when the cap is zero.
        pub pct: Option<f64>,
    }

    /// `GET /v1/runtime` — runtime statistics.
    #[derive(Debug, Clone, ToSchema)]
    pub struct Runtime {
        /// Wire-format version of this envelope.
        #[schema(example = 1)]
        pub schema_version: u32,
        /// sipnab's own process.
        pub process: RuntimeProcess,
        /// The host, or the cgroup when sipnab runs inside one.
        pub host: RuntimeHost,
        /// sipnab's share of it.
        pub impact: RuntimeImpact,
        /// Per-capture-interface counters.
        pub interfaces: Vec<RuntimeInterface>,
        /// Dialog-store occupancy.
        pub dialogs: RuntimeOccupancy,
        /// Stream-store occupancy.
        pub streams: RuntimeOccupancy,
        /// Capture-source table occupancy against `max_capture_sources`.
        pub capture_sources: RuntimeOccupancy,
        /// Packets whose new capture source the full table refused.
        pub capture_sources_refused_total: u64,
        /// Packets the capture path has seen.
        pub capture_packets_total: u64,
        /// Packets waiting in the capture queue. Absent when this run owns no
        /// capture meter — never zero, which would read as a clear queue.
        pub capture_queue_depth_packets: Option<u64>,
        /// Times the capture path blocked on a full queue. Absent for the
        /// reason above.
        pub capture_backpressure_blocks_total: Option<u64>,
        /// Seconds this process has been serving.
        pub uptime_seconds: u64,
        /// Rates across the sampled window. Present only when the caller sent
        /// `sample_seconds`.
        pub rates: Option<RuntimeRates>,
        /// The `--hep-send` exporter's deliveries and failures. Present only on
        /// a run that exports.
        pub hep_export: Option<RuntimeHepExport>,
        /// WHICH capture this answer came from, and which revision of its
        /// stores, stamped under the locks the answer was built with. A
        /// different `instance` from an earlier answer means a different
        /// capture. The same identity the MCP tool answering this question
        /// carries. `null` when nobody told this server what it is attached to.
        pub capture_identity: Option<CaptureIdentity>,
    }

    /// What a `--hep-send` exporter reports about its own deliveries.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RuntimeHepExport {
        /// The transport it speaks.
        #[schema(example = "tcp")]
        pub transport: String,
        /// Packets delivered as far as the transport can tell: written to the
        /// connection over TCP and TLS, handed to the kernel over UDP.
        pub packets_sent: u64,
        /// Failures by kind: `connect`, `tls_handshake` and `write`, every kind
        /// present, zeros included.
        pub failures: std::collections::BTreeMap<String, u64>,
        /// Times the collector became reachable again after an outage.
        pub reconnects: u64,
        /// Packets the capture handed to the exporter's queue: every one is
        /// sent, dropped, or still queued.
        pub queued: u64,
        /// Packets delivered after waiting out an outage in the queue.
        pub replayed: u64,
        /// Packets discarded undelivered, by reason: `queue_full`, `stopped`
        /// and `unsent_at_exit`, every reason present, zeros included.
        pub dropped: std::collections::BTreeMap<String, u64>,
        /// Packets queued now, neither sent nor dropped.
        pub queue_depth: u64,
        /// What `packets_sent` means on this transport, in words. Over UDP a
        /// collector that is down produces no failure at all.
        pub delivery: String,
    }

    /// Rates measured across a sampling window.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RuntimeRates {
        /// The window actually sampled, seconds — not the one requested.
        pub window_seconds: u64,
        /// Packets per second across the window.
        pub packets_per_second: f64,
        /// Dialogs opened per second across the window.
        pub calls_per_second: f64,
        /// Dialogs opened per second, split by the method that opened them,
        /// most-opened first. `[["OPTIONS", 2.8], ["INVITE", 0.6]]`.
        pub calls_per_second_by_method: Vec<(String, f64)>,
    }

    /// `GET /v1/dialogs` — one page of dialog summaries.
    #[derive(Debug, Clone, ToSchema)]
    pub struct DialogList {
        /// Wire-format version of this envelope.
        #[schema(example = 1)]
        pub schema_version: u32,
        /// Size of the FILTERED result set — the count the rows are drawn
        /// from, so paging by `total` terminates.
        pub total: usize,
        /// What `total` is made of, split by the method that opened each
        /// dialog and ordered dominant-first.
        ///
        /// Over the filtered set, not over this page: a breakdown of the page
        /// would describe the page. A dialog list is dominated by whatever the
        /// deployment does most, which in the field is usually the keepalive
        /// plane rather than the calls, and without this a client cannot tell
        /// that from the rows it was handed.
        pub by_method: Vec<MethodCount>,
        /// The `offset` this page was taken at.
        pub offset: usize,
        /// The `limit` actually applied, after clamping to `--api-max-rows`.
        pub limit: usize,
        /// The page.
        pub dialogs: Vec<DialogSummary>,
        /// WHICH capture this answer came from, and which revision of its
        /// stores, stamped under the locks the answer was built with. A
        /// different `instance` from an earlier answer means a different
        /// capture. The same identity the MCP tool answering this question
        /// carries. `null` when nobody told this server what it is attached to.
        pub capture_identity: Option<CaptureIdentity>,
    }

    /// `GET /v1/streams` — one page of stream summaries.
    #[derive(Debug, Clone, ToSchema)]
    pub struct StreamList {
        /// Wire-format version of this envelope.
        #[schema(example = 2)]
        pub schema_version: u32,
        /// Size of the FILTERED result set.
        pub total: usize,
        /// The `offset` this page was taken at.
        pub offset: usize,
        /// The `limit` actually applied.
        pub limit: usize,
        /// Streams a `mos_below` bound skipped for want of a grounded score.
        /// Always `0` when `mos_below` is absent, because nothing was bounded.
        pub ungrounded_excluded: usize,
        /// The page.
        pub streams: Vec<StreamSummary>,
        /// WHICH capture this answer came from, and which revision of its
        /// stores, stamped under the locks the answer was built with. A
        /// different `instance` from an earlier answer means a different
        /// capture. The same identity the MCP tool answering this question
        /// carries. `null` when nobody told this server what it is attached to.
        pub capture_identity: Option<CaptureIdentity>,
    }

    /// The body both doors of `/v1/persistence` answer with.
    #[derive(Debug, Clone, serde::Serialize, ToSchema)]
    pub struct PersistenceState {
        /// Whether content may reach disk on this run right now.
        pub enabled: bool,
        /// The ceiling the command line and config file set. A caller that
        /// asked to enable an unauthorized run reads `enabled: false,
        /// authorized: false` rather than a bare 200 it would take for
        /// success.
        pub authorized: bool,
    }

    /// Dialog counts, by state, from `GET /v1/stats`.
    #[derive(Debug, Clone, ToSchema)]
    pub struct StatsDialogs {
        /// Dialogs tracked.
        pub total: usize,
        /// Dialogs in an active state. Six states, two of them SUBSCRIBE
        /// dialogs carrying no media — not a count of calls.
        pub active: usize,
        /// Calls that are up: `InCall` only.
        pub in_call: usize,
        /// Dialogs that reached `Completed`.
        pub completed: usize,
        /// Dialogs that reached `Failed`.
        pub failed: usize,
        /// Dialogs that reached `Canceled`.
        pub canceled: usize,
    }

    /// Stream counts from `GET /v1/stats`.
    #[derive(Debug, Clone, ToSchema)]
    pub struct StatsStreams {
        /// Streams tracked.
        pub total: usize,
        /// Streams no dialog claims.
        pub orphaned: usize,
    }

    /// Post-dial-delay percentiles from `GET /v1/stats`.
    ///
    /// Every member is `null` when no dialog has a PDD — an absent
    /// measurement, not a zero one.
    #[derive(Debug, Clone, ToSchema)]
    pub struct StatsTiming {
        /// Median post-dial delay, milliseconds.
        pub pdd_p50_ms: Option<i64>,
        /// 95th-percentile post-dial delay, milliseconds.
        pub pdd_p95_ms: Option<i64>,
        /// 99th-percentile post-dial delay, milliseconds.
        pub pdd_p99_ms: Option<i64>,
    }

    /// How much of the wire every other count in `GET /v1/stats` is drawn
    /// from.
    ///
    /// Without it a total reads as a total when it may be a floor.
    #[derive(Debug, Clone, ToSchema)]
    pub struct StatsCaptureQuality {
        /// Packets the kernel dropped before sipnab saw them.
        pub kernel_dropped_packets: u64,
        /// Packets the interface dropped.
        pub interface_dropped_packets: u64,
        /// Captured packets a stop left behind or `-O` did not take.
        pub unwritten_packets: u64,
        /// Frames carrying a timestamp that could not be believed.
        pub invalid_timestamps: u64,
        /// Frames sipnab could not decode at all.
        pub undecodable_frames: u64,
        /// Frames truncated by the capture snap length.
        pub snapped_frames: u64,
        /// IP datagrams whose first fragment was captured and whose later
        /// fragments never arrived.
        pub incomplete_ip_datagrams: u64,
        /// TLS records that hold application data and that no key opened, so
        /// the SIP in them is in no dialog.
        pub undecrypted_tls_records: u64,
        /// NAT-keepalive requests that never drew a response.
        pub unanswered_nat_requests: u64,
        /// TURN allocations observed expiring.
        pub lapsed_turn_allocations: u64,
        /// Streams affected by a lapsed TURN allocation.
        pub lapsed_turn_allocation_streams: u64,
        /// ICE role conflicts observed.
        pub ice_role_conflicts: u64,
        /// Whether any of the above is non-zero.
        pub degraded: bool,
    }

    /// Which capture an answer came from, and which revision of its stores.
    ///
    /// Compare two of these to learn what changed: a different `instance`
    /// means a different capture, and every cursor, index and Call-ID from the
    /// earlier answer is meaningless; the same instance with a higher
    /// generation means the same capture grew.
    ///
    /// The SAME identity MCP's `capture_status` stamps its answers with, from
    /// the same object, so an agent and an HTTP client polling one process can
    /// tell they are describing one capture.
    #[derive(Debug, Clone, ToSchema)]
    pub struct CaptureIdentity {
        /// Which box saw this. Stable for the process; does not rotate with
        /// `instance`.
        pub node: String,
        /// Identifies the loaded capture. Opaque — compare it, never parse it.
        pub instance: String,
        /// Dialog-store mutations since it was created or cleared.
        pub dialog_generation: u64,
        /// Stream-store mutations since it was created or cleared.
        pub stream_generation: u64,
    }

    /// One of the busiest ports the port gate excluded.
    #[derive(Debug, Clone, ToSchema)]
    pub struct SkippedPort {
        /// The port.
        pub port: u16,
        /// SIP messages seen on it and set aside.
        pub messages: u64,
    }

    /// `GET /v1/relay/sessions` — the sessions snapshot, or a classification.
    ///
    /// `outcome` is always present: `ok` with every snapshot field, or one of
    /// the five ST-S4 classifications with `responsibility` and `detail` and no
    /// snapshot. The snapshot fields are those of
    /// [`crate::output::query::relay_sessions::RelaySessions`], which the CLI's
    /// `--relay-sessions --json` and the MCP `query_relay` tool serialize too.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RelaySessionsResponse {
        /// `ok`, or `not_configured` / `not_permitted` / `unreachable` /
        /// `refused` / `suspect`.
        pub outcome: String,
        /// Whose problem a non-`ok` outcome is.
        pub responsibility: Option<String>,
        /// What happened, on a non-`ok` outcome; on `ok`, absent unless the
        /// relay's `list` was not answered.
        pub detail: Option<String>,
        /// Which relay answered.
        pub relay: Option<String>,
        /// When the snapshot was taken, RFC 3339.
        pub obtained_at: Option<String>,
        /// Always `relay_reported`.
        pub tier: Option<String>,
        /// `ok` when the relay answered its `list`.
        pub reach: Option<String>,
        /// How many Call-IDs `list` returned.
        pub held: Option<u64>,
        /// The `limit` the `list` asked for.
        pub list_limit: Option<u32>,
        /// Whether `list` returned as many as asked for.
        pub truncated: Option<bool>,
        /// Whether this ask scanned the held calls.
        pub scan: Option<bool>,
        /// The most held calls a scan queries.
        pub cap: Option<u32>,
        /// Present when the cap asked for was above 1024 and was lowered to
        /// it: the number asked for and the ceiling.
        pub cap_clamped: Option<crate::relay::scan_cap::CapClamp>,
        /// The calls queried, each with its directions and sockets.
        pub calls: Option<Vec<crate::output::query::relay_sessions::SessionCall>>,
        /// The calls listed and not queried.
        pub not_queried: Option<Vec<crate::output::query::relay_sessions::NotQueried>>,
        /// The threshold `stalled` uses, in seconds.
        pub stall_seconds: Option<i64>,
        /// What every reader should know about these verdicts.
        pub notes: Option<Vec<String>>,
        /// Present on a `problems_only` or `verdict` ask: the verdicts kept
        /// and how many calls were left out.
        pub filter: Option<crate::output::query::relay_sessions::SessionsFilter>,
        /// This answer's id, to pass as `changed_since` on a later ask.
        pub snapshot_id: Option<String>,
        /// On a `changed_since` ask: what changed since that answer.
        pub changes: Option<crate::output::query::relay_changes::SessionChanges>,
    }

    /// `GET /v1/relay/...` — one envelope for every relay route (ST5): the four
    /// statistics routes and the two holdings routes.
    ///
    /// `outcome` is always present: `ok` for a clean answer, or one of the five
    /// ST-S4 classifications. Every other field is optional because the shape
    /// depends on which route answered and whether it was clean -- a client
    /// branches on `outcome` first. Deliberately permissive (the payload
    /// sub-objects are open) because one envelope carries several different clean
    /// shapes plus the classifications, and pinning each would be a schema per
    /// route where the discriminator already tells them apart.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RelayStatsResponse {
        /// `ok`, or `not_configured` / `not_permitted` / `unreachable` /
        /// `refused` / `suspect`.
        pub outcome: String,
        /// The Call-IDs the relay is holding (holdings list route).
        pub call_ids: Option<Vec<String>>,
        /// Whether the relay held more Call-IDs than it returned (holdings list).
        pub truncated: Option<bool>,
        /// Present when `max_calls` was above 1024 and the relay was asked
        /// for 1024 (holdings list): the number asked for and the ceiling.
        pub cap_clamped: Option<crate::relay::scan_cap::CapClamp>,
        /// The Call-ID asked about (holdings per-call route).
        pub call_id: Option<String>,
        /// The tags, ports and streams the relay holds for one call (per-call).
        pub tags: Option<serde_json::Value>,
        /// The relay and where it was asked, on any answer that reached it.
        pub relay: Option<String>,
        /// When the relay answered.
        pub obtained_at: Option<String>,
        /// `asked` on these routes (a poll is CLI-only and never appears here).
        pub origin: Option<String>,
        /// The relay's counters (C1/C2), each with its tier.
        pub statistics: Option<serde_json::Value>,
        /// Statistics the relay refused, with its own code, listed apart.
        pub refusals: Option<serde_json::Value>,
        /// How the name list was determined: `listed` or `probed` (C3).
        pub source: Option<String>,
        /// The names the relay knows (C3).
        pub names: Option<serde_json::Value>,
        /// The relay-vs-capture comparison (C4): both tiers, a verdict, a note.
        pub packets: Option<serde_json::Value>,
        /// Whose problem a non-`ok` outcome is: `invocation` / `relay_or_network`
        /// / `request` / `answer`.
        pub responsibility: Option<String>,
        /// A sentence explaining a non-`ok` outcome.
        pub detail: Option<String>,
    }

    /// `GET /v1/stats` — the aggregate view.
    #[derive(Debug, Clone, ToSchema)]
    pub struct Stats {
        /// Wire-format version of this envelope.
        #[schema(example = 2)]
        pub schema_version: u32,
        /// Dialog counts by state.
        pub dialogs: StatsDialogs,
        /// Stream counts.
        pub streams: StatsStreams,
        /// OpenSIPS `E_SIPNAB_TH_MAP` mapping events the HEP listener
        /// received: running totals by outcome, and the mappings held and
        /// pending now. All zero when none arrived.
        pub th_mappings: crate::sip::th_mapping::ThMappingCounts,
        /// The OpenSIPS topology-hiding legs held now, by status (`decoded`,
        /// `no_secret`, `undecodable`, `unmatched`, `mapped`, `conflict`),
        /// and `undecoded_with_peer`: undecoded legs whose caller leg WAS
        /// captured, which points at the secret or prefix. All zero when no
        /// hidden leg is held.
        pub th_callid: crate::sip::dialog_store::ThCallidSummary,
        /// What this capture DECLINED to do, beside what it lost. Always
        /// present and always complete: zero is a real answer, and a key that
        /// shows up only on a bad run is a key no client learns exists.
        pub caveats: serde_json::Value,
        /// WHICH capture these counts came from, and which revision of its
        /// stores. `null` when nobody told this server what it is attached to.
        pub capture_identity: Option<CaptureIdentity>,
        /// What the server is attached to. `unknown` is a real answer.
        pub source: String,
        /// Human name of the capture, when one is known.
        pub capture_name: Option<String>,
        /// Seconds since the capture started.
        pub uptime_sec: Option<u64>,
        /// Whether a file source has been read to the end.
        pub source_exhausted: bool,
        /// Path this capture is writing to, when it is writing.
        pub writing_to: Option<String>,
        /// True only for a LIVE capture with no output file: packets held in
        /// memory and nowhere else.
        pub unsaved: bool,
        /// SIP messages the port gate excluded before anything analyzed them.
        pub unanalysed_sip_messages: u64,
        /// The five busiest ports behind `unanalysed_sip_messages`. Widen
        /// `--portrange` to recover them.
        pub unanalysed_busiest_ports: Vec<SkippedPort>,
        /// SIP-over-WebSocket messages excluded by the WS port gate. Counted
        /// apart because widening `--portrange` recovers none of it;
        /// `--ws-portrange` does.
        pub unanalysed_websocket_messages: u64,
        /// The five busiest ports behind `unanalysed_websocket_messages`.
        pub unanalysed_websocket_ports: Vec<SkippedPort>,
        /// Post-dial-delay percentiles.
        pub timing: StatsTiming,
        /// How much of the wire the counts above are drawn from.
        pub capture_quality: StatsCaptureQuality,
    }

    /// `GET /v1/dialogs/{call_id}` — the full dialog.
    ///
    /// The projection `output::json::dialog_to_json` builds, which is a
    /// SUPERSET of [`DialogSummary`] and not the same shape: it carries the
    /// display names, the SDP timeline, the media diagnosis and the streams
    /// themselves. `tests/openapi_contract_test.rs` reads a real one off a
    /// running server and fails if a key here is missing from it, or one of
    /// its keys is missing from here.
    ///
    /// The nested objects are left open rather than enumerated. Their
    /// definitions live in `output::json`, and repeating them here would be
    /// the drift this document exists to remove; the live check is what holds
    /// the top level honest.
    #[derive(Debug, Clone, ToSchema)]
    pub struct Dialog {
        /// Wire-format version of this object.
        pub schema_version: u32,
        /// Call-ID identifying the dialog.
        pub call_id: String,
        /// User part of the From URI.
        pub from: Option<String>,
        /// User part of the To URI.
        pub to: Option<String>,
        /// Display name from the From header.
        pub from_display: Option<String>,
        /// Display name from the To header.
        pub to_display: Option<String>,
        /// Current dialog state.
        pub state: String,
        /// Final response code of the dialog's INVITE, or of the request that
        /// opened a dialog without one, once it reached one.
        pub final_status_code: Option<u16>,
        /// Reason phrase that came with `final_status_code`.
        pub final_status_reason: Option<String>,
        /// SIP method that opened the dialog.
        pub method: String,
        /// SIP messages in the dialog.
        pub msg_count: usize,
        /// First message to the newest one, seconds.
        pub duration_sec: f64,
        /// Labels the analysis attached to this dialog. Absent, not empty,
        /// when it attached none.
        pub tags: Option<Vec<String>>,
        /// Transaction timing, with the ring and teardown legs the summary
        /// omits.
        pub timing: serde_json::Value,
        /// Every SDP offer and answer, in order.
        pub sdp_timeline: Vec<serde_json::Value>,
        /// The media diagnosis: three booleans plus `hints`. There is no
        /// `summary` member.
        pub diagnosis: serde_json::Value,
        /// The signaling diagnosis, when one could be made.
        pub signaling_diagnosis: Option<serde_json::Value>,
        /// ICMP evidence bearing on the media, when any was seen.
        pub icmp_media: Option<serde_json::Value>,
        /// `<source>#<ordinal>` pointer to the frame this dialog opened in.
        pub frame: Option<String>,
        /// Capture source that delivered the opening message.
        pub input_origin: Option<String>,
        /// The RTP streams this dialog claims.
        pub streams: Vec<serde_json::Value>,
        /// WHICH capture this answer came from, and which revision of its
        /// stores, stamped under the locks the answer was built with. A
        /// different `instance` from an earlier answer means a different
        /// capture. The same identity the MCP tool answering this question
        /// carries. `null` when nobody told this server what it is attached to.
        pub capture_identity: Option<CaptureIdentity>,
    }

    /// `GET /v1/dialogs/{call_id}/report` — the per-call analysis report.
    ///
    /// Marker only: the component is spliced from
    /// `tests/schemas/call_report.schema.json`, the schema
    /// `tests/json_schema_test.rs` validates real `--call-report --json`
    /// output against.
    #[derive(Debug, Clone, ToSchema)]
    pub struct CallReport {}

    /// `GET /v1/streams/{id}` — the full RTP stream.
    ///
    /// Marker only: the component is spliced from
    /// `tests/schemas/stream.schema.json`.
    #[derive(Debug, Clone, ToSchema)]
    pub struct RtpStream {}

    /// `GET /v1/report` — the whole-capture analysis.
    ///
    /// Marker only: the component is spliced from
    /// `tests/schemas/capture_analysis.schema.json`, the schema
    /// `tests/json_schema_test.rs` validates real `--json-analyze` output
    /// against. The body is `crate::analysis::CaptureAnalysis` serialized
    /// directly, never re-parsed out of a rendered report:
    /// `print_analysis_report_as` looks like it has a JSON arm and does not,
    /// and asking it for JSON is how this endpoint once returned 500.
    ///
    /// The hand-written component this replaced typed `findings` as a list of
    /// `{}`, so the published contract described the denominators and nothing
    /// that was found.
    #[derive(Debug, Clone, ToSchema)]
    pub struct CaptureReport {}

    /// `GET /v1/dialogs/{call_id}/vcon` — one observed dialog as an unsigned
    /// OBSERVER vCon container (draft-ietf-vcon-vcon-core).
    ///
    /// The container is serialized as a JSON OBJECT, not as `Vcon::to_json`'s
    /// string — a client must not have to parse JSON out of JSON.
    ///
    /// `tests/schemas/vcon.schema.json` is the working group's
    /// draft-ietf-vcon-vcon-core-04 schema and is deliberately NOT reproduced
    /// here: it is theirs, and it is draft-07. This describes what sipnab
    /// sends.
    #[derive(Debug, Clone, ToSchema)]
    pub struct Vcon {
        /// Version of the vCon container format.
        pub vcon: String,
        /// UUIDv8 derived from the capture and the dialog, so one dialog
        /// exported through two doors carries one identity.
        pub uuid: String,
        /// RFC 3339 timestamp the container was built at.
        pub created_at: String,
        /// One-line subject for the conversation.
        pub subject: String,
        /// Present only on a container that redacts another.
        pub redacted: Option<serde_json::Value>,
        /// vCon extensions this container uses.
        pub extensions: Vec<String>,
        /// The parties, as the `From` and `To` headers said them — not
        /// identities anyone established.
        pub parties: Vec<serde_json::Value>,
        /// The dialog entries. Signaling only.
        pub dialog: Vec<serde_json::Value>,
        /// Attachments, including the completeness caveat.
        pub attachments: Vec<serde_json::Value>,
        /// The analysis bodies, carrying the same completeness caveat.
        pub analysis: Vec<serde_json::Value>,
    }
}

/// Adds the bearer scheme every route but `/health` requires.
///
/// A document that describes the routes and not the credential is a document a
/// reader cannot use: sipnab's API answers 401 to an unauthenticated request
/// on eleven of its twelve operations, and a reference that does not say so
/// sends every first-time caller into that 401.
struct BearerAuth;

impl utoipa::Modify for BearerAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "A self-describing signed `s2.` token \
                         (`--api-signing-key`), or the static `--api-key`. \
                         `/metrics` also accepts a token scoped to metrics \
                         alone, which reaches no other route.",
                    ))
                    .build(),
            ),
        );
    }
}

/// Adds the refusals any route can answer, whatever it does.
///
/// They come from the layers around the routes, so no route's own annotation
/// is the place to remember them. One a route already describes stays as the
/// route wrote it.
struct SharedRefusals;

impl SharedRefusals {
    /// Each status, and when it is sent.
    const ALL: [(StatusCode, &'static str); 3] = [
        (
            StatusCode::BAD_REQUEST,
            "A query parameter of the wrong type, or an archive password in the URL.",
        ),
        (
            StatusCode::FORBIDDEN,
            "The `Host` header names no host this server serves (`--api-allowed-host`).",
        ),
        (
            StatusCode::REQUEST_TIMEOUT,
            "The answer took longer than 30 seconds.",
        ),
    ];
}

impl utoipa::Modify for SharedRefusals {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::{ContentBuilder, Ref, ResponseBuilder};
        let operations = openapi.paths.paths.values_mut().flat_map(|item| {
            [
                item.get.as_mut(),
                item.post.as_mut(),
                item.put.as_mut(),
                item.delete.as_mut(),
            ]
            .into_iter()
            .flatten()
        });
        for operation in operations {
            for (status, when) in Self::ALL {
                operation
                    .responses
                    .responses
                    .entry(status.as_str().to_string())
                    .or_insert_with(|| {
                        ResponseBuilder::new()
                            .description(when)
                            .content(
                                "application/problem+json",
                                ContentBuilder::new()
                                    .schema(Some(Ref::from_schema_name("Problem")))
                                    .build(),
                            )
                            .build()
                            .into()
                    });
            }
        }
    }
}

/// The OpenAPI 3.1 document for sipnab's REST surface.
///
/// # Why `info.version` is not the crate version
///
/// It is `1`, the version in the `/v1` path prefix, and it moves when the wire
/// contract does. Binding it to `CARGO_PKG_VERSION` would put a second version
/// marker in the tree that has to move on every release — and this repository
/// enforces its version markers in ONE place on purpose. A patch release that
/// changes no endpoint must not invalidate a client's cached contract.
///
/// # What is missing from this type alone
///
/// Three of the components it names are declared as open objects here and
/// filled in by the generator from `tests/schemas/`. Call
/// [`openapi_json`] for the document as this crate can build it; the published
/// artifact at `website/static/openapi.json` is that document with the shared
/// schemas spliced in, and `tests/openapi_contract_test.rs` is what keeps the
/// two in step.
#[derive(utoipa::OpenApi)]
#[openapi(
    info(
        title = "sipnab REST API",
        version = "1",
        description = "Read-only HTTP access to the dialogs, RTP streams, \
                       analysis and Prometheus metrics of a running sipnab \
                       capture, plus four writes: closing the persistence \
                       gate, relaying an operator's ban or release to the \
                       toll-fraud prevention peer when one is installed, and \
                       reverting such an action.\n\n\
                       The server reads the same \
                       in-memory stores as the capture pipeline, in the same \
                       process. There is no database and no history: every \
                       answer describes the capture as it stands.",
        license(name = "MIT OR Apache-2.0"),
        contact(name = "sipnab", url = "https://sipnab.com")
    ),
    servers((url = "http://127.0.0.1:8080", description = "The default bind, which is loopback on purpose")),
    modifiers(&BearerAuth, &SharedRefusals),
    paths(
        health_check,
        list_dialogs,
        get_dialog,
        get_dialog_report,
        get_correlated,
        get_tree,
        get_aggregate,
        get_timeline,
        get_compare,
        get_dialogs_tail,
        get_rates,
        get_talkers,
        get_endpoints,
        get_security_findings,
        get_captures_compare,
        get_named_filters,
        get_filter_validation,
        get_dialog_audio,
        get_lint,
        get_persistence,
        set_persistence,
        get_tfps_status,
        get_tfps_banned,
        get_tfps_dropped,
        get_tfps_labels,
        post_tfps_ban,
        post_tfps_unban,
        post_actions_revert,
        list_streams,
        get_stream,
        get_capture_report,
        get_stats,
        get_relay_stats,
        get_relay_stat_names,
        get_relay_stats_polled,
        get_relay_stats_call,
        get_relay_compare,
        get_relay_holdings,
        get_relay_holdings_call,
        get_relay_sessions,
        get_runtime,
        get_capabilities,
        get_inventory,
        get_fleet_drill,
        get_metrics,
    ),
    components(schemas(
        schema::ProblemJson,
        crate::output::inventory::Inventory,
        crate::output::inventory::BuildInfo,
        crate::output::inventory::BinaryInfo,
        crate::output::inventory::SignatureInfo,
        crate::output::inventory::ConfigInfo,
        crate::output::inventory::PrivilegeInfo,
        crate::output::inventory::ProcessInfo,
        crate::output::inventory::InterfaceCounters,
        crate::output::inventory::Counters,
        crate::output::inventory::HepListenerInfo,
        crate::output::inventory::HepPeer,
        crate::output::inventory::HepRefusedPeer,
        crate::output::inventory::SecretFileStamp,
        schema::Capabilities,
        schema::CapabilitiesRuntime,
        schema::Libpcap,
        schema::CorrelatedLeg,
        schema::Correlated,
        schema::CallTreeLeg,
        schema::CallTree,
        schema::AggregateBucket,
        schema::Aggregate,
        schema::LintFinding,
        schema::Lint,
        schema::TimelineBucket,
        schema::Timeline,
        schema::ComparisonSide,
        schema::Comparison,
        schema::TailPage,
        schema::RatePopulation,
        schema::RateGroup,
        schema::Rates,
        schema::Talker,
        schema::Talkers,
        schema::EndpointBannerRow,
        schema::EndpointCalls,
        schema::EndpointReg,
        schema::EndpointStreamsView,
        schema::EndpointDescription,
        schema::SecurityFinding,
        schema::SecurityFindings,
        schema::SecurityObservationGap,
        schema::CaptureSideView,
        schema::BucketDeltaView,
        schema::DimensionDiffView,
        schema::CaptureComparisonView,
        crate::output::query::named_filters::NamedFilterList,
        crate::output::query::named_filters::NamedFilterRow,
        crate::output::query::named_filters::FilterValidation,
        schema::RelayStatsResponse,
        schema::RelaySessionsResponse,
        crate::output::relay_polled::PolledAnswer,
        crate::output::relay_polled::PolledEngine,
        crate::output::relay_polled::PolledOutcome,
        crate::output::relay_polled::PolledValue,
        crate::output::relay_polled::PolledRefusal,
        crate::output::relay_polled::LastPoll,
        schema::DialogList,
        schema::DialogSummary,
        schema::TimingSummary,
        schema::StreamList,
        schema::StreamSummary,
        schema::PersistenceState,
        PersistenceRequest,
        TfpsBanRequest,
        TfpsUnbanRequest,
        ActionsRevertRequest,
        crate::security::tfps::TfpsStatus,
        crate::security::tfps::TfpsBanned,
        crate::security::tfps::TfpsDropped,
        crate::security::tfps::TfpsLabel,
        crate::security::tfps::TfpsAction,
        crate::security::tfps::TfpsStatusAnswer,
        crate::security::tfps::TfpsListAnswer<crate::security::tfps::TfpsBanned>,
        crate::security::tfps::TfpsListAnswer<crate::security::tfps::TfpsDropped>,
        crate::security::tfps::TfpsListAnswer<crate::security::tfps::TfpsLabel>,
        crate::security::actions::ActionDone,
        crate::security::actions::RevertReport,
        crate::security::actions::RevertFailure,
        schema::Stats,
        schema::StatsDialogs,
        schema::StatsStreams,
        schema::StatsTiming,
        schema::StatsCaptureQuality,
        schema::SkippedPort,
        schema::CaptureIdentity,
        schema::Dialog,
        schema::CallReport,
        schema::RtpStream,
        schema::CaptureReport,
    )),
    tags(
        (name = "dialogs", description = "SIP dialogs the capture is tracking"),
        (name = "streams", description = "RTP streams the capture is tracking"),
        (name = "capture", description = "The capture as a whole"),
        (name = "filters", description = "The `[filters]` table this run started with, and filter expression validation"),
        (name = "operations", description = "Liveness, metrics, and the persistence gate"),
        (name = "tfps", description = "The toll-fraud prevention peer on this host, when one is installed: what it condemns, what it dropped, its verdict log, and an operator's ban or release relayed to it"),
        (name = "security", description = "sipnab's own armed detectors: the findings the scanner, fraud, digest and reg-flood rules recorded")
    )
)]
pub struct ApiDoc;

/// `doc` with `other`'s paths and components added.
#[cfg(any(feature = "vcon", feature = "hep"))]
fn merged(
    mut doc: utoipa::openapi::OpenApi,
    other: utoipa::openapi::OpenApi,
) -> utoipa::openapi::OpenApi {
    doc.merge(other);
    doc
}

/// The OpenAPI 3.1 document for the routes THIS BUILD serves, as JSON.
///
/// Feature-dependent by construction, and that is the point:
/// `/v1/dialogs/{call_id}/vcon` is registered by [`build_router`] only where
/// the exporter exists, and it appears here only under the same `cfg`. A
/// document that advertised a route the binary does not serve would be worse
/// than no document.
///
/// # Returns
///
/// The document, pretty-printed with a trailing newline so it survives a
/// text-mode diff.
///
/// # Panics
///
/// Never in practice: the value being serialized is built by `utoipa` out of
/// owned `String`s and numbers, which `serde_json` cannot fail on. The
/// `expect` is the honest way to say that — the alternative is a `Result` on
/// an infallible operation, which every caller would then have to pretend to
/// handle.
#[must_use]
pub fn openapi_json() -> String {
    use utoipa::OpenApi as _;

    // The vcon and hep routes are cfg-gated, so each is merged in as a new
    // value: no binding is mutable in a build that has neither.
    let doc = ApiDoc::openapi();
    #[cfg(feature = "vcon")]
    let doc = merged(doc, VconDoc::openapi());
    #[cfg(feature = "hep")]
    let doc = merged(doc, HepDoc::openapi());

    #[expect(
        clippy::expect_used,
        reason = "a utoipa::openapi::OpenApi is owned Strings, numbers and \
                  String-keyed maps, none of which serde_json can fail on. A \
                  Result here would be an error case every caller has to \
                  pretend to handle"
    )]
    let mut out = serde_json::to_string_pretty(&doc).expect("OpenApi serializes");
    out.push('\n');
    out
}

/// The `vcon` route's half of the document.
///
/// A separate derive rather than a `cfg` inside `ApiDoc`'s `paths(...)`: that
/// list is a macro argument and cannot be gated item by item. [`build_router`]
/// gates the route itself the same way and for the same reason — a document
/// advertising a route the binary does not serve is worse than no document.
#[cfg(feature = "vcon")]
#[derive(utoipa::OpenApi)]
#[openapi(
    modifiers(&SharedRefusals),
    paths(
        get_dialog_vcon,
        post_vcon_validate,
        post_vcon_analyze,
        get_vcon_spool,
        get_vcon_fetch,
        get_live_calls,
        get_live_call_events,
        get_call_audio
    ),
    tags(
        (name = "calls", description = "Calls in progress that a `[[vcon.rule]]` with `live_audio = true` matches, and their audio as it arrives")
    ),
    components(schemas(
        schema::Vcon,
        schema::VconValidation,
        schema::VconFinding,
        crate::output::vcon_analysis::VconAnalysis,
        crate::output::vcon_analysis::AnalyzedDialog,
        crate::app::vcon_fetch::InlineVcon,
        crate::output::vcon_analysis::LadderRow,
        crate::output::vcon_analysis::ContainerFinding,
        crate::app::vcon_spool::SpoolStatus,
        crate::app::vcon_spool::SpoolDirectory,
        crate::app::vcon_spool::SpoolFailure,
        crate::app::vcon_forward::FailureRecord,
        LiveCalls,
        LiveCall
    ))
)]
struct VconDoc;

/// The `hep` route's half of the document, gated for the reason
/// [`VconDoc`] is.
#[cfg(feature = "hep")]
#[derive(utoipa::OpenApi)]
#[openapi(
    modifiers(&SharedRefusals),
    paths(get_hep_senders, get_th_mappings),
    components(schemas(
        crate::output::query::th_mappings::ThMappings,
        crate::output::query::th_mappings::ThMappingRow,
        crate::sip::th_mapping::ThMappingState,
        crate::output::model::HepSendersReport,
        crate::output::model::HepSenderRow,
        crate::output::model::HepRefusedSourceRow
    ))
)]
struct HepDoc;

// ── Tests ───────────────────────────────────────────────────────────

/// Router-level tests: each spins up the axum router with `oneshot`
/// requests against in-memory stores, plus unit tests for the auth guard,
/// rate limiter, bind-address parsing, and summary helpers.
#[cfg(test)]
mod tests {
    use super::*;

    /// The audio socket announces a G.729.1 stream with what its audio is:
    /// the core layer decoded as G.729, at the bit rates of the frames
    /// decoded before the announcement. A G.711 stream says nothing more.
    #[cfg(all(feature = "vcon", feature = "g729"))]
    #[test]
    fn a_g7291_stream_is_announced_as_its_core_layer() -> Result<(), TestError> {
        crate::rtp::g729_tables::test_support::use_tables()?;
        let key = crate::rtp::stream::StreamKey {
            ssrc: 0x7291,
            src: "10.0.0.1:20000".parse()?,
            dst: "10.0.0.2:30000".parse()?,
            session: 0,
        };
        let hdr = crate::rtp::parser::RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 96,
            sequence: 0,
            timestamp: 0,
            ssrc: 0x7291,
            payload_offset: 12,
        };
        let at = chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("a time")?;
        let mut g7291 = crate::rtp::stream::RtpStream::new(key.clone(), &hdr, at);
        g7291.codec = Some("G7291".into());
        g7291.clock_rate = 16000;
        g7291.last_seen = at + chrono::Duration::milliseconds(40);
        let mut payload = vec![0xfb];
        payload.extend([0x5a; 80]);
        g7291.payload_buffer = vec![
            crate::rtp::stream::RetainedFrame::new(0, 0, payload.clone()),
            crate::rtp::stream::RetainedFrame::new(320, 1, payload),
        ]
        .into();
        let mut live = crate::rtp::live_audio::LiveStream::new(&g7291)?;
        assert_eq!(live.next(&g7291).pcm.len(), 2);
        let announced = stream_announcement(0, &g7291, &live);
        assert_eq!(
            (announced["codec"].as_str(), announced["rate"].as_u64()),
            (Some("G7291"), Some(8000))
        );
        let said = announced["decoded_as"].as_str().unwrap_or_default();
        assert!(
            said.contains("the G.729.1 core layer (8 kbit/s) decoded as G.729 at 8 kHz"),
            "{announced}"
        );
        assert!(said.contains("sent at 32 kbit/s"), "{announced}");

        let mut pcmu = crate::rtp::stream::RtpStream::new(key, &hdr, at);
        pcmu.codec = Some("PCMU".into());
        let live = crate::rtp::live_audio::LiveStream::new(&pcmu)?;
        assert!(
            stream_announcement(0, &pcmu, &live)
                .get("decoded_as")
                .is_none()
        );
        Ok(())
    }
    use crate::capture::parse::TransportProto;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// PV11: an error carries an RFC 9457 body, not a bare status code.
    ///
    /// The previous behavior returned a [`StatusCode`] and no body at all, so
    /// a client got a number and had to guess which of a handler's several
    /// 400s it had hit.
    #[tokio::test]
    async fn an_error_response_is_rfc_9457_problem_json() -> Result<(), TestError> {
        use axum::response::IntoResponse as _;
        use http_body_util::BodyExt as _;

        let response = Problem::detailed(
            StatusCode::BAD_REQUEST,
            "`since` is not an RFC 3339 instant",
        )
        .into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json"),
            "RFC 9457 §3: the media type is what tells a generic client this \
             body describes a problem rather than the resource it asked for"
        );

        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("body collects: {e:?}"))?
            .to_bytes();
        let body: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("valid JSON: {e:?}"))?;

        assert_eq!(
            body["type"], "https://sipnab.com/problems/bad-request",
            "`type` is the member a client branches on, and it must be \
             absolute: a relative URI resolves against the request, so two \
             deployments would give one problem two identities: {body}"
        );
        assert_eq!(body["title"], "Bad Request", "title names the KIND: {body}");
        assert_eq!(
            body["status"], 400,
            "the status is repeated in the body so it survives being logged \
             apart from its response: {body}"
        );
        assert_eq!(
            body["detail"], "`since` is not an RFC 3339 instant",
            "detail is about THIS occurrence: {body}"
        );
        assert!(
            body.get("instance").is_none(),
            "RFC 9457 makes `instance` optional and sipnab has no per-occurrence \
             URI to give; inventing one that resolves to nothing is worse than \
             omitting it: {body}"
        );
        Ok(())
    }

    /// A problem with no detail still carries the three required members.
    #[tokio::test]
    async fn a_problem_without_detail_omits_it_rather_than_sending_a_placeholder()
    -> Result<(), TestError> {
        use axum::response::IntoResponse as _;
        use http_body_util::BodyExt as _;

        let response = Problem::new(StatusCode::NOT_FOUND).into_response();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("body collects: {e:?}"))?
            .to_bytes();
        let body: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("valid JSON: {e:?}"))?;

        assert_eq!(body["type"], "https://sipnab.com/problems/not-found");
        assert_eq!(body["title"], "Not Found");
        assert_eq!(body["status"], 404);
        assert!(
            body.get("detail").is_none(),
            "an empty-string detail reads as `we have nothing to say about \
             this`, which is different from having nothing to add: {body}"
        );
        Ok(())
    }

    /// One kind of failure has ONE `type` URI across every handler.
    ///
    /// The slug comes from the status rather than from free text at each call
    /// site, because a client branching on `type` is the entire point and two
    /// handlers spelling one problem differently would defeat it.
    #[test]
    fn every_status_maps_to_a_stable_problem_slug() -> Result<(), TestError> {
        for (status, slug) in [
            (StatusCode::BAD_REQUEST, "bad-request"),
            (StatusCode::UNAUTHORIZED, "unauthorized"),
            (StatusCode::FORBIDDEN, "forbidden"),
            (StatusCode::NOT_FOUND, "not-found"),
            (StatusCode::CONFLICT, "conflict"),
            (StatusCode::UNPROCESSABLE_ENTITY, "unprocessable"),
            (StatusCode::TOO_MANY_REQUESTS, "rate-limited"),
            (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        ] {
            assert_eq!(
                Problem::new(status).slug(),
                slug,
                "{status} must map to one stable slug"
            );
            assert_eq!(
                Problem::detailed(status, "anything").slug(),
                slug,
                "detail describes an occurrence and must not change the KIND \
                 a client branches on"
            );
        }
        Ok(())
    }

    /// Build an `ApiState` with empty stores and no auth configured.
    /// Two dialogs sharing one RFC 7989 Session-ID, so `find_correlated` links
    /// them by the `session_id` strategy (an identifier match). `leg-0@test`
    /// and `leg-1@test`.
    fn populate_correlated_dialogs(state: &ApiState) -> Result<(), TestError> {
        let mut ds = state.dialog_store.write();
        let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("valid fixture timestamp")?;
        let localhost = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let session = "ab30317f1a784dc48ff97d6dd1a2b3c4";
        for i in 0..2 {
            let raw = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    &format!("From: <sip:user{i}@example.com>;tag=t{i}"),
                    "To: <sip:bob@example.com>",
                    &format!("Call-ID: leg-{i}@test"),
                    &format!("Session-ID: {session}"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            let msg = crate::sip::parser::parse_sip(
                &raw,
                ts,
                localhost,
                localhost,
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?;
            ds.process_message(msg);
        }
        Ok(())
    }

    /// `GET /v1/dialogs/{id}/correlated` names the other legs of a call and the
    /// strategy that matched each. Closes the find_correlated REST gap.
    #[tokio::test]
    async fn correlated_returns_the_linked_leg() -> Result<(), TestError> {
        let state = make_state();
        populate_correlated_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/leg-0%40test/correlated")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["source_call_id"], "leg-0@test");
        let legs = parsed["legs"].as_array().ok_or("legs array")?;
        assert_eq!(legs.len(), 1);
        assert_eq!(legs[0]["call_id"], "leg-1@test");
        assert_eq!(legs[0]["strategy"], "session_id");
        assert_eq!(legs[0]["identifier_match"], true);
        assert_eq!(parsed["total_matched"], 1);
        Ok(())
    }

    /// An unknown Call-ID is a 404, the same answer `GET /v1/dialogs/{id}`
    /// gives, rather than an empty-legs 200 that reads as "this call has no
    /// other legs" when the truth is "this call is not here".
    #[tokio::test]
    async fn correlated_unknown_call_id_is_404() -> Result<(), TestError> {
        let state = make_state();
        populate_correlated_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/nope%40nowhere/correlated")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    /// A known dialog with no correlated legs is an empty list, not a 404: the
    /// call exists, it simply stands alone. Built as the only dialog in the
    /// store, so nothing — not even the timing heuristic — can match it.
    #[tokio::test]
    async fn correlated_uncorrelated_dialog_is_empty() -> Result<(), TestError> {
        let state = make_state();
        {
            let mut ds = state.dialog_store.write();
            let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("valid fixture timestamp")?;
            let localhost = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
            let raw = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t0",
                    "To: <sip:bob@example.com>",
                    "Call-ID: lonely@test",
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            let msg = crate::sip::parser::parse_sip(
                &raw,
                ts,
                localhost,
                localhost,
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?;
            ds.process_message(msg);
        }
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/lonely%40test/correlated")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["legs"].as_array().ok_or("array")?.len(), 0);
        assert_eq!(parsed["total_matched"], 0);
        Ok(())
    }

    /// `GET /v1/dialogs/{id}/tree` walks the whole correlation tree, root first.
    /// Closes the get_call_tree REST gap.
    #[tokio::test]
    async fn tree_walks_from_the_root() -> Result<(), TestError> {
        let state = make_state();
        populate_correlated_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/leg-0%40test/tree")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["root_call_id"], "leg-0@test");
        assert_eq!(parsed["total_legs"], 2);
        assert_eq!(parsed["max_depth"], 1);
        // Both legs are joined by session_id, an identifier match, so no edge is
        // a guess.
        assert_eq!(parsed["heuristic_edges"], 0);
        let legs = parsed["legs"].as_array().ok_or("legs")?;
        assert_eq!(legs[0]["call_id"], "leg-0@test");
        assert_eq!(legs[0]["depth"], 0);
        assert_eq!(legs[1]["call_id"], "leg-1@test");
        assert_eq!(legs[1]["depth"], 1);
        assert_eq!(legs[1]["strategy"], "session_id");
        assert_eq!(legs[1]["identifier_match"], true);
        Ok(())
    }

    /// An unknown Call-ID is a 404, matching the sibling dialog routes.
    #[tokio::test]
    async fn tree_unknown_call_id_is_404() -> Result<(), TestError> {
        let state = make_state();
        populate_correlated_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/nope%40nowhere/tree")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    // ── aggregate (PAR3: aggregate_dialogs) ───────────────────────────

    /// `GET /v1/aggregate?by=from.user` counts each distinct user once. Closes
    /// the aggregate_dialogs REST gap.
    #[tokio::test]
    async fn aggregate_groups_by_from_user() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // from users user0/user1/user2
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/aggregate?by=from.user")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["group_by"], "from.user");
        assert_eq!(parsed["distinct_values"], 3);
        assert_eq!(parsed["total_matched"], 3);
        let buckets = parsed["buckets"].as_array().ok_or("buckets")?;
        assert_eq!(buckets.len(), 3);
        // Each user appears once; ties broken by value, so user0/1/2 in order.
        for (i, b) in buckets.iter().enumerate() {
            assert_eq!(b["value"], format!("user{i}"));
            assert_eq!(b["count"], 1);
        }
        Ok(())
    }

    /// Grouping by `state` puts all three seeded dialogs in one bucket.
    #[tokio::test]
    async fn aggregate_by_state_is_one_bucket() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/aggregate?by=state")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["distinct_values"], 1);
        assert_eq!(parsed["total_matched"], 3);
        assert_eq!(parsed["buckets"][0]["count"], 3);
        Ok(())
    }

    /// A dimension outside the groupable set is a 400 that lists the real ones.
    #[tokio::test]
    async fn aggregate_unknown_dimension_is_400() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/aggregate?by=bogus")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    /// A missing dimension is a 400: `by` is required.
    #[tokio::test]
    async fn aggregate_missing_dimension_is_400() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/aggregate")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── timeline (PAR3: timeline) ─────────────────────────────────────

    /// `GET /v1/timeline` buckets calls by time. The three seeded dialogs share
    /// one second, so they fall in one bucket. Closes the timeline REST gap.
    #[tokio::test]
    async fn timeline_buckets_the_calls() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // all open at 2024-06-15T12:00:00Z
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/timeline")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["bucket_seconds"], 60);
        assert_eq!(parsed["returned"], 1);
        let buckets = parsed["buckets"].as_array().ok_or("buckets")?;
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0]["dialogs"], 3);
        assert_eq!(buckets[0]["bucket_seconds"], 60);
        Ok(())
    }

    /// A call at the epoch beside the seeded ones of 2024 spans 28.6 million
    /// one-minute intervals. The route answers 422 naming a width that fits,
    /// rather than building and serializing every interval between them.
    #[tokio::test]
    async fn timeline_refuses_a_span_wider_than_the_bound() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        {
            let raw = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:early@example.com>;tag=t9",
                    "To: <sip:bob@example.com>",
                    "Call-ID: early@test",
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            let localhost = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
            let at = chrono::DateTime::from_timestamp(1, 0).ok_or("a valid instant")?;
            let msg = crate::sip::parser::parse_sip(
                &raw,
                at,
                localhost,
                localhost,
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?;
            state.dialog_store.write().process_message(msg);
        }
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/timeline")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_to_string(resp.into_body()).await?;
        assert!(body.contains("at most 100000"), "{body}");
        assert!(body.contains("s or more fits"), "{body}");
        Ok(())
    }

    /// The requested bucket width is honored and echoed on the answer.
    #[tokio::test]
    async fn timeline_honors_the_requested_width() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/timeline?bucket_seconds=3600")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["bucket_seconds"], 3600);
        assert_eq!(parsed["buckets"][0]["dialogs"], 3);
        Ok(())
    }

    /// A zero bucket width is a 400, not an answer: it describes no interval.
    #[tokio::test]
    async fn timeline_zero_width_is_400() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/timeline?bucket_seconds=0")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── compare (PAR3: compare_dialogs) ───────────────────────────────

    /// Seed one answered call (`answered@test`, INVITE→200) and one busy call
    /// (`busy@test`, INVITE→486), so a comparison has both a difference (state
    /// and outcome code) and a match (one INVITE each, two messages each).
    fn seed_compare_pair(state: &ApiState) -> Result<(), TestError> {
        let mut ds = state.dialog_store.write();
        let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("valid fixture timestamp")?;
        let localhost = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let mut feed = |start: &str, call_id: &str, to_tag: bool| -> Result<(), TestError> {
            let to = if to_tag {
                "To: <sip:bob@example.com>;tag=t2"
            } else {
                "To: <sip:bob@example.com>"
            };
            let raw = build_sip(
                start,
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    to,
                    &format!("Call-ID: {call_id}"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            let msg = crate::sip::parser::parse_sip(
                &raw,
                ts,
                localhost,
                localhost,
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?;
            ds.process_message(msg);
            Ok(())
        };
        feed("INVITE sip:bob@example.com SIP/2.0", "answered@test", false)?;
        feed("SIP/2.0 200 OK", "answered@test", true)?;
        feed("INVITE sip:bob@example.com SIP/2.0", "busy@test", false)?;
        feed("SIP/2.0 486 Busy Here", "busy@test", true)?;
        Ok(())
    }

    /// `GET /v1/dialogs/compare` names the fields that differ and stays silent
    /// on the ones that match. Closes the compare_dialogs REST gap.
    #[tokio::test]
    async fn compare_names_the_fields_that_differ() -> Result<(), TestError> {
        let state = make_state();
        seed_compare_pair(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request(
                "/v1/dialogs/compare?a=answered@test&b=busy@test",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["a"]["state"], "InCall");
        assert_eq!(parsed["a"]["final_status_code"], 200);
        assert_eq!(parsed["b"]["state"], "Failed");
        assert_eq!(parsed["b"]["final_status_code"], 486);
        // State and outcome moved; method set and message count did not.
        assert_eq!(
            parsed["differences"],
            serde_json::json!(["state", "final_status_code"])
        );
        Ok(())
    }

    /// A Call-ID with no dialog is a 404 that names which of the two is missing.
    #[tokio::test]
    async fn compare_unknown_call_id_is_404() -> Result<(), TestError> {
        let state = make_state();
        seed_compare_pair(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request(
                "/v1/dialogs/compare?a=answered@test&b=ghost@test",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    /// A comparison with no second call is a 400: the route needs two Call-IDs,
    /// and a request naming one is a mistake, not an empty answer.
    #[tokio::test]
    async fn compare_missing_b_is_400() -> Result<(), TestError> {
        let state = make_state();
        seed_compare_pair(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/compare?a=answered@test")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── tail (PAR3: tail_dialogs) ─────────────────────────────────────

    /// Without a cursor, every dialog comes back and a `next_cursor` names the
    /// last row — and that cursor is URL-safe (Zulu, no `+`), because a client
    /// passes it straight back in the `since` query. Closes the tail REST gap.
    #[tokio::test]
    async fn tail_without_a_cursor_returns_every_dialog_and_a_url_safe_cursor()
    -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // call-0/1/2@test, all at 2024-06-15T12:00:00Z
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/tail")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["returned"], 3);
        assert_eq!(parsed["dialogs"].as_array().ok_or("dialogs")?.len(), 3);
        let cursor = parsed["next_cursor"].as_str().ok_or("a cursor")?;
        assert!(
            !cursor.contains('+'),
            "the cursor rides back in a URL query, where `+` becomes a space: {cursor}"
        );
        Ok(())
    }

    /// GET `uri` against `state`'s router, as JSON.
    async fn tail_get(state: &ApiState, uri: &str) -> Result<(StatusCode, Value), TestError> {
        let resp = build_router(state.clone())
            .oneshot(test_request(uri)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let status = resp.status();
        let body = body_to_string(resp.into_body()).await?;
        Ok((status, serde_json::from_str(&body)?))
    }

    /// 3c TAIL-CURSOR-READ-ORDER: a message stamped older than the newest
    /// one, read after the poller took its cursor, still brings the dialog
    /// back on `GET /v1/dialogs/tail?since=`.
    #[tokio::test]
    async fn tail_returns_a_dialog_whose_new_message_is_older_than_the_cursor()
    -> Result<(), TestError> {
        let state = make_state();
        let mut messages =
            crate::test_utils::out_of_order_messages("ooo@example.com", [192, 0, 2, 1].into())?;
        let last = messages.pop().ok_or("five messages")?;
        for m in messages {
            state.dialog_store.write().process_message(m);
        }
        let (_, first) = tail_get(&state, "/v1/dialogs/tail").await?;
        let cursor = first["next_cursor"].as_str().ok_or("a cursor")?.to_string();
        state.dialog_store.write().process_message(last);
        let (status, again) = tail_get(&state, &format!("/v1/dialogs/tail?since={cursor}")).await?;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(
            again["dialogs"][0]["call_id"], "ooo@example.com",
            "the 200 OK stamped +0.905 s, older than the BYE the cursor saw, is a change: {again}"
        );
        Ok(())
    }

    /// A cursor of a version this sipnab does not read is a 400 that names
    /// the version.
    #[tokio::test]
    async fn tail_refuses_an_unknown_cursor_version() -> Result<(), TestError> {
        let state = make_state();
        let (status, v) = tail_get(&state, "/v1/dialogs/tail?since=v3:5").await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["detail"].as_str().is_some_and(|d| d.contains("version")),
            "the problem names the cursor version: {v}"
        );
        Ok(())
    }

    /// A version-2 cursor without a number is a 400.
    #[tokio::test]
    async fn tail_refuses_a_version_2_cursor_without_a_number() -> Result<(), TestError> {
        let state = make_state();
        let (status, v) = tail_get(&state, "/v1/dialogs/tail?since=v2:abc").await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "v2:abc is refused: {v}");
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("whole number")),
            "the problem says the number is missing: {v}"
        );
        Ok(())
    }

    /// The REST row carries `earliest_message_at`, the oldest message, and
    /// `duration_sec` runs from it.
    #[tokio::test]
    async fn a_rest_row_carries_the_oldest_message() -> Result<(), TestError> {
        let state = make_state();
        for m in crate::test_utils::late_start_messages("early@example.com")? {
            state.dialog_store.write().process_message(m);
        }
        let (_, v) = tail_get(&state, "/v1/dialogs").await?;
        let row = &v["dialogs"][0];
        assert_eq!(
            row["earliest_message_at"], "2023-11-14T22:13:19.500+00:00",
            "the INVITE copy read second, 0.5 s before the first message read: {row}"
        );
        assert_eq!(
            row["created_at"], "2023-11-14T22:13:20+00:00",
            "the first read: {row}"
        );
        assert_eq!(row["duration_sec"], 3.005, "19.5 s to 22.505 s: {row}");
        Ok(())
    }

    /// A cursor at the first row returns only what sorts strictly after it — the
    /// identity tie-break, since all three share an update instant.
    #[tokio::test]
    async fn tail_since_a_cursor_returns_only_later_rows() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        // `%7C` is the `|` separator, percent-encoded for the query.
        let resp = app
            .oneshot(test_request(
                "/v1/dialogs/tail?since=2024-06-15T12:00:00Z%7Ccall-0@test",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["returned"], 2, "call-1 and call-2, not call-0");
        Ok(())
    }

    /// Re-polling with the response's own `next_cursor` returns nothing new: the
    /// client has seen everything up to that position. Proves the cursor round-
    /// trips through the query unencoded-corrupted.
    #[tokio::test]
    async fn tail_re_poll_with_its_cursor_sees_nothing_new() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let first = app
            .clone()
            .oneshot(test_request("/v1/dialogs/tail")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(first.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        let cursor = parsed["next_cursor"].as_str().ok_or("a cursor")?;

        // Pass it back verbatim, percent-encoding only the `|` separator the
        // query grammar reserves — the client's job, and the Zulu timestamp
        // needs nothing more.
        let uri = format!("/v1/dialogs/tail?since={}", cursor.replace('|', "%7C"));
        let again = app
            .oneshot(test_request(&uri)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(again.status(), StatusCode::OK);
        let body = body_to_string(again.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(
            parsed["returned"], 0,
            "nothing updated after the last cursor"
        );
        Ok(())
    }

    /// A `since` whose timestamp half is not RFC 3339 is a 400, not a silent
    /// reset to the beginning that would loop a poller forever.
    #[tokio::test]
    async fn tail_bad_cursor_is_400() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/tail?since=not-a-timestamp")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── rates (PAR3: group_dialogs) ───────────────────────────────────

    /// Grouped by method, the answered call and the busy one land in one INVITE
    /// group: ASR is the one answer over two seizures (50%), and NER credits the
    /// busy (486 is a far-end decline) so all seizures were network-effective.
    /// Closes the group_dialogs REST gap.
    #[tokio::test]
    async fn rates_report_asr_and_ner_per_group() -> Result<(), TestError> {
        let state = make_state();
        seed_compare_pair(&state)?; // answered@test INVITE→200, busy@test INVITE→486
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/rates?by=method")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["group_by"], "method");
        let g = &parsed["groups"][0];
        assert_eq!(g["value"], "INVITE");
        assert_eq!(g["count"], 2);
        assert_eq!(g["metrics"]["asr"], 50.0);
        assert_eq!(g["metrics"]["ner"], 100.0);
        assert_eq!(g["population"]["seizures"], 2);
        Ok(())
    }

    /// A group whose INVITEs never reached a final response has no seizures, so
    /// ASR comes back null with the reason in `not_grounded` — not a zero that
    /// reads as a failing trunk.
    #[tokio::test]
    async fn rates_refuse_asr_over_a_group_with_no_seizures() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // three bare INVITEs, no final response
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/rates?by=method&metrics=asr")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        let g = &parsed["groups"][0];
        assert!(
            g["metrics"]["asr"].is_null(),
            "asr is refused, not zero: {g}"
        );
        assert!(
            g["not_grounded"]["asr"]
                .as_str()
                .is_some_and(|s| s.contains("final response")),
            "the refusal names the missing population: {g}"
        );
        Ok(())
    }

    /// A dimension outside the offered set is a 400 that names the set.
    #[tokio::test]
    async fn rates_unknown_dimension_is_400() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/rates?by=phase_of_moon")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    /// An unknown metric name is a 400, not a silently dropped column.
    #[tokio::test]
    async fn rates_unknown_metric_is_400() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request(
                "/v1/dialogs/rates?by=method&metrics=throughput",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── talkers (PAR3: top_talkers) ───────────────────────────────────

    /// Seed three INVITEs: two from 192.0.2.1 (banner `Phone/A`) and one from
    /// 192.0.2.2 (banner `Phone/B`), all dialing 1-555, so a ranking has a clear
    /// busiest talker and a tie-break below it.
    fn seed_talkers(state: &ApiState) -> Result<(), TestError> {
        let mut ds = state.dialog_store.write();
        let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("valid fixture timestamp")?;
        let dst = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let mut feed = |call_id: &str, src_last: u8, ua: &str| -> Result<(), TestError> {
            let raw = build_sip(
                "INVITE sip:15551234000@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:15551234000@example.com>",
                    &format!("Call-ID: {call_id}"),
                    "CSeq: 1 INVITE",
                    &format!("User-Agent: {ua}"),
                    "Content-Length: 0",
                ],
                b"",
            );
            let src = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, src_last));
            let msg =
                crate::sip::parser::parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                    .map_err(|e| format!("parse: {e:?}"))?;
            ds.process_message(msg);
            Ok(())
        };
        feed("tk1@test", 1, "Phone/A")?;
        feed("tk2@test", 1, "Phone/A")?;
        feed("tk3@test", 2, "Phone/B")?;
        Ok(())
    }

    /// By ip, the busiest sender ranks first with its share of matched dialogs,
    /// and `distinct_talkers` counts every sender. Closes the top_talkers gap.
    #[tokio::test]
    async fn talkers_by_ip_ranks_the_busiest_first() -> Result<(), TestError> {
        let state = make_state();
        seed_talkers(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/talkers?by=ip")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["by"], "ip");
        assert_eq!(parsed["distinct_talkers"], 2);
        assert_eq!(parsed["total_matched"], 3);
        assert_eq!(parsed["talkers"][0]["key"], "192.0.2.1");
        assert_eq!(parsed["talkers"][0]["dialogs"], 2);
        assert_eq!(parsed["talkers"][1]["key"], "192.0.2.2");
        assert_eq!(parsed["talkers"][1]["dialogs"], 1);
        // 2 of 3 matched dialogs.
        let share = parsed["talkers"][0]["share_pct"]
            .as_f64()
            .ok_or("a share")?;
        assert!((share - 200.0 / 3.0).abs() < 1e-9, "share was {share}");
        Ok(())
    }

    /// By ua, the key is the banner the sender wrote, returned RAW — REST hands
    /// a program the value it can key on, unlike the MCP surface which fences it.
    #[tokio::test]
    async fn talkers_by_ua_returns_the_raw_banner() -> Result<(), TestError> {
        let state = make_state();
        seed_talkers(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/talkers?by=ua")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["talkers"][0]["key"], "Phone/A");
        assert!(
            !body.contains('\u{2066}') && !body.contains("untrusted"),
            "REST returns the banner raw, unfenced: {body}"
        );
        Ok(())
    }

    /// A dimension outside `ip`/`ua`/`prefix` is a 400 that names the set.
    #[tokio::test]
    async fn talkers_unknown_dimension_is_400() -> Result<(), TestError> {
        let state = make_state();
        seed_talkers(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/talkers?by=pairs")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    /// A zero-width prefix is a 400: it puts every destination in one bucket, a
    /// ranking of one row that says nothing.
    #[tokio::test]
    async fn talkers_zero_width_prefix_is_400() -> Result<(), TestError> {
        let state = make_state();
        seed_talkers(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/talkers?by=prefix&prefix_digits=0")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── endpoints (PAR3: describe_endpoint) ───────────────────────────

    /// By ip, the report attributes what the address SENT: its two INVITE
    /// dialogs, its messages-sent, its INVITE count, and its banner returned
    /// RAW — REST hands a program the value it keys on, and the recent dialogs
    /// are rendered. Closes the describe_endpoint gap.
    #[tokio::test]
    async fn endpoints_by_ip_describes_the_sender() -> Result<(), TestError> {
        let state = make_state();
        seed_talkers(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/endpoints?ip=192.0.2.1")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["endpoint_kind"], "ip");
        assert_eq!(parsed["endpoint"], "192.0.2.1");
        assert_eq!(parsed["dialogs"], 2, "two INVITEs from .1");
        assert_eq!(parsed["messages_sent"], 2);
        assert_eq!(parsed["calls"]["invites"], 2);
        assert_eq!(parsed["user_agents"][0]["value"], "Phone/A");
        assert_eq!(parsed["user_agents"][0]["count"], 2);
        assert_eq!(
            parsed["recent_dialogs"].as_array().ok_or("an array")?.len(),
            2
        );
        assert!(
            !body.contains('\u{2066}') && !body.contains("untrusted"),
            "REST returns the banner raw, unfenced: {body}"
        );
        Ok(())
    }

    /// By user, the selector matches on the URI user part, not a socket: it
    /// finds the dialogs `alice` took part in but reports no messages sent, a
    /// count a user selector cannot honestly derive.
    #[tokio::test]
    async fn endpoints_by_user_selects_on_the_uri_user() -> Result<(), TestError> {
        let state = make_state();
        seed_talkers(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/endpoints?user=alice")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["endpoint_kind"], "user");
        assert_eq!(parsed["dialogs"], 3, "alice is the From user of all three");
        assert_eq!(parsed["messages_sent"], 0, "a user has no socket side");
        Ok(())
    }

    /// Neither `ip` nor `user` is a 400: an endpoint is one or the other, and
    /// neither can be inferred from the other.
    #[tokio::test]
    async fn endpoints_missing_selector_is_400() -> Result<(), TestError> {
        let state = make_state();
        seed_talkers(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/endpoints")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    /// Both `ip` and `user` is a 400: the two select different sets, and which
    /// combination was meant changes the answer.
    #[tokio::test]
    async fn endpoints_both_selectors_is_400() -> Result<(), TestError> {
        let state = make_state();
        seed_talkers(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/endpoints?ip=192.0.2.1&user=alice")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── security findings (PAR3: security_findings) ───────────────────

    /// A state whose alert engine has recorded `scanner` and `fraud` findings,
    /// with the `scanner` detector armed.
    fn state_with_findings() -> Result<ApiState, TestError> {
        let mut engine = crate::security::AlertEngine::new(Vec::new(), None);
        let at = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("valid fixture timestamp")?;
        engine.fire("scanner", "203.0.113.9".parse()?, "ua=sipvicious", at);
        engine.fire("fraud", "203.0.113.10".parse()?, "irsf destination", at);
        Ok(ApiState {
            alert_engine: Some(Arc::new(RwLock::new(engine))),
            armed_detections: vec!["scanner".to_string()],
            scanner_response: Default::default(),
            ..make_state()
        })
    }

    /// A detect-only run reports `scanner_response: "detect_only"`, so a
    /// program reading `armed_kinds: ["scanner"]` can tell that the scanners
    /// it lists were detected and never answered.
    #[tokio::test]
    async fn security_findings_states_detect_only() -> Result<(), TestError> {
        let state = ApiState {
            scanner_response: crate::security::findings::ScannerResponse::DetectOnly,
            ..state_with_findings()?
        };
        let resp = build_router(state)
            .oneshot(test_request("/v1/security/findings")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["scanner_response"], "detect_only", "{parsed}");
        Ok(())
    }

    /// The route returns the recorded findings with the RAW detail — REST hands
    /// a SOC pipeline the value it keys on, unlike the MCP tool which fences it.
    /// Closes the security_findings REST gap.
    #[tokio::test]
    async fn security_findings_returns_recorded_findings_raw() -> Result<(), TestError> {
        let app = build_router(state_with_findings()?);
        let resp = app
            .oneshot(test_request("/v1/security/findings")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["total_matched"], 2);
        assert_eq!(parsed["detection_armed"], true);
        assert_eq!(parsed["armed_kinds"][0], "scanner");
        assert!(parsed["note"].is_null(), "an armed server attaches no note");
        // Detail comes back raw and unfenced.
        let details: Vec<String> = parsed["findings"]
            .as_array()
            .ok_or("findings array")?
            .iter()
            .map(|f| f["detail"].as_str().unwrap_or_default().to_string())
            .collect();
        assert!(
            details.iter().any(|d| d == "ua=sipvicious"),
            "the detector's line comes back raw: {details:?}"
        );
        assert!(
            !body.contains('\u{2066}') && !body.contains("untrusted"),
            "REST returns the detail unfenced: {body}"
        );
        Ok(())
    }

    /// A detector that cannot establish its evidence says so on the page: the
    /// `observation_gaps` array carries the reason, the counts and the
    /// sentence, and is present (empty) when there is nothing to say.
    #[tokio::test]
    async fn security_findings_carries_the_observation_gaps() -> Result<(), TestError> {
        let mut engine = crate::security::AlertEngine::new(Vec::new(), None);
        engine.set_observation_gap(
            "reg_flood",
            Some(crate::security::ObservationGap {
                rule_name: "reg_flood".to_string(),
                reason: "no_answers".to_string(),
                seen: 9,
                unestablished: 9,
                detail: "reg_flood cannot establish credential failures".to_string(),
            }),
        );
        let state = ApiState {
            alert_engine: Some(Arc::new(RwLock::new(engine))),
            armed_detections: vec!["reg_flood".to_string()],
            scanner_response: Default::default(),
            ..make_state()
        };
        let resp = build_router(state)
            .oneshot(test_request("/v1/security/findings")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;
        let gaps = parsed["observation_gaps"]
            .as_array()
            .ok_or("observation_gaps array")?;
        assert_eq!(gaps.len(), 1, "{parsed}");
        assert_eq!(gaps[0]["rule_name"], "reg_flood");
        assert_eq!(gaps[0]["reason"], "no_answers");
        assert_eq!(gaps[0]["seen"], 9);
        assert_eq!(gaps[0]["unestablished"], 9);

        let resp = build_router(state_with_findings()?)
            .oneshot(test_request("/v1/security/findings")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(
            parsed["observation_gaps"],
            serde_json::json!([]),
            "nothing to say is an empty array, never an absent field"
        );
        Ok(())
    }

    /// A comma-separated `kinds` filter narrows the ring.
    #[tokio::test]
    async fn security_findings_filters_by_kind() -> Result<(), TestError> {
        let app = build_router(state_with_findings()?);
        let resp = app
            .oneshot(test_request("/v1/security/findings?kinds=fraud")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["total_matched"], 1);
        assert_eq!(parsed["findings"][0]["rule_name"], "fraud");
        Ok(())
    }

    /// With no detector armed, the route answers 200 with an empty list AND the
    /// note that says so — the distinction a SOC dashboard needs, which a bare
    /// `[]` cannot draw.
    #[tokio::test]
    async fn security_findings_without_a_detector_explains_the_empty_list() -> Result<(), TestError>
    {
        let app = build_router(make_state());
        let resp = app
            .oneshot(test_request("/v1/security/findings")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["returned"], 0);
        assert_eq!(parsed["detection_armed"], false);
        assert!(
            parsed["note"]
                .as_str()
                .is_some_and(|n| n.contains("nothing was watching")),
            "the empty list is explained"
        );
        Ok(())
    }

    /// A kind outside the four is a 400 that names the vocabulary.
    #[tokio::test]
    async fn security_findings_unknown_kind_is_400() -> Result<(), TestError> {
        let app = build_router(state_with_findings()?);
        let resp = app
            .oneshot(test_request("/v1/security/findings?kinds=bogus")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── audio (PAR3: export_audio) ────────────────────────────────────

    /// A Call-ID no dialog carries is a 404 — the audio resource of a call that
    /// is not here cannot exist.
    #[tokio::test]
    async fn audio_unknown_call_is_404() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);
        let resp = app
            .oneshot(test_request("/v1/dialogs/does-not-exist@nowhere/audio")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body = body_to_string(resp.into_body()).await?;
        assert!(
            body.contains(
                "no SIP dialog and no RTP stream associated with call_id \
                 'does-not-exist@nowhere' in this capture"
            ),
            "the 404 says what was searched, so a host that never carried the \
             call reads apart from a lookup bug: {body}"
        );
        Ok(())
    }

    /// A media-relay host holds no dialog -- it never sees the SIP -- but its
    /// RTP carries the Call-ID the relay named. The audio is the relay's to
    /// export, and the answer says the dialog was not seen here.
    #[tokio::test]
    async fn audio_on_a_relay_host_answers_from_the_streams() -> Result<(), TestError> {
        let state = make_state();
        state.stream_store.write().set_audio_capture(true);
        add_stream(&state, 0x5151, 40000, 30000)?;
        state.stream_store.write().link_to_dialog(
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "relay-only@test",
        );
        let app = build_router(state);
        let resp = app
            .oneshot(test_request("/v1/dialogs/relay-only@test/audio")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("sipnab-dialog-seen")
                .and_then(|v| v.to_str().ok()),
            Some("false")
        );
        Ok(())
    }

    /// With the dialog held, the header says so.
    #[tokio::test]
    async fn audio_with_the_dialog_says_it_was_seen() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        state.stream_store.write().set_audio_capture(true);
        add_stream(&state, 0x5151, 40000, 30000)?;
        state.stream_store.write().link_to_dialog(
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "call-0@test",
        );
        let app = build_router(state);
        let resp = app
            .oneshot(test_request("/v1/dialogs/call-0@test/audio")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("sipnab-dialog-seen")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        Ok(())
    }

    /// A dialog that exists but carries no exportable audio is a 422, not a
    /// silent empty file — the body names why (here: no RTP streams at all).
    /// Closes the export_audio REST gap's error path.
    #[tokio::test]
    async fn audio_with_no_streams_is_422() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);
        let resp = app
            .oneshot(test_request("/v1/dialogs/call-0@test/audio")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_to_string(resp.into_body()).await?;
        assert!(
            body.contains("RTP stream") || body.contains("decode"),
            "the 422 explains what is missing: {body}"
        );
        Ok(())
    }

    /// The Call-ID becomes the download filename, so it is sanitized: a stranger
    /// controls the `Call-ID` header, and it must not smuggle CRLF or quotes
    /// into a `Content-Disposition`. An id with nothing usable falls back to a
    /// name rather than a nameless download.
    #[test]
    fn wav_filename_stem_sanitizes() -> Result<(), TestError> {
        assert_eq!(wav_filename_stem("call-1@10.0.0.1"), "call-1_10.0.0.1");
        let injected = wav_filename_stem("x\r\nSet-Cookie: y");
        assert!(
            !injected.contains('\r')
                && !injected.contains('\n')
                && !injected.contains('"')
                && !injected.contains(':'),
            "header-unsafe characters must be neutralized: {injected}"
        );
        assert_eq!(wav_filename_stem(""), "audio");
        assert_eq!(wav_filename_stem("..."), "audio");
        Ok(())
    }

    // ── captures compare (PAR3: compare_captures) ─────────────────────

    fn pcap_samples_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/pcap-samples")
    }

    fn state_with_file_root() -> ApiState {
        ApiState {
            file_root: Some(pcap_samples_root()),
            vcon_spools: Vec::new(),
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            ..make_state()
        }
    }

    /// Without `--api-file-root` the route answers 503: reading files off disk
    /// is an opt-in capability, off by default.
    #[tokio::test]
    async fn captures_compare_not_configured_is_503() -> Result<(), TestError> {
        let app = build_router(make_state());
        let resp = app
            .oneshot(test_request("/v1/captures/compare?a=x.pcap&b=y.pcap")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        Ok(())
    }

    /// A missing baseline is a 400, checked before any file is touched.
    #[tokio::test]
    async fn captures_compare_missing_selector_is_400() -> Result<(), TestError> {
        let app = build_router(state_with_file_root());
        let resp = app
            .oneshot(test_request("/v1/captures/compare?b=sip-rtp-g711.pcap")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    /// A name that is not a bare filename is refused — `--api-file-root` takes a
    /// name, never a path, so a separator, a `..` or an absolute prefix cannot
    /// escape the root. Both sides are checked.
    #[tokio::test]
    async fn captures_compare_path_traversal_is_400() -> Result<(), TestError> {
        let state = state_with_file_root();
        for pair in [
            "a=../escape.pcap&b=sip-rtp-g711.pcap",
            "a=sip-rtp-g711.pcap&b=/etc/passwd",
            "a=sub/dir.pcap&b=sip-rtp-g711.pcap",
        ] {
            let app = build_router(state.clone());
            let resp = app
                .oneshot(test_request(&format!("/v1/captures/compare?{pair}"))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{pair}");
        }
        Ok(())
    }

    /// A symlink INSIDE the root that points out of it is refused at resolution:
    /// the escape is not in the string, so only the canonical-path check catches
    /// it. This is the confinement's load-bearing case.
    #[tokio::test]
    #[cfg(unix)]
    async fn captures_compare_symlink_out_of_root_is_400() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        // A real capture inside the root, and a symlink beside it pointing at a
        // file OUTSIDE the root.
        std::fs::copy(
            pcap_samples_root().join("sip-rtp-g711.pcap"),
            root.path().join("inside.pcap"),
        )
        .map_err(|e| format!("stage an in-root capture: {e:?}"))?;
        let outside = pcap_samples_root().join("b2bua-asterisk.pcapng");
        std::os::unix::fs::symlink(&outside, root.path().join("escape.pcap"))
            .map_err(|e| format!("stage a symlink out of the root: {e:?}"))?;

        let state = ApiState {
            file_root: Some(root.path().to_path_buf()),
            vcon_spools: Vec::new(),
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            ..make_state()
        };
        let app = build_router(state);
        let resp = app
            .oneshot(test_request(
                "/v1/captures/compare?a=escape.pcap&b=inside.pcap",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "a symlink out of the root must be refused"
        );
        Ok(())
    }

    /// Two real files diff by state: each bucket carries both sides and their
    /// signed delta, and the sides are not crossed. Closes the compare_captures
    /// REST gap.
    #[tokio::test]
    async fn captures_compare_diffs_two_files() -> Result<(), TestError> {
        let app = build_router(state_with_file_root());
        let resp = app
            .oneshot(test_request(
                "/v1/captures/compare?a=b2bua-asterisk.pcapng&b=sip-rtp-g711.pcap&dimensions=state",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["a"]["filename"], "b2bua-asterisk.pcapng");
        assert_eq!(parsed["b"]["filename"], "sip-rtp-g711.pcap");
        assert_eq!(parsed["dimensions"][0]["dimension"], "state");
        let buckets = parsed["dimensions"][0]["buckets"]
            .as_array()
            .ok_or("state buckets")?;
        for bucket in buckets {
            assert_eq!(
                bucket["delta"].as_i64().ok_or("delta")?,
                bucket["b"].as_i64().ok_or("b")? - bucket["a"].as_i64().ok_or("a")?,
                "delta is b minus a"
            );
        }
        Ok(())
    }

    /// The run's `--hep-parse` reaches `GET /v1/captures/compare`: with it the
    /// HEP copy's call is counted, and without it the copy holds no SIP.
    #[cfg(feature = "hep")]
    #[tokio::test]
    async fn captures_compare_reads_a_hep_copy_with_the_runs_hep_parse() -> Result<(), TestError> {
        let root = tempfile::tempdir()?;
        let hep_time = chrono::DateTime::from_timestamp(1_718_000_000, 0).ok_or("a time")?;
        std::fs::write(
            root.path().join("hep.pcap"),
            crate::test_utils::hep_invite_pcap("rest-compare-hep@x", hep_time),
        )?;
        std::fs::copy(
            pcap_samples_root().join("sip-rtp-g711.pcap"),
            root.path().join("plain.pcap"),
        )?;

        for (hep_parse, dialogs) in [(true, 1), (false, 0)] {
            let state = ApiState {
                file_root: Some(root.path().to_path_buf()),
                vcon_spools: Vec::new(),
                vcon_fetch: Default::default(),
                live_audio: std::sync::Arc::default(),
                pipeline_options: crate::pipeline::PipelineOptions {
                    hep_parse,
                    ..Default::default()
                },
                ..make_state()
            };
            let resp = build_router(state)
                .oneshot(test_request(
                    "/v1/captures/compare?a=hep.pcap&b=plain.pcap&dimensions=state",
                )?)
                .await?;
            assert_eq!(resp.status(), StatusCode::OK);
            let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)?;
            assert_eq!(
                parsed["a"]["dialogs"], dialogs,
                "hep_parse={hep_parse}: the HEP copy's call count: {parsed}"
            );
        }
        Ok(())
    }

    // ── lint (PAR3: lint_dialog) ──────────────────────────────────────

    /// `GET /v1/dialogs/{id}/lint` returns the dialog's RFC-conformance
    /// findings. Closes the lint_dialog REST gap.
    #[tokio::test]
    async fn lint_returns_conformance_findings() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/call-0%40test/lint")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["call_id"], "call-0@test");
        let findings = parsed["findings"].as_array().ok_or("findings array")?;
        assert_eq!(
            parsed["finding_count"].as_u64().ok_or("count")? as usize,
            findings.len(),
            "finding_count must match the findings it counts"
        );
        // The bare INVITE (no Via, no Max-Forwards) trips conformance rules, and
        // each finding carries its rule, severity and RFC section.
        assert!(
            !findings.is_empty(),
            "a bare INVITE trips conformance rules"
        );
        let f = &findings[0];
        assert!(f["rule_id"].is_string());
        assert!(f["severity"].is_string());
        assert!(f["rfc"].is_number());
        assert!(f["section"].is_string());
        Ok(())
    }

    /// An unknown Call-ID is a 404, matching the sibling dialog routes.
    #[tokio::test]
    async fn lint_unknown_call_id_is_404() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/nope%40nowhere/lint")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    // ── vcon validate (PAR3: validate_vcon) ───────────────────────────

    /// A spool for the `/v1/vcon/spool` tests: two pending, one delivered,
    /// three failed with their records.
    #[cfg(feature = "vcon")]
    fn spool_fixture() -> Result<tempfile::TempDir, TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let put = |sub: &str, name: &str, text: &str| -> Result<(), TestError> {
            let d = dir.path().join(sub);
            std::fs::create_dir_all(&d).map_err(|e| format!("mkdir: {e:?}"))?;
            std::fs::write(d.join(name), text).map_err(|e| format!("write: {e:?}"))?;
            Ok(())
        };
        put("", "p1.vcon.json", "{}")?;
        put("", "p2.vcon.json", "{}")?;
        put("delivered", "d1.vcon.json", "{}")?;
        for (name, status) in [
            ("f1.vcon.json", 400),
            ("f2.vcon.json", 409),
            ("f3.vcon.json", 422),
        ] {
            put("failed", name, "{}")?;
            let record = serde_json::json!({
                "at": "2026-10-07T12:00:00Z", "body": format!("answer {status}"),
                "body_truncated": false, "file": name, "method": "POST",
                "reason": null, "status": status, "url": "https://vcon.example.com/v1/vcons",
            });
            put("failed", &format!("{name}.error.json"), &record.to_string())?;
        }
        Ok(dir)
    }

    /// `GET /v1/vcon/spool` reports the spool's counts and pages its failed
    /// records by `limit` and `cursor`, the store's answer unfenced.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_spool_reports_counts_and_pages_failures() -> Result<(), TestError> {
        let dir = spool_fixture()?;
        let mut state = make_state();
        state.vcon_spools = vec![crate::app::vcon_spool::Spool {
            rule: "--export-vcon-when".to_owned(),
            dir: dir.path().to_path_buf(),
        }];

        let get = |uri: String| {
            let app = build_router(state.clone());
            async move {
                let resp = app
                    .oneshot(test_request(&uri)?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                let status = resp.status();
                let body = body_to_string(resp.into_body()).await?;
                let v: Value = serde_json::from_str(&body).map_err(|e| format!("JSON: {e:?}"))?;
                Ok::<_, TestError>((status, v))
            }
        };
        let (status, first) = get("/v1/vcon/spool?limit=2".to_string()).await?;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["pending"], 2, "{first}");
        assert_eq!(first["delivered"], 1, "{first}");
        assert_eq!(first["failed"], 3, "{first}");
        assert_eq!(first["returned"], 2, "{first}");
        assert_eq!(first["truncated"], true, "{first}");
        assert_eq!(
            first["failures"][0]["record"]["body"], "answer 400",
            "{first}"
        );
        let cursor = first["next_cursor"].as_str().ok_or("a cursor")?;

        let (_, second) = get(format!("/v1/vcon/spool?limit=2&cursor={cursor}")).await?;
        assert_eq!(second["returned"], 1, "{second}");
        assert_eq!(second["failures"][0]["file"], "f3.vcon.json", "{second}");
        assert!(second["next_cursor"].is_null(), "{second}");
        Ok(())
    }

    /// A server started without `--export-vcon-dir` answers 503 naming it.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_spool_without_a_spool_is_503() -> Result<(), TestError> {
        let resp = build_router(make_state())
            .oneshot(test_request("/v1/vcon/spool")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_to_string(resp.into_body()).await?;
        assert!(body.contains("--export-vcon-dir"), "{body}");
        Ok(())
    }

    /// `GET /v1/vcon/fetch/{uuid}` on `state`: the status and the body.
    #[cfg(feature = "vcon")]
    async fn fetch_route(state: ApiState, uuid: &str) -> Result<(StatusCode, String), TestError> {
        let resp = build_router(state)
            .oneshot(test_request(&format!("/v1/vcon/fetch/{uuid}"))?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let status = resp.status();
        Ok((status, body_to_string(resp.into_body()).await?))
    }

    /// Without `--api-allow-vcon-fetch` the route answers 503 naming the
    /// flag, and nothing reaches the store.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_fetch_without_the_opt_in_is_503() -> Result<(), TestError> {
        use crate::app::vcon_fetch::stub_store;
        let stub = stub_store::start(200, stub_store::container(stub_store::UUID))?;
        let (status, body) = fetch_route(make_state(), stub_store::UUID).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("--api-allow-vcon-fetch"), "{body}");
        assert_eq!(stub.hits(), 0);
        Ok(())
    }

    /// `GET /v1/capabilities` reports the vCon fetch opt-in as on exactly when
    /// the fetch route can reach a store: off without the flag, off with the
    /// flag and no `[vcon_fetch] url`, on with both.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn capabilities_reports_the_vcon_fetch_opt_in() -> Result<(), TestError> {
        use crate::app::vcon_fetch::{Access, stub_store};
        let stub = stub_store::start(200, stub_store::container(stub_store::UUID))?;
        let (_dir, ready) = stub_store::ready(&stub, false)?;
        for (access, want) in [
            (Access::Off, false),
            (Access::NotConfigured, false),
            (ready, true),
        ] {
            let mut state = make_state();
            state.vcon_fetch = access;
            let resp = build_router(state)
                .oneshot(test_request("/v1/capabilities")?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            let body = body_to_string(resp.into_body()).await?;
            let v: Value = serde_json::from_str(&body).map_err(|e| format!("JSON: {e:?}"))?;
            assert_eq!(v["runtime"]["api_allow_vcon_fetch"], want, "{v}");
        }
        assert_eq!(stub.hits(), 0, "reporting the opt-in contacts no store");
        Ok(())
    }

    /// With the opt-in, the route returns the container inline; a `404`
    /// from the store is a 404, and a uuid that is not one is a 400 sent
    /// nowhere.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_fetch_returns_the_container_or_says_why_not() -> Result<(), TestError> {
        use crate::app::vcon_fetch::stub_store;
        let stored = stub_store::container(stub_store::UUID);
        let stub = stub_store::start(200, stored.clone())?;
        let (_dir, access) = stub_store::ready(&stub, false)?;
        let mut state = make_state();
        state.vcon_fetch = access;
        let (status, body) = fetch_route(state.clone(), stub_store::UUID).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).map_err(|e| format!("JSON: {e:?}"))?;
        assert_eq!(v["stored_form"], "unsigned", "{v}");
        let want: Value = serde_json::from_str(&stored).map_err(|e| format!("JSON: {e:?}"))?;
        assert_eq!(v["container"], want, "{v}");

        let (status, body) = fetch_route(state.clone(), "not%20a%20uuid").await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(stub.hits(), 1, "the bad uuid was sent nowhere");

        let missing = stub_store::start(404, "{}".to_string())?;
        let (_dir2, access) = stub_store::ready(&missing, false)?;
        state.vcon_fetch = access;
        let (status, body) = fetch_route(state, stub_store::UUID).await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        Ok(())
    }

    /// `POST /v1/vcon/validate` checks a container against the vendored schema.
    /// An empty object is not a valid vCon, so the verdict is `invalid` with
    /// errors naming the missing required fields. Closes the validate_vcon gap.
    ///
    /// Gated with the route it drives: `post_vcon_validate` exists only when the
    /// `vcon` feature is compiled in, so without it the route is a 404 and this
    /// test would fail in the no-vcon feature combos CI runs.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_validate_reports_an_invalid_container() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_post("/v1/vcon/validate", "{}")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 3);
        assert_eq!(
            (&parsed["syntax"], &parsed["draft"]),
            (
                &serde_json::json!("0.4.0"),
                &serde_json::json!("draft-ietf-vcon-vcon-core-04")
            ),
            "a body that names no version and has no member of 0.5.0: {parsed}"
        );
        assert_eq!(parsed["verdict"], "invalid");
        assert!(
            !parsed["errors"].as_array().ok_or("errors")?.is_empty(),
            "an empty object trips the schema's required fields"
        );
        Ok(())
    }

    /// The REST route enforces a rule draft-ietf-vcon-vcon-core-04 added, with
    /// the same finding the MCP tool and `vcon_schema::validate` give, and
    /// without the `deviations` and `explanations` that version 2 dropped.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_validate_enforces_a_core_04_rule() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);
        let container = serde_json::json!({
            "uuid": "018f3a2b-4c5d-8e6f-9012-3456789abcde",
            "created_at": "2026-09-01T12:00:00Z",
            "dialog": [{"type": "transfer", "parties": [0, 1]}],
        });

        let resp = app
            .oneshot(test_post("/v1/vcon/validate", &container.to_string())?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["verdict"], "invalid", "{parsed}");
        assert_eq!(
            parsed["errors"][0]["instance_path"], "/dialog/0",
            "{parsed}"
        );
        assert_eq!(parsed["errors"][0]["keyword"], "not", "{parsed}");
        assert!(
            parsed["errors"][0]["detail"]
                .as_str()
                .is_some_and(|d| d.contains("parties")),
            "core-05 section 4.5.4 forbids `parties` on transfer: {parsed}"
        );
        for gone in ["deviations", "explanations"] {
            assert!(
                parsed.get(gone).is_none(),
                "{gone} left the shape: {parsed}"
            );
        }
        Ok(())
    }

    /// A body that is not a JSON object is a 400, not a verdict: a vCon
    /// container is an object, and a string or array holding one is a caller
    /// mistake worth naming rather than validating.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_validate_non_object_is_400() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_post("/v1/vcon/validate", "[1, 2, 3]")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    /// `POST /v1/vcon/analyze` answers exactly what the shared analysis
    /// answers, which is what the MCP `analyze_vcon` tool answers too: one
    /// function behind both surfaces, held to it on each side.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_analyze_answers_what_the_shared_analysis_answers() -> Result<(), TestError> {
        let container = serde_json::json!({
            "vcon": "0.4.0",
            "uuid": "01928e10-193e-8231-b9a2-279e0d16bc46",
            "created_at": "2026-10-09T12:00:00Z",
            "parties": [{"name": "observer"}],
            "attachments": [
                {"purpose": "sip-invite", "start": "2026-10-09T12:00:00Z", "party": 0,
                 "dialog": 0, "mediatype": "message/sip", "encoding": "none",
                 "body": "INVITE sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\nFrom: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>\r\nCall-ID: r1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"},
                {"purpose": "sip-invite", "start": "2026-10-09T12:00:01Z", "party": 0,
                 "dialog": 0, "mediatype": "message/sip", "encoding": "none",
                 "body": "INVITE sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK2\r\nFrom: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>\r\nCall-ID: r2\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"}
            ]
        });
        let resp = build_router(make_state())
            .oneshot(test_post(
                "/v1/vcon/analyze?limit=1",
                &container.to_string(),
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)?;
        let expected = serde_json::to_value(
            crate::output::vcon_analysis::analyze_container(&container, 1)
                .map_err(|e| e.to_string())?,
        )?;
        assert_eq!(parsed, expected);
        assert_eq!(parsed["total_dialogs"], 2, "{parsed}");
        assert_eq!(
            parsed["truncated"], true,
            "the limit reached the analysis: {parsed}"
        );
        Ok(())
    }

    /// A body that is not a JSON object is a 400; a container with no readable
    /// SIP is an answer.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_analyze_refuses_a_non_object_and_answers_an_unreadable_one()
    -> Result<(), TestError> {
        let resp = build_router(make_state())
            .oneshot(test_post("/v1/vcon/analyze", "[1, 2, 3]")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let resp = build_router(make_state())
            .oneshot(test_post("/v1/vcon/analyze", r#"{"vcon": "0.4.0"}"#)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)?;
        assert_eq!(parsed["verdict"], "unreadable", "{parsed}");
        Ok(())
    }

    /// A container listing a critical extension sipnab does not support is a
    /// 422 naming the extension, not a verdict.
    ///
    /// [Section 4.1.4 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.4):
    /// "An implementation that does not recognize or support the extensions
    /// listed in the critical parameter MUST NOT attempt to process or operate
    /// on the vCon, except to reject it or report unsupported content."
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_validate_refuses_an_unsupported_critical_extension() -> Result<(), TestError> {
        let container = serde_json::json!({
            "vcon": "0.4.0",
            "uuid": "01928e10-193e-8231-b9a2-279e0d16bc46",
            "created_at": "2026-10-09T12:00:00Z",
            "critical": ["x-redaction"],
            "parties": [],
        });
        let resp = build_router(make_state())
            .oneshot(test_post("/v1/vcon/validate", &container.to_string())?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_to_string(resp.into_body()).await?;
        assert!(body.contains("x-redaction"), "{body}");
        Ok(())
    }

    /// A body that is not JSON at all is a 400.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn vcon_validate_malformed_body_is_400() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_post("/v1/vcon/validate", "not json at all")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    pub(super) fn make_state() -> ApiState {
        ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            dialog_store: Arc::new(RwLock::new(DialogStore::new(1000, false))),
            stream_store: Arc::new(RwLock::new(StreamStore::new(1000))),
            verifier: Arc::new(crate::auth::TokenVerifier::new(
                crate::auth::VerifierConfig::default(),
            )),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::new(100, 1024))),
            max_inline_media_bytes: None,
            content_deny_header: None,
            max_rows: crate::cli::Cli::DEFAULT_API_MAX_ROWS as usize,
            // No capture context: these fixtures build a server around bare
            // stores, which is exactly the state `source: "unknown"` and a
            // null identity exist to describe. A fixture that invented one
            // would test a shape production never produces.
            capture: None,
            source_exhausted: None,
            capture_interfaces: Vec::new(),
            capture_meter: None,
            started_at: std::time::Instant::now(),
            fleet_history: None,
            // Fixtures build a run the command line never authorized, which
            // is the state a test has to opt OUT of rather than into: a
            // fixture defaulting to an open gate would let a route that
            // forgot to consult it pass.
            persistence_gate: Arc::new(crate::output::persistence::PersistenceGate::new(false)),
            tfps: Default::default(),
            actions: Default::default(),
            alert_engine: None,
            armed_detections: Vec::new(),
            scanner_response: Default::default(),
            file_root: None,
            vcon_spools: Vec::new(),
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            pipeline_options: Default::default(),
            archive: ArchivePasswordPolicy::default(),
        }
    }

    // ── ST5: relay-statistics REST classification (no network) ───────────────

    fn empty_streams() -> Arc<RwLock<StreamStore>> {
        Arc::new(RwLock::new(StreamStore::new(64)))
    }

    /// A relay stand-in that names no vendor and refuses everything -- enough to
    /// stand in the `relay` slot for the invocation refusals, which return
    /// before any method is called.
    struct StubRelay;
    impl crate::relay::reconcile::ReadOnlyRelay for StubRelay {
        fn list(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            _l: u32,
        ) -> anyhow::Result<crate::relay::types::ControlReply> {
            anyhow::bail!("stub")
        }
        fn query(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            _c: &str,
        ) -> anyhow::Result<crate::relay::types::ControlReply> {
            anyhow::bail!("stub")
        }
        fn statistics(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
        ) -> anyhow::Result<crate::relay::types::ControlReply> {
            anyhow::bail!("stub")
        }
        fn describe(&self) -> String {
            "a relay".to_string()
        }
    }

    /// No relay configured (`addr: None`) is `not_configured`, whose problem is
    /// the invocation -- on every one of the four routes.
    #[test]
    fn relay_rest_no_relay_is_not_configured() -> Result<(), TestError> {
        let rq = RelayRestConfig::default();
        let ss = empty_streams();
        for ask in [
            RelayAsk::Wide,
            RelayAsk::Names,
            RelayAsk::Call("c".into()),
            RelayAsk::Compare("c".into()),
            RelayAsk::Holdings {
                cap: crate::relay::scan_cap::scan_cap(Some(10), None)?,
            },
            RelayAsk::Holding("c".into()),
        ] {
            let v = relay_rest_answer(&rq, &ask, &ss);
            assert_eq!(
                v["outcome"], "not_configured",
                "route must classify, not transmit"
            );
            assert_eq!(v["responsibility"], "invocation");
            assert!(
                v.get("statistics").is_none(),
                "a refusal carries no counters"
            );
        }
        Ok(())
    }

    /// A relay configured but no permit (a file-backed run, or the flag off) is
    /// `not_permitted` -- never quietly degraded to `unreachable`, and never a
    /// transmit. `permit: None` is the only field that differs from a run that
    /// would transmit.
    #[test]
    fn relay_rest_no_permit_is_not_permitted() -> Result<(), TestError> {
        let rq = RelayRestConfig {
            rates: Default::default(),
            history: Default::default(),
            ask_budgets: Default::default(),
            relay: Some(Arc::new(StubRelay)),
            permit: None,
            polled: None,
            routing: None,
            holdings_max: None,
        };
        let v = relay_rest_answer(&rq, &RelayAsk::Wide, &empty_streams());
        assert_eq!(v["outcome"], "not_permitted");
        assert_ne!(v["outcome"], "unreachable", "the two must not collapse");
        assert_eq!(v["responsibility"], "invocation");
        Ok(())
    }

    /// A relay stand-in that answers the holdings asks with fixed replies, so
    /// the list and per-call formatting can be driven without a network.
    struct HoldsRelay;
    impl crate::relay::reconcile::ReadOnlyRelay for HoldsRelay {
        fn list(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            _l: u32,
        ) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Calls(crate::relay::types::Enumeration {
                call_ids: vec!["call-a".into(), "call-b".into()],
                truncated: true,
            }))
        }
        fn query(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            c: &str,
        ) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Call(crate::relay::types::CallView {
                incarnation: None,
                call_id: c.to_string(),
                tags: vec![crate::relay::types::RelayTag {
                    tag: "from-tag".into(),
                    in_dialogue_with: vec!["to-tag".into()],
                    media_subscriptions: vec![],
                    codec: Some("PCMU".into()),
                    streams: vec![crate::relay::types::RelayStream {
                        local_address: "203.0.113.9".into(),
                        local_port: 30000,
                        endpoint: Some("198.51.100.1:40000".into()),
                        advertised_endpoint: None,
                        is_rtcp: false,
                        ssrcs: vec![0x1234],
                        facts: Default::default(),
                    }],
                }],
            }))
        }
        fn statistics(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
        ) -> anyhow::Result<ControlReply> {
            anyhow::bail!("this double answers only holdings")
        }
        fn describe(&self) -> String {
            "a holding relay".to_string()
        }
    }

    /// The holdings LIST route returns the relay's Call-IDs and its truncation
    /// flag, wrapped `outcome: ok`. Closes the query_relay REST gap (list).
    #[test]
    fn relay_rest_holdings_lists_the_call_ids() -> Result<(), TestError> {
        let rq = RelayRestConfig {
            rates: Default::default(),
            history: Default::default(),
            ask_budgets: Default::default(),
            relay: Some(Arc::new(HoldsRelay)),
            permit: Some(live_permit()?),
            polled: None,
            routing: None,
            holdings_max: None,
        };
        let v = relay_rest_answer(
            &rq,
            &RelayAsk::Holdings {
                cap: crate::relay::scan_cap::scan_cap(Some(10), None)?,
            },
            &empty_streams(),
        );
        assert_eq!(v["outcome"], "ok");
        assert_eq!(v["call_ids"][0], "call-a");
        assert_eq!(v["call_ids"][1], "call-b");
        assert_eq!(v["truncated"], true, "the relay held more than it returned");
        Ok(())
    }

    /// The holdings PER-CALL route returns the call's tags, ports and SSRCs,
    /// wrapped `outcome: ok`. Closes the query_relay REST gap (per-call).
    #[test]
    fn relay_rest_holding_shows_one_calls_tags() -> Result<(), TestError> {
        let rq = RelayRestConfig {
            rates: Default::default(),
            history: Default::default(),
            ask_budgets: Default::default(),
            relay: Some(Arc::new(HoldsRelay)),
            permit: Some(live_permit()?),
            polled: None,
            routing: None,
            holdings_max: None,
        };
        let v = relay_rest_answer(&rq, &RelayAsk::Holding("call-x".into()), &empty_streams());
        assert_eq!(v["outcome"], "ok");
        assert_eq!(v["call_id"], "call-x");
        assert_eq!(v["tags"][0]["tag"], "from-tag");
        assert_eq!(v["tags"][0]["codec"], "PCMU");
        assert_eq!(v["tags"][0]["streams"][0]["local_port"], 30000);
        assert_eq!(v["tags"][0]["streams"][0]["ssrcs"][0], 0x1234);
        Ok(())
    }

    /// A relay reply carrying `result: error` is a refusal, and its
    /// `error-reason` travels verbatim; a clean reply is not a refusal.
    #[test]
    fn relay_reply_refusal_reads_the_relays_own_no() -> Result<(), TestError> {
        let refused = [
            ("result".to_string(), "error".to_string()),
            ("error-reason".to_string(), "Unknown call-id".to_string()),
        ];
        assert_eq!(
            crate::stats_vocab::relay_reply_refusal(&refused).as_deref(),
            Some("Unknown call-id"),
            "the relay's own reason is carried, not invented"
        );
        let clean = [
            ("result".to_string(), "ok".to_string()),
            ("totals.RTP.packets".to_string(), "9000".to_string()),
        ];
        assert!(
            crate::stats_vocab::relay_reply_refusal(&clean).is_none(),
            "a clean reply is not a refusal"
        );
        Ok(())
    }

    // ── ST5: relay-statistics REST failure paths and edge cases (ST-S4) ───────
    //
    // These drive `relay_rest_answer` with a scripted relay behind a REAL
    // transmit permit, so every reachable ST-S4 condition is exercised through
    // the actual routing rather than only the pure conversion. No live relay is
    // needed: the seam is `ReadOnlyRelay`, so a double answers from a script.
    //
    // What is deliberately NOT driven here, by the shipped architecture
    // (ST9, `docs/design/relay-statistics-failures.md`): sipnab has ONE
    // transmitting control client and it speaks rtpengine; it never SENDS to
    // rtpproxy, whose control traffic it only reads, off the wire on the
    // socket `--rtpproxy-control` names. So the rtpproxy-only rows -- the
    // bulk `G` partial that returns `E68` for the whole set (condition 5), the
    // six numeric rtpproxy `E`-codes (condition 4), the per-name `G` refusal
    // (condition 8) and the `;1` tag-rewrite `E50` (condition 10) -- have no
    // wire to reach here. Their classification vocabulary is single-sourced in
    // `stats_vocab` and driven in `tests/statistics_vocabulary_test.rs`; the
    // partial RENDERING a probed path would need is pinned in
    // `tests/relay_rest_envelope_test.rs`. Here we cover what the rtpengine
    // transmit path can actually produce.

    use crate::relay::types::{ControlReply, Enumeration, UntrustedReply};

    /// What a scripted relay answers one ask with.
    #[derive(Clone)]
    enum Scripted {
        /// A clean `statistics` reply carrying these name/value pairs.
        Stats(Vec<(&'static str, &'static str)>),
        /// A well-formed reply that is NOT statistics (a `list` answer), so a
        /// route sees a shape it did not ask for -- ST-S4 `suspect`.
        WrongShape,
        /// The relay declined, in its own words -- ST-S4 `refused`.
        Refuses,
        /// The fetch failed and nothing came back -- ST-S4 `unreachable`.
        Timeout,
        /// A reply arrived that cannot be trusted (a cookie mismatch) -- ST-S4
        /// `suspect`, never `unreachable`.
        Untrusted,
    }

    impl Scripted {
        fn produce(&self) -> anyhow::Result<ControlReply> {
            match self {
                Self::Stats(pairs) => Ok(ControlReply::Statistics(
                    pairs
                        .iter()
                        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                        .collect(),
                )),
                Self::WrongShape => Ok(ControlReply::Calls(Enumeration {
                    call_ids: Vec::new(),
                    truncated: false,
                })),
                Self::Refuses => Ok(ControlReply::Refused {
                    reason: "busy".to_owned(),
                }),
                Self::Timeout => anyhow::bail!("no route to host"),
                Self::Untrusted => Err(anyhow::Error::new(UntrustedReply {
                    reason: "reply cookie did not match the request".to_owned(),
                })),
            }
        }
    }

    /// A relay double answering the wide/names ask and the per-call ask from two
    /// independent scripts, so a route's exact fetch can be shaped.
    struct ScriptedRelay {
        wide: Scripted,
        per_call: Scripted,
    }

    impl crate::relay::reconcile::ReadOnlyRelay for ScriptedRelay {
        fn list(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            _l: u32,
        ) -> anyhow::Result<ControlReply> {
            anyhow::bail!("this double lists no calls")
        }
        fn query(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            _c: &str,
        ) -> anyhow::Result<ControlReply> {
            anyhow::bail!("this double queries no calls")
        }
        fn statistics(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
        ) -> anyhow::Result<ControlReply> {
            self.wide.produce()
        }
        fn call_statistics(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            _call_id: &str,
        ) -> anyhow::Result<ControlReply> {
            self.per_call.produce()
        }
        fn describe(&self) -> String {
            "relay-under-test".to_owned()
        }
    }

    /// A permit only a live source grants -- the property that keeps a
    /// file-backed run from ever transmitting to an address it read out of a
    /// capture.
    fn live_permit() -> Result<crate::security::transmit_guard::TransmitPermit, TestError> {
        Ok(crate::security::transmit_guard::TransmitPermit::for_source(
            &crate::capture::CaptureSource::Live {
                device: "eth0".to_owned(),
            },
        )
        .ok_or("a live source grants a permit")?)
    }

    /// A relay config that WILL transmit: a scripted relay behind a live permit.
    fn transmitting(wide: Scripted, per_call: Scripted) -> Result<RelayRestConfig, TestError> {
        Ok(RelayRestConfig {
            rates: Default::default(),
            history: Default::default(),
            ask_budgets: Default::default(),
            relay: Some(Arc::new(ScriptedRelay { wide, per_call })),
            permit: Some(live_permit()?),
            polled: None,
            routing: None,
            holdings_max: None,
        })
    }

    /// A stream store holding `n` measured RTP packets linked to `call_id`, so
    /// `measured_packet_count_for(call_id)` is `n`: the `sipnab_measured` side
    /// of a C4 comparison. Built by driving the real correlation path (record
    /// packets, link the endpoint) rather than hand-setting a field, so it is
    /// the count a live run would measure.
    fn streams_with_call(call_id: &str, n: u16) -> Result<Arc<RwLock<StreamStore>>, TestError> {
        use crate::capture::parse::{InputOrigin, ParsedPacket, TransportProto};
        let src = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10));
        let dst = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
        let (src_port, dst_port, ssrc) = (20000u16, 40000u16, 0x1234u32);
        let mut ss = StreamStore::new(64);
        for i in 0..n {
            let seq = 100 + i;
            let mut payload = Vec::with_capacity(172);
            payload.push(0x80);
            payload.push(0x00); // PT 0, PCMU
            payload.extend_from_slice(&seq.to_be_bytes());
            payload.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
            payload.extend_from_slice(&ssrc.to_be_bytes());
            payload.extend_from_slice(&[0x7F; 160]);
            let parsed = ParsedPacket {
                frame_bytes: None,
                frame: None,
                timestamp: chrono::Utc::now(),
                src_addr: src,
                dst_addr: dst,
                src_port,
                dst_port,
                transport: TransportProto::Udp,
                payload: payload.into(),
                ip_id: None,
                tcp_seq: None,
                tcp_flags: None,
                fragment_offset: None,
                more_fragments: false,
                ip_protocol: 17,
                dscp: None,
                input_origin: InputOrigin::Wire,
                hep: None,
            };
            let hdr = crate::rtp::parser::parse_rtp_header(&parsed.payload)
                .map_err(|e| format!("synthetic RTP header parses: {e:?}"))?;
            ss.process_rtp(&parsed, &hdr, chrono::Utc::now());
        }
        ss.link_endpoint(src, src_port, call_id, &[]);
        assert_eq!(
            ss.measured_packet_count_for(call_id),
            u64::from(n),
            "the fixture must actually link {n} packets, or the compare test is \
             asserting against a side it did not build"
        );
        Ok(Arc::new(RwLock::new(ss)))
    }

    /// Condition 3: a relay that does not answer is `unreachable` on every route
    /// that asks it -- the network's or the relay's problem -- and the message
    /// says the weaker true thing, never "the relay is down": over UDP a wrong
    /// port, a filtered port and a lost reply are indistinguishable.
    #[test]
    fn relay_rest_no_answer_is_unreachable_told_the_weaker_way() -> Result<(), TestError> {
        let ss = empty_streams();
        for ask in [RelayAsk::Wide, RelayAsk::Names, RelayAsk::Call("c".into())] {
            let rq = transmitting(Scripted::Timeout, Scripted::Timeout)?;
            let v = relay_rest_answer(&rq, &ask, &ss);
            assert_eq!(v["outcome"], "unreachable", "asked, nothing came back");
            assert_eq!(v["responsibility"], "relay_or_network");
            let detail = v["detail"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            assert!(
                !detail.contains("is down") && !detail.contains("relay is down"),
                "must not claim the relay is down; nothing observed proves it: {detail}"
            );
            assert!(
                v.get("statistics").is_none(),
                "an unreachable relay yields no counters"
            );
        }
        Ok(())
    }

    /// Condition 3 on the compare route too: no answer is `unreachable`, not a
    /// comparison against an absent relay side.
    #[test]
    fn relay_rest_compare_no_answer_is_unreachable() -> Result<(), TestError> {
        let rq = transmitting(Scripted::Timeout, Scripted::Timeout)?;
        let v = relay_rest_answer(&rq, &RelayAsk::Compare("c".into()), &empty_streams());
        assert_eq!(v["outcome"], "unreachable");
        assert_eq!(v["responsibility"], "relay_or_network");
        Ok(())
    }

    /// Condition 7: a reply that arrived but cannot be trusted (a mismatched
    /// cookie) is `suspect` -- the answer's own problem -- and never smoothed
    /// into `unreachable`. The two send an operator to different places.
    #[test]
    fn relay_rest_untrusted_reply_is_suspect_not_unreachable() -> Result<(), TestError> {
        for ask in [RelayAsk::Wide, RelayAsk::Call("c".into())] {
            let rq = transmitting(Scripted::Untrusted, Scripted::Untrusted)?;
            let v = relay_rest_answer(&rq, &ask, &empty_streams());
            assert_eq!(v["outcome"], "suspect", "a reply that cannot be trusted");
            assert_ne!(v["outcome"], "unreachable", "the two must not collapse");
            assert_eq!(v["responsibility"], "answer");
            let detail = v["detail"].as_str().unwrap_or_default();
            assert!(
                detail.contains("discarded") || detail.contains("not read"),
                "a suspect reply says it was discarded, not interpreted: {detail}"
            );
        }
        Ok(())
    }

    /// A well-formed reply of the WRONG kind (a `list` where statistics were
    /// asked) is `suspect`, never rendered as if it were counters.
    #[test]
    fn relay_rest_wrong_reply_shape_is_suspect() -> Result<(), TestError> {
        for ask in [RelayAsk::Wide, RelayAsk::Names, RelayAsk::Call("c".into())] {
            let rq = transmitting(Scripted::WrongShape, Scripted::WrongShape)?;
            let v = relay_rest_answer(&rq, &ask, &empty_streams());
            assert_eq!(
                v["outcome"], "suspect",
                "a reply that is not statistics is suspect, not ok"
            );
            assert!(v.get("statistics").is_none());
        }
        Ok(())
    }

    /// A statistics question the relay refused is `refused` with the relay's
    /// own words on every statistics route, as `GET /relay/holdings` reports
    /// a refused list: it is not `suspect`.
    #[test]
    fn relay_rest_refused_statistics_are_refused_not_suspect() -> Result<(), TestError> {
        for ask in [
            RelayAsk::Wide,
            RelayAsk::Names,
            RelayAsk::Call("c".into()),
            RelayAsk::Compare("c".into()),
        ] {
            let rq = transmitting(Scripted::Refuses, Scripted::Refuses)?;
            let v = relay_rest_answer(&rq, &ask, &empty_streams());
            assert_eq!(v["outcome"], "refused", "{v}");
            assert_eq!(v["responsibility"], "request", "{v}");
            let per_call = matches!(ask, RelayAsk::Call(_) | RelayAsk::Compare(_));
            let detail = v["detail"].as_str().unwrap_or_default();
            assert!(detail.ends_with(": busy"), "the relay's own words: {v}");
            assert!(detail.starts_with("relay "), "the relay is named: {v}");
            assert_eq!(
                detail.ends_with(" for call c: busy"),
                per_call,
                "a per-call route names the call: {v}"
            );
            assert!(v.get("statistics").is_none(), "no counters: {v}");
        }
        Ok(())
    }

    /// Condition 4: a per-call reply of `result: error` is a REFUSAL carrying
    /// the relay's own words verbatim -- the request's problem -- never rendered
    /// as counter rows. Each of the four rtpengine reasons travels unchanged.
    #[test]
    fn relay_rest_per_call_refusal_carries_the_relays_own_words() -> Result<(), TestError> {
        // Three of the four documented reasons. The fourth ("could not decode
        // the ... dictionary") is left out here on purpose: its real wording
        // names the relay's wire format, and `relay_seam_test` forbids a vendor
        // token anywhere in `src/output/` code. The verbatim-travel property it
        // would test is already proven by these three and by the envelope test,
        // so the seam is worth more than a fourth near-identical case.
        for reason in [
            "Unrecognized command",
            "No call-id in message",
            "Unknown call-id",
        ] {
            let per_call = Scripted::Stats(vec![("result", "error"), ("error-reason", reason)]);
            let rq = transmitting(Scripted::Timeout, per_call)?;
            let v = relay_rest_answer(&rq, &RelayAsk::Call("1-7@h".into()), &empty_streams());
            assert_eq!(v["outcome"], "refused", "the relay reached, and said no");
            assert_eq!(v["responsibility"], "request");
            let detail = v["detail"].as_str().unwrap_or_default();
            assert!(
                detail.contains(reason),
                "the relay's own reason must travel verbatim: {reason:?} not in {detail:?}"
            );
        }
        Ok(())
    }

    /// Condition 4's core: "the vocabulary" and "their call" are never the same
    /// message. `Unrecognized command` (the request is malformed) and
    /// `Unknown call-id` (this call is not held) reach the caller as DIFFERENT
    /// details, the rtpengine analogue of rtpproxy's `E68`/`E50` split.
    #[test]
    fn relay_rest_two_refusal_reasons_do_not_share_a_message() -> Result<(), TestError> {
        let vocab = transmitting(
            Scripted::Timeout,
            Scripted::Stats(vec![
                ("result", "error"),
                ("error-reason", "Unrecognized command"),
            ]),
        )?;
        let call = transmitting(
            Scripted::Timeout,
            Scripted::Stats(vec![
                ("result", "error"),
                ("error-reason", "Unknown call-id"),
            ]),
        )?;
        let vocab_detail = relay_rest_answer(&vocab, &RelayAsk::Call("c".into()), &empty_streams())
            ["detail"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let call_detail =
            relay_rest_answer(&call, &RelayAsk::Call("c".into()), &empty_streams())["detail"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
        assert_ne!(
            vocab_detail, call_detail,
            "a misspelled command and a missing call must not read as one refusal"
        );
        Ok(())
    }

    /// The compare route reads a `result: error` reply through the SAME refusal
    /// rule as the per-call route, so the two surfaces cannot classify one reply
    /// as a refusal and the other as counters.
    #[test]
    fn relay_rest_compare_refusal_uses_the_one_rule() -> Result<(), TestError> {
        let per_call = Scripted::Stats(vec![
            ("result", "error"),
            ("error-reason", "Unknown call-id"),
        ]);
        let rq = transmitting(Scripted::Timeout, per_call)?;
        let v = relay_rest_answer(&rq, &RelayAsk::Compare("c".into()), &empty_streams());
        assert_eq!(v["outcome"], "refused");
        assert!(
            v["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("Unknown call-id"),
            "the compare route carries the relay's own reason too: {v}"
        );
        Ok(())
    }

    /// A clean wide answer is `ok`, tiered `relay_reported`, and every value
    /// survives EXACTLY as the relay sent it: an integer counter stays its
    /// digits and rtpengine's string `uptime` stays a string, never coerced.
    #[test]
    fn relay_rest_wide_ok_carries_values_uncoerced() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Stats(vec![("npkts_relayed", "9000"), ("uptime", "134")]),
            Scripted::Timeout,
        )?;
        let v = relay_rest_answer(&rq, &RelayAsk::Wide, &empty_streams());
        assert_eq!(v["outcome"], "ok");
        assert_eq!(v["origin"], "asked");
        let stats = v["statistics"].as_array().ok_or("statistics array")?;
        let find = |name: &str| {
            stats
                .iter()
                .find(|s| s["name"] == name)
                .ok_or_else(|| format!("{name} present: {v}"))
        };
        assert_eq!(find("npkts_relayed")?["value"], "9000");
        assert_eq!(find("npkts_relayed")?["tier"], "relay_reported");
        assert_eq!(
            find("uptime")?["value"],
            "134",
            "a value the relay sent as a string stays a string"
        );
        Ok(())
    }

    /// Conditions 6 and 9: after a relay restart every counter reads `0`, and a
    /// single REST ask reports that honestly -- a counted zero is a VALUE
    /// (present, `\"0\"`), not an absent key and not a refusal, and never
    /// `unreachable`. REST does not poll (C5 omitted), so the backwards-STEP
    /// detection that would flag a restart as suspect lives in the polled path,
    /// not here; a lone post-restart sample is a legitimate zero.
    #[test]
    fn relay_rest_a_post_restart_zero_is_a_value_not_absent() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Stats(vec![("nsess_created", "0"), ("npkts_rcvd", "0")]),
            Scripted::Timeout,
        )?;
        let v = relay_rest_answer(&rq, &RelayAsk::Wide, &empty_streams());
        assert_eq!(v["outcome"], "ok", "a relay that restarted still answered");
        let stats = v["statistics"].as_array().ok_or("statistics array")?;
        let zero = stats
            .iter()
            .find(|s| s["name"] == "npkts_rcvd")
            .ok_or("the zero counter occupies a key")?;
        assert_eq!(zero["value"], "0", "a counted zero is carried, not omitted");
        Ok(())
    }

    /// C3: the names route reports exactly the keys the relay listed, sorted,
    /// with `source: listed` -- the answer comes from asking, never a table
    /// compiled into sipnab.
    #[test]
    fn relay_rest_names_are_the_relays_listed_keys() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Stats(vec![
                ("uptime", "5"),
                ("npkts_relayed", "1"),
                ("nsess", "2"),
            ]),
            Scripted::Timeout,
        )?;
        let v = relay_rest_answer(&rq, &RelayAsk::Names, &empty_streams());
        assert_eq!(v["outcome"], "ok");
        assert_eq!(v["source"], "listed", "the relay enumerated its own set");
        let names: Vec<&str> = v["names"]
            .as_array()
            .ok_or("names array")?
            .iter()
            .map(|n| n.as_str().unwrap_or_default())
            .collect();
        assert_eq!(
            names,
            vec!["npkts_relayed", "nsess", "uptime"],
            "the names are the keys the relay reported, sorted: {v}"
        );
        Ok(())
    }

    /// Condition 8: a key present in one relay version and absent in the next.
    /// The names route reflects each version's own reply, so `rtpa_nlost`
    /// appears for the build that lists it and is absent for the build that does
    /// not -- the surface offers no fixed menu, and a caller can discover the
    /// difference before a request fails on the missing name.
    #[test]
    fn relay_rest_names_track_the_relay_version() -> Result<(), TestError> {
        let has = transmitting(
            Scripted::Stats(vec![("rtpa_nlost", "3"), ("npkts_relayed", "9")]),
            Scripted::Timeout,
        )?;
        let lacks = transmitting(
            Scripted::Stats(vec![("npkts_relayed", "9")]),
            Scripted::Timeout,
        )?;
        let names = |rq: &RelayRestConfig| -> Result<Vec<String>, TestError> {
            Ok(
                relay_rest_answer(rq, &RelayAsk::Names, &empty_streams())["names"]
                    .as_array()
                    .ok_or("names array")?
                    .iter()
                    .map(|n| n.as_str().unwrap_or_default().to_owned())
                    .collect(),
            )
        };
        assert!(
            names(&has)?.iter().any(|n| n == "rtpa_nlost"),
            "the version that lists rtpa_nlost offers it"
        );
        assert!(
            !names(&lacks)?.iter().any(|n| n == "rtpa_nlost"),
            "the version that does not list it does not invent it"
        );
        Ok(())
    }

    // ── engine selection: the engine a call's SDP names ─────────────────

    /// A scripted engine with a name of its own.
    struct NamedEngine(&'static str, Scripted, Vec<&'static str>);

    impl crate::relay::reconcile::ReadOnlyRelay for NamedEngine {
        fn list(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            _l: u32,
        ) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Calls(Enumeration {
                call_ids: self.2.iter().map(|c| (*c).to_owned()).collect(),
                truncated: false,
            }))
        }
        fn query(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            c: &str,
        ) -> anyhow::Result<ControlReply> {
            if self.2.contains(&c) {
                Ok(ControlReply::Call(crate::relay::types::CallView {
                    incarnation: None,
                    call_id: c.to_owned(),
                    tags: Vec::new(),
                }))
            } else {
                Ok(ControlReply::Refused {
                    reason: "Unknown call-id".to_owned(),
                })
            }
        }
        fn statistics(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
        ) -> anyhow::Result<ControlReply> {
            self.1.produce()
        }
        fn call_statistics(
            &self,
            _p: &crate::security::transmit_guard::TransmitPermit,
            _call_id: &str,
        ) -> anyhow::Result<ControlReply> {
            self.1.produce()
        }
        fn describe(&self) -> String {
            self.0.to_owned()
        }
    }

    /// The default engine at 192.0.2.5 times out on every per-call ask; the
    /// engine at 192.0.2.6 answers. The NAT map routes 40000-49999 to it.
    fn routed_config(previous: bool) -> Result<RelayRestConfig, TestError> {
        use crate::relay::engines::{Connect, EngineMap, EngineRouting, EngineRow, EngineRule};
        let rows = vec![
            "203.0.113.5 30000-39999 192.0.2.5:2223".parse::<EngineRow>()?,
            "203.0.113.5 40000-49999 192.0.2.6:2223".parse::<EngineRow>()?,
        ];
        let connect: Connect = Arc::new(|_| {
            Arc::new(NamedEngine(
                "engine-b",
                Scripted::Stats(vec![("totals.RTP.packets", "77")]),
                vec!["m-1@example.invalid"],
            ))
        });
        Ok(RelayRestConfig {
            rates: Default::default(),
            history: Default::default(),
            ask_budgets: Default::default(),
            relay: Some(Arc::new(NamedEngine(
                "engine-a",
                Scripted::Timeout,
                vec!["m-1@example.invalid"],
            ))),
            permit: Some(live_permit()?),
            polled: None,
            routing: Some(Arc::new(EngineRouting::new(
                EngineRule::Map(EngineMap::new(rows)?),
                "192.0.2.5:2223".parse()?,
                previous,
                connect,
            ))),
            holdings_max: None,
        })
    }

    /// The moved call, last seen on the engine at 40000-49999.
    fn moved_dialogs() -> Result<Arc<RwLock<DialogStore>>, TestError> {
        Ok(Arc::new(RwLock::new(
            crate::relay::engines::store_with_call(
                "m-1@example.invalid",
                &[
                    (true, "203.0.113.5", 30010),
                    (false, "203.0.113.5", 30012),
                    (true, "203.0.113.5", 40010),
                    (false, "203.0.113.5", 40012),
                ],
            )?,
        )))
    }

    #[test]
    fn relay_rest_call_asks_the_engine_the_sdp_names() -> Result<(), TestError> {
        let rq = routed_config(false)?;
        let v = relay_rest_answer_with(
            &rq,
            &RelayAsk::Call("m-1@example.invalid".into()),
            &empty_streams(),
            Some(&moved_dialogs()?),
        );
        assert_eq!(v["outcome"], "ok", "{v}");
        let relay = v["relay"].as_str().unwrap_or_default();
        assert!(relay.contains("relay (engine-b)"), "{v}");
        assert!(
            relay.contains("chosen by engine row 203.0.113.5 40000-49999"),
            "{v}"
        );
        Ok(())
    }

    /// A call whose SDP and ng offer this server has not seen is asked of
    /// the engine whose list names it, for each per-call route.
    #[test]
    fn relay_rest_unseen_call_asks_the_engine_whose_list_names_it() -> Result<(), TestError> {
        use crate::relay::engines::{Connect, EngineMap, EngineRouting, EngineRow, EngineRule};
        let rows = vec![
            "203.0.113.5 30000-39999 192.0.2.5:2223".parse::<EngineRow>()?,
            "203.0.113.5 40000-49999 192.0.2.6:2223".parse::<EngineRow>()?,
        ];
        let connect: Connect = Arc::new(|_| {
            Arc::new(NamedEngine(
                "engine-b",
                Scripted::Stats(vec![("totals.RTP.packets", "77")]),
                vec!["u-1@example.invalid"],
            ))
        });
        let rq = RelayRestConfig {
            rates: Default::default(),
            history: Default::default(),
            ask_budgets: Default::default(),
            relay: Some(Arc::new(NamedEngine(
                "engine-a",
                Scripted::Timeout,
                Vec::new(),
            ))),
            permit: Some(live_permit()?),
            polled: None,
            routing: Some(Arc::new(EngineRouting::new(
                EngineRule::Map(EngineMap::new(rows)?),
                "192.0.2.5:2223".parse()?,
                false,
                connect,
            ))),
            holdings_max: None,
        };
        let none = Arc::new(RwLock::new(DialogStore::new(16, false)));
        // Engine-a times out on every question, so engine-b's 77 is the
        // proof it was asked; the comparison has no capture side to name it.
        let v = relay_rest_answer_with(
            &rq,
            &RelayAsk::Compare("u-1@example.invalid".into()),
            &empty_streams(),
            Some(&none),
        );
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("the relay reports 77 RTP packet(s)")),
            "{v}"
        );
        for ask in [
            RelayAsk::Call("u-1@example.invalid".into()),
            RelayAsk::Holding("u-1@example.invalid".into()),
        ] {
            let v = relay_rest_answer_with(&rq, &ask, &empty_streams(), Some(&none));
            let relay = v["relay"].as_str().unwrap_or_default();
            assert!(
                relay.contains("relay (engine-b)")
                    && relay.contains(
                        "sipnab has seen no SDP for this call; this engine's list names it"
                    ),
                "every per-call route: {v}"
            );
        }
        Ok(())
    }

    /// The relay's own counters are asked of every listed engine. The top
    /// level is `--rtpengine-control`'s answer, as before, and `engines`
    /// holds each engine's own answer, an engine that did not answer
    /// included. A run with no engine rule has no `engines`.
    #[test]
    fn relay_rest_wide_asks_every_listed_engine() -> Result<(), TestError> {
        use crate::relay::engines::{Connect, EngineMap, EngineRouting, EngineRow, EngineRule};
        let rows = vec![
            "203.0.113.5 30000-39999 192.0.2.5:2223".parse::<EngineRow>()?,
            "203.0.113.5 40000-49999 192.0.2.6:2223".parse::<EngineRow>()?,
            "203.0.113.5 50000-59999 192.0.2.7:2223".parse::<EngineRow>()?,
        ];
        let connect: Connect = Arc::new(|control| {
            if control.port() == 2223 && control.ip().to_string() == "192.0.2.6" {
                Arc::new(NamedEngine(
                    "engine-b",
                    Scripted::Stats(vec![("sessions", "2")]),
                    Vec::new(),
                ))
            } else {
                Arc::new(NamedEngine("engine-c", Scripted::Timeout, Vec::new()))
            }
        });
        let mut rq = RelayRestConfig {
            rates: Default::default(),
            history: Default::default(),
            ask_budgets: Default::default(),
            relay: Some(Arc::new(NamedEngine(
                "engine-a",
                Scripted::Stats(vec![("sessions", "1")]),
                Vec::new(),
            ))),
            permit: Some(live_permit()?),
            polled: None,
            routing: Some(Arc::new(EngineRouting::new(
                EngineRule::Map(EngineMap::new(rows)?),
                "192.0.2.5:2223".parse()?,
                false,
                connect,
            ))),
            holdings_max: None,
        };
        let v = relay_rest_answer(&rq, &RelayAsk::Wide, &empty_streams());
        assert_eq!(v["outcome"], "ok", "{v}");
        assert_eq!(
            v["relay"], "relay (engine-a)",
            "the top level is the default's: {v}"
        );
        let engines = v["engines"].as_array().ok_or(format!("engines: {v}"))?;
        assert_eq!(
            engines
                .iter()
                .map(|e| (e["relay"].clone(), e["outcome"].clone()))
                .collect::<Vec<_>>(),
            vec![
                (json!("relay (engine-a)"), json!("ok")),
                (json!("relay (engine-b)"), json!("ok")),
                (json!("relay (engine-c)"), json!("unreachable")),
            ],
            "each engine's own answer: {v}"
        );
        assert!(
            engines[1].to_string().contains("\"sessions\""),
            "engine-b's counters: {v}"
        );
        rq.routing = None;
        let v = relay_rest_answer(&rq, &RelayAsk::Wide, &empty_streams());
        assert!(v.get("engines").is_none(), "one relay, no engines: {v}");
        Ok(())
    }

    /// `GET /v1/relay/stats` with three dead engines and a live one costs
    /// one timeout, not three, and each engine's entry is in its configured
    /// place.
    #[test]
    fn relay_rest_stats_with_dead_engines_cost_one_timeout() -> Result<(), TestError> {
        use crate::test_engines::{
            FakeEngine, TIMEOUT, all_answered, client, routing, waited_a_timeout,
        };
        let stats =
            |fakes: &[FakeEngine]| -> Result<(serde_json::Value, std::time::Duration), TestError> {
                let r = routing(&fakes.iter().collect::<Vec<_>>(), TIMEOUT)?;
                let rq = RelayRestConfig {
                    rates: Default::default(),
                    history: Default::default(),
                    ask_budgets: Default::default(),
                    relay: Some(client(r.default_engine(), TIMEOUT)),
                    permit: Some(live_permit()?),
                    polled: None,
                    routing: Some(Arc::new(r)),
                    holdings_max: None,
                };
                let started = std::time::Instant::now();
                let v = relay_rest_answer(&rq, &RelayAsk::Wide, &empty_streams());
                Ok((v, started.elapsed()))
            };
        // Asked at once, not in turn: three engines that answer only when
        // all three hold a request. No wall time is read for it.
        let asked = FakeEngine::together_beside_a_live_one(4, 0)?;
        let (v, _) = stats(&asked)?;
        assert!(
            all_answered(&asked),
            "the engines were asked one after another: {v}"
        );
        let fakes = [
            FakeEngine::live()?,
            FakeEngine::dead()?,
            FakeEngine::dead()?,
            FakeEngine::dead()?,
        ];
        let (v, took) = stats(&fakes)?;
        assert!(
            waited_a_timeout(took),
            "the dead engines were waited for: {took:?}: {v}"
        );
        let engines = v["engines"].as_array().ok_or(format!("engines: {v}"))?;
        let got: Vec<(Value, Value)> = engines
            .iter()
            .map(|e| (e["relay"].clone(), e["outcome"].clone()))
            .collect();
        let want: Vec<(Value, Value)> = fakes
            .iter()
            .zip(["ok", "unreachable", "unreachable", "unreachable"])
            .map(|(f, o)| (json!(format!("relay ({})", f.describe())), json!(o)))
            .collect();
        assert_eq!(got, want, "{v}");
        Ok(())
    }

    #[test]
    fn relay_rest_call_with_no_map_row_asks_nothing() -> Result<(), TestError> {
        let rq = routed_config(false)?;
        let dialogs = Arc::new(RwLock::new(crate::relay::engines::store_with_call(
            "x-1@example.invalid",
            &[(true, "203.0.113.9", 50000), (false, "203.0.113.9", 50002)],
        )?));
        for ask in [
            RelayAsk::Call("x-1@example.invalid".into()),
            RelayAsk::Compare("x-1@example.invalid".into()),
            RelayAsk::Holding("x-1@example.invalid".into()),
        ] {
            let v = relay_rest_answer_with(&rq, &ask, &empty_streams(), Some(&dialogs));
            assert_eq!(v["outcome"], "not_configured", "{v}");
            assert!(v.to_string().contains("engine unknown (no map row)"), "{v}");
        }
        Ok(())
    }

    #[test]
    fn relay_rest_holding_and_holdings_follow_the_engines() -> Result<(), TestError> {
        let rq = routed_config(false)?;
        let v = relay_rest_answer_with(
            &rq,
            &RelayAsk::Holding("m-1@example.invalid".into()),
            &empty_streams(),
            Some(&moved_dialogs()?),
        );
        assert_eq!(v["outcome"], "ok", "{v}");
        assert!(
            v["relay"].as_str().unwrap_or_default().contains("engine-b"),
            "{v}"
        );
        let v = relay_rest_answer_with(
            &rq,
            &RelayAsk::Holdings {
                cap: crate::relay::scan_cap::scan_cap(None, None)?,
            },
            &empty_streams(),
            Some(&moved_dialogs()?),
        );
        assert_eq!(v["engines"].as_array().map(Vec::len), Some(2), "{v}");
        assert_eq!(
            v["held_by_several_engines"],
            json!(["m-1@example.invalid"]),
            "relay rest holding and holdings follow the engines"
        );
        Ok(())
    }

    #[test]
    fn relay_rest_sessions_name_each_calls_engine() -> Result<(), TestError> {
        let rq = routed_config(true)?;
        let dialogs = moved_dialogs()?;
        let v = relay_rest_answer_with(
            &rq,
            &RelayAsk::Sessions {
                call_id: Some("m-1@example.invalid".into()),
                scan: false,
                dialogs: Arc::clone(&dialogs),
                cap: crate::relay::scan_cap::scan_cap(None, None)?,
                keep: None,
                changed_since: None,
            },
            &empty_streams(),
            Some(&dialogs),
        );
        assert_eq!(v["outcome"], "ok", "{v}");
        let engine = &v["calls"][0]["engine"];
        assert_eq!(engine["asked"], "relay (engine-b)", "{v}");
        assert_eq!(engine["previous"]["relay"], "relay (engine-a)", "{v}");
        assert_eq!(engine["held_by_several_engines"], true, "{v}");
        Ok(())
    }

    /// C2 success: a clean per-call reply is `ok`, the relay's counters tiered
    /// `relay_reported`, and the label names the call so a two-relay estate
    /// keeps the answer attributed.
    #[test]
    fn relay_rest_call_ok_carries_per_call_counters() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Timeout,
            Scripted::Stats(vec![("totals.RTP.packets", "8994"), ("result", "ok")]),
        )?;
        let v = relay_rest_answer(&rq, &RelayAsk::Call("1-7@h".into()), &empty_streams());
        assert_eq!(v["outcome"], "ok");
        let stats = v["statistics"].as_array().ok_or("statistics array")?;
        assert!(
            stats
                .iter()
                .any(|s| s["name"] == "totals.RTP.packets" && s["value"] == "8994"),
            "the per-call counter is carried: {v}"
        );
        assert!(
            v["relay"].as_str().unwrap_or_default().contains("1-7@h"),
            "the label names the call: {v}"
        );
        Ok(())
    }

    /// Condition 11: a per-call total too large for `u64` is `suspect`, carrying
    /// its digits as received -- never truncated into a narrower type, and never
    /// coerced to an absent side that would read as "the relay does not hold the
    /// call". The wire case (a real counter wrapping) is unreachable -- no relay
    /// in reach has run long enough -- so the OVERSIZED VALUE is manufactured and
    /// the conversion it forces is what is driven.
    #[test]
    fn relay_rest_compare_overflow_is_suspect_carrying_its_digits() -> Result<(), TestError> {
        let huge = "99999999999999999999999999"; // 26 nines, past u64::MAX
        let rq = transmitting(
            Scripted::Timeout,
            Scripted::Stats(vec![("totals.RTP.packets", huge)]),
        )?;
        let v = relay_rest_answer(
            &rq,
            &RelayAsk::Compare("c".into()),
            &streams_with_call("c", 5)?,
        );
        assert_eq!(
            v["outcome"], "suspect",
            "a value that will not fit is suspect"
        );
        assert_eq!(v["responsibility"], "answer");
        assert!(
            v["detail"].as_str().unwrap_or_default().contains(huge),
            "the digits are carried as received, not truncated: {v}"
        );
        Ok(())
    }

    /// Condition 12: C4 on a call this capture measured no RTP for is
    /// `not_configured` naming the CAPTURE, not the relay -- so an operator is
    /// not sent to debug a relay that is working. The relay holds the call
    /// (a real count), sipnab simply did not see its media.
    #[test]
    fn relay_rest_compare_with_no_capture_side_names_the_capture() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Timeout,
            Scripted::Stats(vec![("totals.RTP.packets", "9000")]),
        )?;
        // Empty store: sipnab measured nothing for this call.
        let v = relay_rest_answer(&rq, &RelayAsk::Compare("c".into()), &empty_streams());
        assert_eq!(v["outcome"], "not_configured");
        assert_eq!(v["responsibility"], "invocation");
        let detail = v["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains("capture"),
            "the message points at the capture, not the relay: {detail}"
        );
        Ok(())
    }

    /// C4 when the relay does not hold the call either: the relay side is absent
    /// (not a measured zero) and this capture has none, so there is nothing to
    /// compare -- `refused`, never a zero-versus-zero match invented from two
    /// absences.
    #[test]
    fn relay_rest_compare_with_neither_side_is_refused() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Timeout,
            // A clean reply that simply lacks totals.RTP.packets: the relay does
            // not hold this call, but did not error.
            Scripted::Stats(vec![("result", "ok")]),
        )?;
        let v = relay_rest_answer(&rq, &RelayAsk::Compare("c".into()), &empty_streams());
        assert_eq!(v["outcome"], "refused");
        assert!(
            v["detail"].as_str().unwrap_or_default().contains("neither"),
            "neither side had RTP for the call: {v}"
        );
        Ok(())
    }

    /// C4 when sipnab measured the call but the relay's reply lacks the key: the
    /// relay side is absent, sipnab's is a real count, so the relay does not hold
    /// the call -- `refused`. sipnab's figure is not rendered against an invented
    /// relay zero.
    #[test]
    fn relay_rest_compare_relay_absent_capture_present_is_refused() -> Result<(), TestError> {
        let rq = transmitting(Scripted::Timeout, Scripted::Stats(vec![("result", "ok")]))?;
        let v = relay_rest_answer(
            &rq,
            &RelayAsk::Compare("c".into()),
            &streams_with_call("c", 8)?,
        );
        assert_eq!(v["outcome"], "refused");
        assert!(
            v["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("does not hold"),
            "the relay does not hold the call sipnab measured: {v}"
        );
        Ok(())
    }

    /// C4 with both sides: `ok`, both figures shown, both tiers named, a word
    /// verdict, and a note that is never optional -- and never a summed or
    /// differenced field, which the cross-tier arithmetic rule forbids. Equal
    /// counts read `match`.
    #[test]
    fn relay_rest_compare_both_sides_present_is_ok_and_names_both_tiers() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Timeout,
            Scripted::Stats(vec![("totals.RTP.packets", "10")]),
        )?;
        let v = relay_rest_answer(
            &rq,
            &RelayAsk::Compare("c".into()),
            &streams_with_call("c", 10)?,
        );
        assert_eq!(v["outcome"], "ok");
        let packets = &v["packets"];
        assert_eq!(packets["relay_reported"]["value"], 10);
        assert_eq!(packets["sipnab_measured"]["value"], 10);
        assert_eq!(packets["verdict"], "match", "equal counts match");
        assert!(
            packets["note"].as_str().is_some_and(|n| !n.is_empty()),
            "the note is not optional decoration: {v}"
        );
        assert!(
            packets.get("difference").is_none() && packets.get("total").is_none(),
            "a comparison never carries a summed or differenced field: {v}"
        );
        Ok(())
    }

    /// C4 when the two sides disagree: `differ`, and BOTH figures survive so an
    /// operator reads the gap rather than a single reconciled number. The note
    /// stays, because a bare "differ" sends an operator to the relay first.
    #[test]
    fn relay_rest_compare_differing_sides_keep_both_figures() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Timeout,
            Scripted::Stats(vec![("totals.RTP.packets", "12")]),
        )?;
        let v = relay_rest_answer(
            &rq,
            &RelayAsk::Compare("c".into()),
            &streams_with_call("c", 10)?,
        );
        assert_eq!(v["outcome"], "ok");
        assert_eq!(v["packets"]["verdict"], "differ");
        assert_eq!(v["packets"]["relay_reported"]["value"], 12);
        assert_eq!(v["packets"]["sipnab_measured"]["value"], 10);
        assert!(
            v["packets"]["note"].as_str().is_some_and(|n| !n.is_empty()),
            "a differ verdict must carry its note: {v}"
        );
        Ok(())
    }

    /// Condition 12's other half: C1/C2/C3 do NOT need a capture -- the relay is
    /// asked directly. A wide ask answers `ok` against an empty stream store,
    /// so an operator querying a relay on a run with no capture is not refused.
    #[test]
    fn relay_rest_global_stats_answer_without_a_capture() -> Result<(), TestError> {
        let rq = transmitting(
            Scripted::Stats(vec![("npkts_relayed", "1")]),
            Scripted::Timeout,
        )?;
        let v = relay_rest_answer(&rq, &RelayAsk::Wide, &empty_streams());
        assert_eq!(
            v["outcome"], "ok",
            "global relay stats need no capture; the relay answers directly"
        );
        Ok(())
    }

    /// Build an `ApiState` whose verifier accepts only the given static key.
    pub(super) fn make_state_with_key(key: &str) -> ApiState {
        ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            dialog_store: Arc::new(RwLock::new(DialogStore::new(1000, false))),
            stream_store: Arc::new(RwLock::new(StreamStore::new(1000))),
            verifier: Arc::new(crate::auth::TokenVerifier::new(
                crate::auth::VerifierConfig {
                    static_keys: vec![key.to_string()],
                    ..Default::default()
                },
            )),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::new(100, 1024))),
            max_inline_media_bytes: None,
            content_deny_header: None,
            max_rows: crate::cli::Cli::DEFAULT_API_MAX_ROWS as usize,
            // No capture context: these fixtures build a server around bare
            // stores, which is exactly the state `source: "unknown"` and a
            // null identity exist to describe. A fixture that invented one
            // would test a shape production never produces.
            capture: None,
            source_exhausted: None,
            capture_interfaces: Vec::new(),
            capture_meter: None,
            started_at: std::time::Instant::now(),
            fleet_history: None,
            // Fixtures build a run the command line never authorized, which
            // is the state a test has to opt OUT of rather than into: a
            // fixture defaulting to an open gate would let a route that
            // forgot to consult it pass.
            persistence_gate: Arc::new(crate::output::persistence::PersistenceGate::new(false)),
            tfps: Default::default(),
            actions: Default::default(),
            alert_engine: None,
            armed_detections: Vec::new(),
            scanner_response: Default::default(),
            file_root: None,
            vcon_spools: Vec::new(),
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            pipeline_options: Default::default(),
            archive: ArchivePasswordPolicy::default(),
        }
    }

    /// Bind-auth policy: public bind without auth refused, loopback and
    /// authenticated public binds allowed.
    #[test]
    fn refuses_non_loopback_bind_without_auth() -> Result<(), TestError> {
        use std::net::{IpAddr, Ipv4Addr};
        let public: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 8080);
        let loopback: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

        // Public bind with no auth configured → refuse to start.
        let unconfigured = make_state();
        assert!(enforce_bind_auth_policy(&public, &unconfigured.verifier).is_err());
        // Loopback with no auth → allowed (unchanged behavior).
        assert!(enforce_bind_auth_policy(&loopback, &unconfigured.verifier).is_ok());
        // Public bind WITH auth → allowed.
        let configured = make_state_with_key("supersecret");
        assert!(enforce_bind_auth_policy(&public, &configured.verifier).is_ok());
        Ok(())
    }

    // ── HTTPS (--api-tls-cert / --api-tls-key) ───────────────────────

    /// A CA and a server certificate it issued for `127.0.0.1`, written into
    /// `dir` as PEM, the key at mode 0600.
    ///
    /// # Returns
    ///
    /// `(ca, cert_path, key_path)`: the CA a client must trust, and the two
    /// files `--api-tls-cert` and `--api-tls-key` take.
    fn tls_pki(
        dir: &std::path::Path,
        tag: &str,
    ) -> Result<
        (
            rustls::pki_types::CertificateDer<'static>,
            std::path::PathBuf,
            std::path::PathBuf,
        ),
        TestError,
    > {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose, SanType,
        };
        let ca_key = KeyPair::generate().map_err(|e| format!("CA key: {e:?}"))?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "sipnab API unit-test CA");
        let ca_cert = ca_params
            .clone()
            .self_signed(&ca_key)
            .map_err(|e| format!("self-signed CA: {e:?}"))?;
        let issuer = Issuer::new(ca_params, &ca_key);
        let leaf_key = KeyPair::generate().map_err(|e| format!("server key: {e:?}"))?;
        let mut leaf = CertificateParams::default();
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.distinguished_name
            .push(DnType::CommonName, "sipnab API unit-test server");
        let leaf_cert = leaf
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| format!("issue the leaf: {e:?}"))?;
        let cert = dir.join(format!("{tag}.pem"));
        let key = dir.join(format!("{tag}.key"));
        std::fs::write(&cert, leaf_cert.pem()).map_err(|e| format!("write cert: {e:?}"))?;
        std::fs::write(&key, leaf_key.serialize_pem()).map_err(|e| format!("write key: {e:?}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod the key: {e:?}"))?;
        }
        Ok((ca_cert.der().clone(), cert, key))
    }

    /// An [`ApiServerConfig`] naming the given TLS files.
    fn tls_server_config(
        cert: Option<&std::path::Path>,
        key: Option<&std::path::Path>,
    ) -> ApiServerConfig {
        ApiServerConfig {
            max_conn: 0,
            tls_cert: cert.map(|p| p.to_string_lossy().into_owned()),
            tls_key: key.map(|p| p.to_string_lossy().into_owned()),
            ..ApiServerConfig::default()
        }
    }

    /// A library caller of `prepare_listener` (the fleet center is one) gets
    /// the refusal of a client CA on a listener without TLS.
    #[test]
    fn a_client_ca_without_tls_is_refused_by_the_listener() -> Result<(), TestError> {
        let mut config = tls_server_config(None, None);
        config.client_auth.ca = Some("clients.pem".to_string());
        let err = tls_startup_error(&config)?;
        assert!(
            err.contains("--api-tls-client-ca clients.pem needs --api-tls-cert and --api-tls-key"),
            "{err}"
        );
        Ok(())
    }

    /// The text of the startup error `prepare_listener` returns for `config`
    /// on a loopback bind, or an error if it starts instead.
    fn tls_startup_error(config: &ApiServerConfig) -> Result<String, TestError> {
        let bind: SocketAddr = "127.0.0.1:0".parse().map_err(|e| format!("addr: {e:?}"))?;
        match prepare_listener(bind, &make_state().verifier, config) {
            Ok(_) => Err(format!("a bad TLS configuration must not start: {config:?}").into()),
            Err(e) => Ok(format!("{e:#}")),
        }
    }

    /// `--api-tls-cert` without `--api-tls-key` is refused, naming the file
    /// that was given and the flag that was not.
    /// The accept loop backs off only for errors that belong to the listener.
    /// A peer that resets or aborts before it is taken says nothing about the
    /// listener and is skipped at once; anything else (EMFILE above all) would
    /// spin hot if retried immediately, so it waits a second first.
    #[test]
    fn only_per_connection_accept_errors_skip_the_backoff() -> Result<(), TestError> {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
        ] {
            assert!(
                is_connection_error(&Error::from(kind)),
                "{kind:?} belongs to one connection"
            );
        }
        for e in [
            Error::from_raw_os_error(libc::EMFILE),
            Error::from_raw_os_error(libc::ENFILE),
            Error::from(ErrorKind::PermissionDenied),
            Error::from(ErrorKind::Other),
        ] {
            assert!(
                !is_connection_error(&e),
                "{e} is a listener error and must back off"
            );
        }
        Ok(())
    }

    /// `local_addr` reports the address the TLS listener actually bound, so a
    /// port-0 bind can be discovered through axum like a plain TCP listener.
    #[tokio::test]
    async fn the_tls_listener_reports_the_address_it_bound() -> Result<(), TestError> {
        use axum::serve::Listener as _;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_ca, cert, key) = tls_pki(dir.path(), "addr")?;
        let config = api_tls_config(&tls_server_config(Some(&cert), Some(&key)))
            .map_err(|e| format!("a matching pair loads: {e:?}"))?
            .ok_or("TLS is configured")?;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind: {e:?}"))?;
        let bound = tcp
            .local_addr()
            .map_err(|e| format!("bound address: {e:?}"))?;
        let listener = TlsListener::new("API TLS", tcp, config, Duration::from_secs(1), 4)
            .map_err(|e| format!("the listener starts: {e:?}"))?;
        assert_eq!(
            listener
                .local_addr()
                .map_err(|e| format!("local_addr: {e:?}"))?,
            bound
        );
        assert_ne!(bound.port(), 0, "port 0 must resolve to the real port");
        Ok(())
    }

    #[test]
    fn api_tls_refuses_a_cert_without_a_key() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, cert, _) = tls_pki(dir.path(), "only-cert")?;
        let err = tls_startup_error(&tls_server_config(Some(&cert), None))?;
        assert!(
            err.contains(&*cert.to_string_lossy()),
            "names the file: {err}"
        );
        assert!(
            err.contains("--api-tls-key"),
            "names the missing flag: {err}"
        );
        Ok(())
    }

    /// `--api-tls-key` without `--api-tls-cert` is refused the same way.
    #[test]
    fn api_tls_refuses_a_key_without_a_cert() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, _, key) = tls_pki(dir.path(), "only-key")?;
        let err = tls_startup_error(&tls_server_config(None, Some(&key)))?;
        assert!(
            err.contains(&*key.to_string_lossy()),
            "names the file: {err}"
        );
        assert!(
            err.contains("--api-tls-cert"),
            "names the missing flag: {err}"
        );
        Ok(())
    }

    /// A certificate file that does not exist is refused, naming it.
    #[test]
    fn api_tls_refuses_a_missing_cert_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, _, key) = tls_pki(dir.path(), "missing-cert")?;
        let absent = dir.path().join("absent.pem");
        let err = tls_startup_error(&tls_server_config(Some(&absent), Some(&key)))?;
        assert!(
            err.contains(&*absent.to_string_lossy()),
            "names the file: {err}"
        );
        Ok(())
    }

    /// A key file that cannot be read is refused naming the flag, the path
    /// and the reason, by the rule MCP and the metrics endpoint use.
    #[test]
    fn api_tls_names_the_flag_and_reason_for_a_missing_key_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, cert, _) = tls_pki(dir.path(), "missing-key-flag")?;
        let absent = dir.path().join("absent.key");
        let err = tls_startup_error(&tls_server_config(Some(&cert), Some(&absent)))?;
        let want = format!(
            "--api-tls-key: {}: No such file or directory",
            absent.display()
        );
        assert!(err.contains(&want), "want {want:?} in: {err}");
        Ok(())
    }

    /// A key file that does not exist is refused, naming it.
    #[test]
    fn api_tls_refuses_a_missing_key_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, cert, _) = tls_pki(dir.path(), "missing-key")?;
        let absent = dir.path().join("absent.key");
        let err = tls_startup_error(&tls_server_config(Some(&cert), Some(&absent)))?;
        assert!(
            err.contains(&*absent.to_string_lossy()),
            "names the file: {err}"
        );
        Ok(())
    }

    /// A certificate file holding no certificate (here: the key, passed by
    /// mistake) is refused, naming it and saying what is missing.
    #[test]
    fn api_tls_refuses_a_cert_file_with_no_certificate() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, _, key) = tls_pki(dir.path(), "no-cert")?;
        let err = tls_startup_error(&tls_server_config(Some(&key), Some(&key)))?;
        assert!(
            err.contains(&*key.to_string_lossy()),
            "names the file: {err}"
        );
        assert!(
            err.contains("no certificate"),
            "says what is missing: {err}"
        );
        Ok(())
    }

    /// A key file holding no private key (here: the certificate, passed by
    /// mistake) is refused, naming it and saying what is missing.
    #[test]
    fn api_tls_refuses_a_key_file_with_no_private_key() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, cert, _) = tls_pki(dir.path(), "no-key")?;
        // The world-readable check runs first; keep it out of the way.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod: {e:?}"))?;
        }
        let err = tls_startup_error(&tls_server_config(Some(&cert), Some(&cert)))?;
        assert!(
            err.contains(&*cert.to_string_lossy()),
            "names the file: {err}"
        );
        assert!(
            err.contains("no PRIVATE KEY"),
            "says what is missing: {err}"
        );
        Ok(())
    }

    /// A key that is not the certificate's is refused, naming both files.
    #[test]
    fn api_tls_refuses_a_key_that_does_not_match_the_cert() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, cert, _) = tls_pki(dir.path(), "one")?;
        let (_, _, other_key) = tls_pki(dir.path(), "two")?;
        let err = tls_startup_error(&tls_server_config(Some(&cert), Some(&other_key)))?;
        assert!(
            err.contains(&*cert.to_string_lossy()),
            "names the cert: {err}"
        );
        assert!(
            err.contains(&*other_key.to_string_lossy()),
            "names the key: {err}"
        );
        assert!(
            err.contains("does not go with"),
            "says they do not match: {err}"
        );
        Ok(())
    }

    /// A private key any local account can read is refused, as it is for
    /// the HEP listener: it is not private.
    #[cfg(unix)]
    #[test]
    fn api_tls_refuses_a_world_readable_key() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, cert, key) = tls_pki(dir.path(), "world")?;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod: {e:?}"))?;
        let err = tls_startup_error(&tls_server_config(Some(&cert), Some(&key)))?;
        assert!(
            err.contains(&*key.to_string_lossy()),
            "names the file: {err}"
        );
        assert!(
            err.contains("can be read by every user"),
            "says what is wrong: {err}"
        );
        Ok(())
    }

    /// One HTTPS `GET` over a fresh connection, trusting only `ca`.
    ///
    /// # Returns
    ///
    /// `(status, body, the client's own address)`, or the error text when the
    /// handshake or the exchange failed.
    fn https_exchange(
        addr: SocketAddr,
        path: &str,
        ca: &rustls::pki_types::CertificateDer<'static>,
    ) -> Result<(u16, String, SocketAddr), String> {
        use std::io::{Read, Write};
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.clone()).map_err(|e| e.to_string())?;
        let config = rustls::ClientConfig::builder_with_provider(crate::tls_files::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1")
            .map_err(|e| format!("IP name: {e:?}"))?;
        let conn =
            rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
        let sock = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let me = sock.local_addr().map_err(|e| e.to_string())?;
        let mut tls = rustls::StreamOwned::new(conn, sock);
        tls.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .map_err(|e| format!("handshake or write: {e}"))?;
        let mut raw = Vec::new();
        match tls.read_to_end(&mut raw) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
            Err(e) => return Err(format!("read: {e}")),
        }
        let text = String::from_utf8_lossy(&raw);
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| format!("no status line: {text}"))?;
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        Ok((status, body, me))
    }

    /// A bound HTTPS listener for a fresh certificate, and the CA to trust.
    fn tls_listener_for_test(
        dir: &std::path::Path,
    ) -> Result<(ApiListener, rustls::pki_types::CertificateDer<'static>), TestError> {
        let (ca, cert, key) = tls_pki(dir, "serve")?;
        let bind: SocketAddr = "127.0.0.1:0".parse().map_err(|e| format!("addr: {e:?}"))?;
        let listener = prepare_listener(
            bind,
            &make_state().verifier,
            &tls_server_config(Some(&cert), Some(&key)),
        )
        .map_err(|e| format!("a matching pair must start: {e:?}"))?;
        Ok((listener, ca))
    }

    /// A handler behind the HTTPS listener sees the client's real address —
    /// its own port included — as `ConnectInfo`, the value the rate limiter
    /// and the loopback checks key on. A placeholder such as `0.0.0.0:0`, or
    /// the server's own address, fails the equality.
    #[tokio::test(flavor = "multi_thread")]
    async fn api_tls_hands_handlers_the_real_peer_address() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (listener, ca) = tls_listener_for_test(dir.path())?;
        assert!(listener.is_tls());
        let addr = listener.local_addr().map_err(|e| format!("bound: {e:?}"))?;
        // A fallback rather than a route: the route inventories (the
        // coverage and capability matrices, and their tests) read every
        // route registered in this file as one the API serves, and this
        // echo exists only in this test.
        let router = Router::new()
            .fallback(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() });
        let server = tokio::spawn(serve_router(listener, router));
        let (status, body, me) =
            tokio::task::spawn_blocking(move || https_exchange(addr, "/peer", &ca))
                .await
                .map_err(|e| format!("client task: {e:?}"))?
                .map_err(|e| format!("HTTPS exchange: {e:?}"))?;
        server.abort();
        assert_eq!(status, 200);
        assert_eq!(
            body,
            me.to_string(),
            "the handler must see this client's address"
        );
        Ok(())
    }

    /// Plain HTTP on the HTTPS port is not served, and the listener still
    /// serves a TLS client afterwards.
    #[tokio::test(flavor = "multi_thread")]
    async fn api_tls_refuses_plain_http_and_keeps_serving() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (listener, ca) = tls_listener_for_test(dir.path())?;
        let addr = listener.local_addr().map_err(|e| format!("bound: {e:?}"))?;
        let router = Router::new().fallback(|| async { "ok" });
        let server = tokio::spawn(serve_router(listener, router));
        let (plain, (status, body, _)) =
            tokio::task::spawn_blocking(move || -> Result<_, String> {
                use std::io::{Read, Write};
                let mut sock =
                    std::net::TcpStream::connect(addr).map_err(|e| format!("connect: {e:?}"))?;
                sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
                sock.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
                    .map_err(|e| format!("write: {e:?}"))?;
                let mut raw = Vec::new();
                let _ = sock.read_to_end(&mut raw);
                Ok((
                    String::from_utf8_lossy(&raw).into_owned(),
                    https_exchange(addr, "/health", &ca)
                        .map_err(|e| format!("HTTPS after plain HTTP: {e:?}"))?,
                ))
            })
            .await
            .map_err(|e| format!("client task: {e:?}"))??;
        server.abort();
        assert!(
            !plain.contains(" 200 "),
            "plain HTTP must not be served: {plain}"
        );
        assert_eq!((status, body.as_str()), (200, "ok"));
        Ok(())
    }

    /// Slowloris: a client that connects and never sends a ClientHello does
    /// not stall the listener. With a 10 s handshake timeout, a trusting
    /// client connecting after it completes within 2 s — which fails if the
    /// handshake runs inside `accept`, where the silent peer holds it.
    #[tokio::test(flavor = "multi_thread")]
    async fn api_tls_a_silent_client_does_not_stall_the_listener() -> Result<(), TestError> {
        use axum::serve::Listener as _;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (listener, ca) = tls_listener_for_test(dir.path())?;
        let addr = listener.local_addr().map_err(|e| format!("bound: {e:?}"))?;
        let ApiListener { tcp, tls } = listener;
        let tcp = tokio::net::TcpListener::from_std(tcp).map_err(|e| format!("register: {e:?}"))?;
        let mut tls_listener = TlsListener::new(
            "API TLS",
            tcp,
            tls.ok_or("TLS configured")?,
            Duration::from_secs(10),
            API_TLS_MAX_HANDSHAKES,
        )
        .map_err(|e| format!("listener: {e:?}"))?;
        let _silent =
            std::net::TcpStream::connect(addr).map_err(|e| format!("silent connect: {e:?}"))?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let client = tokio::task::spawn_blocking(move || -> Result<_, String> {
            use std::io::Write;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca).map_err(|e| format!("root: {e:?}"))?;
            let config = rustls::ClientConfig::builder_with_provider(crate::tls_files::provider())
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("versions: {e:?}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from("127.0.0.1")
                .map_err(|e| format!("name: {e:?}"))?;
            let conn = rustls::ClientConnection::new(Arc::new(config), name)
                .map_err(|e| format!("client: {e:?}"))?;
            let sock = std::net::TcpStream::connect(addr).map_err(|e| format!("connect: {e:?}"))?;
            let mut tls = rustls::StreamOwned::new(conn, sock);
            // Completing the write completes the handshake.
            tls.write_all(b"x")
                .map_err(|e| format!("handshake: {e:?}"))?;
            Ok(tls)
        });
        let accepted = tokio::time::timeout(Duration::from_secs(2), tls_listener.accept()).await;
        let (_, peer) = accepted
            .map_err(|e| format!("a well-behaved client must be accepted within 2 s: {e:?}"))?;
        assert_eq!(
            peer.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
        drop(client.await);
        Ok(())
    }

    /// How long a test client waits for the server to close a connection it
    /// never speaks on. Only a hang reaches it: the timeouts under test are
    /// 300 ms, or an hour where the test needs one that never passes.
    const CLOSE_CEILING: Duration = Duration::from_secs(60);

    /// Whether a read by a client that never spoke shows the server closed
    /// the connection: end of file, or a reset. Bytes, or a read that timed
    /// out at [`CLOSE_CEILING`], are not a close.
    fn server_closed(outcome: &std::io::Result<usize>) -> bool {
        match outcome {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        }
    }

    /// Connect to `addr`, say nothing, and read once, up to
    /// [`CLOSE_CEILING`].
    ///
    /// # Returns
    ///
    /// The read's outcome, and how long the connection was open.
    async fn silent_client(
        addr: SocketAddr,
    ) -> Result<(std::io::Result<usize>, Duration), TestError> {
        Ok(tokio::task::spawn_blocking(move || -> Result<_, String> {
            use std::io::Read;
            let mut sock =
                std::net::TcpStream::connect(addr).map_err(|e| format!("connect: {e:?}"))?;
            let started = std::time::Instant::now();
            sock.set_read_timeout(Some(CLOSE_CEILING)).ok();
            // A signal meant for another test in this binary interrupts the
            // read without saying anything about the connection: retry it.
            let outcome = loop {
                match sock.read(&mut [0u8; 16]) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    other => break other,
                }
            };
            Ok((outcome, started.elapsed()))
        })
        .await
        .map_err(|e| format!("client task: {e:?}"))??)
    }

    /// A client that never finishes its handshake is dropped once the
    /// handshake timeout passes, rather than holding its task forever.
    ///
    /// The close is the event asserted; the time only from below (not before
    /// the 300 ms). A server that kept the connection is caught at
    /// [`CLOSE_CEILING`], not by the "under 3 s" this test once asserted,
    /// which a stalled host could break.
    #[tokio::test(flavor = "multi_thread")]
    async fn api_tls_a_silent_client_is_dropped_after_the_handshake_timeout()
    -> Result<(), TestError> {
        const HANDSHAKE: Duration = Duration::from_millis(300);
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (listener, _ca) = tls_listener_for_test(dir.path())?;
        let addr = listener.local_addr().map_err(|e| format!("bound: {e:?}"))?;
        let ApiListener { tcp, tls } = listener;
        let tcp = tokio::net::TcpListener::from_std(tcp).map_err(|e| format!("register: {e:?}"))?;
        let _tls_listener = TlsListener::new(
            "API TLS",
            tcp,
            tls.ok_or("TLS configured")?,
            HANDSHAKE,
            API_TLS_MAX_HANDSHAKES,
        )
        .map_err(|e| format!("listener: {e:?}"))?;
        let (outcome, open_for) = silent_client(addr).await?;
        assert!(
            server_closed(&outcome),
            "the server must close a silent connection: {outcome:?} after {open_for:?}"
        );
        assert!(
            open_for >= HANDSHAKE,
            "closed after {open_for:?}, before the {HANDSHAKE:?} handshake timeout"
        );
        Ok(())
    }

    /// Past the handshake cap a new connection is closed at once, while the
    /// connection holding the slot is still waiting out its (hour-long)
    /// timeout.
    ///
    /// No clock is read: the second connection can only be closed by the
    /// shedding, because its own handshake timeout is an hour, so a
    /// listener that did not shed is caught at [`CLOSE_CEILING`]. The holder
    /// takes the one slot first because the accept loop takes connections
    /// in the order the kernel completed them and takes a slot as it
    /// accepts; the 200 ms sleep this test had before the second connect is
    /// not needed for that.
    #[tokio::test(flavor = "multi_thread")]
    async fn api_tls_sheds_connections_past_the_handshake_cap() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (listener, _ca) = tls_listener_for_test(dir.path())?;
        let addr = listener.local_addr().map_err(|e| format!("bound: {e:?}"))?;
        let ApiListener { tcp, tls } = listener;
        let tcp = tokio::net::TcpListener::from_std(tcp).map_err(|e| format!("register: {e:?}"))?;
        let _tls_listener = TlsListener::new(
            "API TLS",
            tcp,
            tls.ok_or("TLS configured")?,
            Duration::from_secs(3600),
            1,
        )
        .map_err(|e| format!("listener: {e:?}"))?;
        let holder =
            std::net::TcpStream::connect(addr).map_err(|e| format!("holder connect: {e:?}"))?;
        let (outcome, open_for) = silent_client(addr).await?;
        assert!(
            server_closed(&outcome),
            "a connection past the cap must be closed: {outcome:?} after {open_for:?}"
        );
        drop(holder);
        Ok(())
    }

    /// End of file from a client that never spoke is the server's close.
    #[test]
    fn a_read_of_nothing_is_the_servers_close() {
        assert!(server_closed(&Ok(0)), "end of file is a close");
    }

    /// A reset is the server's close too.
    #[test]
    fn a_reset_is_the_servers_close() {
        assert!(
            server_closed(&Err(std::io::ErrorKind::ConnectionReset.into())),
            "a reset is a close"
        );
    }

    /// Bytes are not a close: the server answered.
    #[test]
    fn bytes_are_not_the_servers_close() {
        assert!(!server_closed(&Ok(7)), "bytes are an answer, not a close");
    }

    /// A read that timed out is not a close: the server kept the connection.
    #[test]
    fn a_timed_out_read_is_not_the_servers_close() {
        for kind in [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut] {
            assert!(
                !server_closed(&Err(kind.into())),
                "{kind:?} means the connection was kept"
            );
        }
    }

    /// A matching pair starts: the listener binds and reports its address.
    #[test]
    fn api_tls_accepts_a_matching_pair() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, cert, key) = tls_pki(dir.path(), "good")?;
        let bind: SocketAddr = "127.0.0.1:0".parse().map_err(|e| format!("addr: {e:?}"))?;
        let listener = prepare_listener(
            bind,
            &make_state().verifier,
            &tls_server_config(Some(&cert), Some(&key)),
        )
        .map_err(|e| format!("a matching pair must start: {e:?}"))?;
        assert_ne!(
            listener
                .local_addr()
                .map_err(|e| format!("bound: {e:?}"))?
                .port(),
            0
        );
        Ok(())
    }

    use crate::test_utils::build_sip_message as build_sip;

    /// Insert three INVITE dialogs (`call-0..2@test`, users `user0..2`)
    /// into the state's dialog store.
    fn populate_dialogs(state: &ApiState) -> Result<(), TestError> {
        let mut ds = state.dialog_store.write();
        let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("valid fixture timestamp")?;
        let localhost = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

        for i in 0..3 {
            let raw = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    &format!("From: <sip:user{i}@example.com>;tag=t{i}"),
                    "To: <sip:bob@example.com>",
                    &format!("Call-ID: call-{i}@test"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            let msg = crate::sip::parser::parse_sip(
                &raw,
                ts,
                localhost,
                localhost,
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?;
            ds.process_message(msg);
        }
        Ok(())
    }

    /// Build a test request with the ConnectInfo extension set to localhost.
    pub(super) fn test_request(uri: &str) -> Result<Request<Body>, TestError> {
        let mut req = Request::builder()
            .uri(uri)
            .body(Body::empty())
            .map_err(|e| format!("build request: {e:?}"))?;
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            12345,
        )));
        Ok(req)
    }

    /// Build a test request with custom headers and ConnectInfo.
    pub(super) fn test_request_with_header(
        uri: &str,
        header_name: &str,
        header_value: &str,
    ) -> Result<Request<Body>, TestError> {
        let mut req = Request::builder()
            .uri(uri)
            .header(header_name, header_value)
            .body(Body::empty())
            .map_err(|e| format!("build request: {e:?}"))?;
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            12345,
        )));
        Ok(req)
    }

    /// Collect a response `Body` into a UTF-8 `String`.
    pub(super) async fn body_to_string(body: Body) -> Result<String, TestError> {
        let bytes = body
            .collect()
            .await
            .map_err(|e| format!("collect body: {e:?}"))?
            .to_bytes();
        Ok(String::from_utf8(bytes.to_vec()).map_err(|e| format!("utf8: {e:?}"))?)
    }

    // ── GET /v1/hep/senders ──────────────────────────────────────────────

    /// A listener's roster on a frozen clock: senders 7 and 9 admitted, one
    /// address refused for a wrong key.
    #[cfg(feature = "hep")]
    fn hep_roster_fixture() -> Result<crate::capture::hep_roster::HepRoster, TestError> {
        use crate::capture::hep_roster::{
            HepRefusal, HepRoster, RosterState, SenderTrust, hep_source_label,
        };
        let t = std::time::Instant::now();
        let wall = chrono::DateTime::parse_from_rfc3339("2026-09-21T12:00:00Z")
            .map(|w| w.with_timezone(&chrono::Utc))
            .unwrap_or_default();
        let mut state = RosterState::new(
            SenderTrust::SharedSecretPlain,
            4096,
            std::time::Duration::from_secs(30),
            t,
            wall,
        );
        for (id, peer, n) in [(7, "192.0.2.7", 3), (9, "192.0.2.9", 2)] {
            let peer: IpAddr = peer.parse().map_err(|e| format!("literal: {e:?}"))?;
            for _ in 0..n {
                state.admitted(Some(id), peer, &hep_source_label(Some(id), peer), t);
            }
        }
        let bad: IpAddr = "203.0.113.66"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        state.refused(HepRefusal::AuthMismatch, bad, t);
        let frozen = t + std::time::Duration::from_secs(40);
        Ok(HepRoster::with_clock(state, Arc::new(move || frozen)))
    }

    /// A state whose capture meter carries `roster`, as a live `-L` run's does.
    #[cfg(feature = "hep")]
    fn state_with_roster(roster: crate::capture::hep_roster::HepRoster) -> ApiState {
        let (_tx, rx) = crate::capture::channel::packet_channel(8);
        let meter = rx.meter();
        assert!(meter.attach_hep_roster(roster), "fresh meter");
        ApiState {
            capture_meter: Some(meter),
            ..make_state()
        }
    }

    /// The route answers with the roster the listener hung on the meter.
    #[cfg(feature = "hep")]
    #[tokio::test]
    async fn hep_senders_returns_the_listeners_roster() -> Result<(), TestError> {
        let app = build_router(state_with_roster(hep_roster_fixture()?));
        let resp = app
            .oneshot(test_request("/v1/hep/senders")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("json: {e:?}"))?;
        assert_eq!(body["listening"], true);
        assert_eq!(body["trust"], "shared_secret_plain");
        assert_eq!(body["senders"][0]["source"], "hep:7@192.0.2.7");
        assert_eq!(body["senders"][0]["packets"], 3);
        assert_eq!(
            body["senders"][0]["silent"], true,
            "40s idle past a 30s threshold"
        );
        assert_eq!(body["senders"][1]["source"], "hep:9@192.0.2.9");
        assert_eq!(body["refused_sources"][0]["peer"], "203.0.113.66");
        assert_eq!(body["refused_by_reason"]["auth_mismatch"], 1);
        Ok(())
    }

    /// `?limit=` caps each list, never the totals beside it.
    #[cfg(feature = "hep")]
    #[tokio::test]
    async fn hep_senders_limit_caps_the_rows_and_not_the_totals() -> Result<(), TestError> {
        let app = build_router(state_with_roster(hep_roster_fixture()?));
        let resp = app
            .oneshot(test_request("/v1/hep/senders?limit=1")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("json: {e:?}"))?;
        assert_eq!(body["senders"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["senders_tracked"], 2);
        Ok(())
    }

    /// A run with no HEP listener answers 200 with `listening: false` and a
    /// note, rather than an empty roster that reads as "nobody is sending".
    #[cfg(feature = "hep")]
    #[tokio::test]
    async fn hep_senders_without_a_listener_says_nothing_is_listening() -> Result<(), TestError> {
        let app = build_router(make_state());
        let resp = app
            .oneshot(test_request("/v1/hep/senders")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("json: {e:?}"))?;
        assert_eq!(body["listening"], false);
        assert!(
            body["note"]
                .as_str()
                .is_some_and(|n| n.contains("no HEP listener")),
            "{body}"
        );
        Ok(())
    }

    /// `GET /health` returns 200 with the literal body "ok".
    #[tokio::test]
    async fn health_check_returns_ok() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let req = test_request("/health")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        assert_eq!(body, "ok");
        Ok(())
    }

    // ── capabilities (PAR3: server_capabilities on REST) ──────────────

    /// `GET /v1/capabilities` reports the build's compiled feature set, so a
    /// program can discover what this sipnab can do before it asks and reads a
    /// mid-integration refusal as a dead end.
    #[tokio::test]
    async fn capabilities_reports_the_compiled_feature_set() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/capabilities")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
        let features: Vec<String> = parsed["features"]
            .as_array()
            .ok_or("features array")?
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or("string"))
            .collect::<Result<_, _>>()?;
        // The `api` feature is on in the build that serves this route.
        assert!(features.contains(&"api".to_string()));
        Ok(())
    }

    /// The feature list REST reports IS the one canonical `compiled_features()`
    /// the CLI `--version` and the MCP `server_capabilities` also derive from,
    /// so no two surfaces can claim different builds of the same binary.
    #[tokio::test]
    async fn capabilities_features_are_the_canonical_list() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/capabilities")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        let mut got: Vec<String> = parsed["features"]
            .as_array()
            .ok_or("array")?
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or("string"))
            .collect::<Result<_, _>>()?;
        got.sort();
        let mut want: Vec<String> = crate::cli::compiled_features()
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        want.sort();
        assert_eq!(got, want);
        Ok(())
    }

    /// `GET /v1/capabilities` names the libpcap this process runs — the same
    /// report `--version` and MCP `server_capabilities` give, from the one
    /// `capture::libpcap::running` — so a client can learn whether the library
    /// behind this server names netmap without shell access to run `strings`.
    #[tokio::test]
    async fn capabilities_reports_the_running_libpcap() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/capabilities")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        let want = crate::capture::libpcap::running();
        assert_eq!(parsed["libpcap"]["banner"], want.banner.as_str());
        assert_eq!(
            parsed["libpcap"]["version"],
            serde_json::json!(want.version)
        );
        assert_eq!(
            parsed["libpcap"]["named_backends"],
            serde_json::json!(want.named_backends)
        );
        Ok(())
    }

    /// The conversion carries every field, driven by the published musl
    /// banner so `named_backends` is non-empty: the host running this test
    /// links a distribution libpcap that names none, and a conversion that
    /// dropped the list would pass against it.
    #[test]
    fn the_libpcap_component_carries_what_the_banner_names() -> Result<(), TestError> {
        let report = crate::capture::libpcap::parse_banner(
            "libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap)",
        );
        assert_eq!(
            serde_json::to_value(schema::Libpcap::from(&report))
                .map_err(|e| format!("serializes: {e:?}"))?,
            serde_json::json!({
                "banner": "libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap)",
                "version": "1.10.6",
                "named_backends": ["netmap"],
            })
        );
        Ok(())
    }

    /// The response carries the REST opt-ins the operator set, so a client can
    /// tell a capability this build lacks from one this run did not turn on. A
    /// state built without `--api-allow-relay-query` reports it off.
    #[tokio::test]
    async fn capabilities_reports_the_relay_opt_in() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/capabilities")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["runtime"]["api_allow_relay_query"], false);
        Ok(())
    }

    /// `GET /v1/dialogs` returns 200 with all three seeded dialogs and the
    /// pagination envelope.
    #[tokio::test]
    async fn list_dialogs_returns_json_array() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let req = test_request("/v1/dialogs")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert!(parsed["dialogs"].is_array());
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 3);
        assert_eq!(parsed["total"], 3);
        Ok(())
    }

    /// `GET /v1/dialogs/:call_id` returns 200 with the matching dialog's
    /// full JSON.
    #[tokio::test]
    async fn get_dialog_by_call_id() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let req = test_request("/v1/dialogs/call-1@test")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["call_id"], "call-1@test");
        Ok(())
    }

    /// An unknown Call-ID yields 404 Not Found.
    #[tokio::test]
    async fn get_nonexistent_dialog_returns_404() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let req = test_request("/v1/dialogs/does-not-exist")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    /// SIP the port gate excluded is on `/v1/stats`, under the SAME names MCP
    /// `capture_status` uses, and the busiest ports come with it.
    ///
    /// The loss this catches is the largest one this project has measured: on
    /// the corpus, 2,311 dialogs against 3,712 real -- 37.7% gone, because a
    /// third of the SIP never touches 5060/5061. Nothing was dropped and
    /// nothing failed to decode, so `capture_quality` is clean and
    /// `dialogs.total` reads as "how much was there". A capture missing a third
    /// of its calls renders identically to one that only had two-thirds.
    ///
    /// The ports travel with the count because the answer has to name its own
    /// remedy: they are literally what an operator writes into `--portrange`.
    /// A bare number tells a reader something is wrong and not where to look.
    ///
    /// Driven through the REAL gate rather than by poking the tally, so this
    /// also proves the endpoint reads the counter the pipeline actually writes.
    /// `serial`, because that counter is process-global and shared with every
    /// other test in this binary.
    #[tokio::test]
    #[serial_test::serial(portrange_skips)]
    async fn stats_reports_sip_the_port_gate_excluded_and_where_it_was() -> Result<(), TestError> {
        use crate::capture::parse::TransportProto;

        crate::pipeline::reset_portrange_skips();

        let app = build_router(make_state());
        let stats = |app: axum::Router| async move {
            let body = body_to_string(
                app.oneshot(test_request("/v1/stats")?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?
                    .into_body(),
            )
            .await?;
            Ok::<Value, TestError>(
                serde_json::from_str::<Value>(&body).map_err(|e| format!("valid JSON: {e:?}"))?,
            )
        };

        let v = stats(app.clone()).await?;
        // Present at ZERO. A key that shows up only on a bad capture is a key
        // no client learns exists, and a dashboard cannot ask for a field it
        // has never seen.
        for key in [
            "unanalysed_sip_messages",
            "unanalysed_busiest_ports",
            "unanalysed_websocket_messages",
            "unanalysed_websocket_ports",
        ] {
            assert!(v.get(key).is_some(), "`{key}` missing from /v1/stats: {v}");
        }
        assert_eq!(v["unanalysed_sip_messages"], 0);
        assert!(
            v["unanalysed_busiest_ports"]
                .as_array()
                .ok_or("array")?
                .is_empty()
        );

        // One OPTIONS to a SIP service on 8090, with the gate set to 5060-5061.
        // The pipeline recognizes it as SIP, declines it, and counts it.
        let sip = b"OPTIONS sip:probe@test SIP/2.0\r\nCall-ID: oor@test\r\nCSeq: 1 OPTIONS\r\n\r\n";
        let pp = crate::capture::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("ts")?,
            src_addr: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 41000,
            dst_port: 8090,
            transport: TransportProto::Udp,
            payload: sip.to_vec().into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        };
        let gated = crate::pipeline::PipelineOptions {
            sip_portrange: Some((5060, 5061)),
            ..Default::default()
        };
        let mut decrypt = crate::pipeline::MediaDecrypt::default();
        let mut heuristic = crate::rtp::heuristic::RtpHeuristic::default();
        let action = crate::pipeline::classify_packet(&pp, &mut heuristic, &gated, &mut decrypt);
        assert!(
            matches!(action, crate::pipeline::PacketAction::None),
            "the gate must still skip -- --portrange means what it says"
        );

        let v = stats(app).await?;
        assert_eq!(
            v["unanalysed_sip_messages"], 1,
            "the skipped SIP did not reach the response: {v}"
        );
        assert_eq!(
            v["unanalysed_busiest_ports"][0]["port"], 8090,
            "the count arrived without the port an operator needs. The service \
             port is a request's DESTINATION, not the ephemeral client port: {v}"
        );
        assert_eq!(v["unanalysed_busiest_ports"][0]["messages"], 1);

        crate::pipeline::reset_portrange_skips();
        Ok(())
    }

    /// The declined-work count is on `/v1/stats`, present at zero, and moves
    /// when a media-creating command goes past.
    ///
    /// Zero is the assertion that matters most here. A key that appears only
    /// once something has gone wrong is a key no client learns exists, and a
    /// dashboard cannot ask about a field it has never seen. The second half
    /// then proves the key is wired to the tally rather than to the literal 0
    /// that would satisfy the first half on its own.
    #[tokio::test]
    async fn stats_reports_declined_work_at_zero_and_when_it_happens() -> Result<(), TestError> {
        let before = crate::relay::media_creating_commands_seen();

        let app = build_router(make_state());
        let parsed: Value = serde_json::from_str(
            &body_to_string(
                app.clone()
                    .oneshot(test_request("/v1/stats")?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?
                    .into_body(),
            )
            .await?,
        )
        .map_err(|e| format!("valid JSON: {e:?}"))?;
        // `>= before`, not `== before`: the tally is process-global and only
        // grows (no test resets it), so a concurrent note between reading
        // `before` and the handler reading it again can only raise it. An
        // `==` here raced exactly that and turned a sibling test's CI run red.
        // The second half below proves the key is WIRED, not a literal zero.
        let at_rest = parsed["caveats"]["media_creating_commands"]
            .as_u64()
            .ok_or("declined work is a number on every response")?;
        assert!(
            at_rest >= before,
            "the count must be present on an ordinary response and cannot have \
             dropped below {before}: {}",
            parsed["caveats"]
        );

        // The tally is process-global and shared with every other test in this
        // binary, so this asserts a DELTA rather than an absolute -- an exact
        // figure here would be true only until the next test ran.
        crate::relay::note_media_creating_command();

        let parsed: Value = serde_json::from_str(
            &body_to_string(
                app.oneshot(test_request("/v1/stats")?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?
                    .into_body(),
            )
            .await?,
        )
        .map_err(|e| format!("valid JSON: {e:?}"))?;
        let after = parsed["caveats"]["media_creating_commands"]
            .as_u64()
            .ok_or("the count is a number")?;
        assert!(
            after > before,
            "a media-creating command went past and the count did not move \
             ({before} -> {after}); the key is wired to nothing"
        );
        Ok(())
    }

    /// `GET /v1/th-mappings` lists the held topology-hiding mappings with
    /// their state, narrowed by Call-ID (either side) and by state, and
    /// refuses a state it does not know with 400 naming the real ones.
    #[cfg(all(feature = "hep", feature = "tls"))]
    #[tokio::test]
    async fn th_mappings_route_lists_the_held_mappings() -> Result<(), TestError> {
        use crate::sip::th_mapping::ThMapping;
        let state = make_state();
        let (mut ds, caller, hidden) = crate::test_utils::th_hidden_call_store("right", None)?;
        let now = chrono::Utc::now();
        for (a, b) in [
            (caller.as_str(), hidden.as_str()),
            ("waiting@example.com", "DLGCH_waiting"),
        ] {
            ds.apply_th_mapping(
                Ok(ThMapping {
                    caller_call_id: a.into(),
                    callee_call_id: b.into(),
                }),
                now,
            );
        }
        *state.dialog_store.write() = ds;
        let get = |uri: String| {
            let state = state.clone();
            async move {
                let resp = build_router(state)
                    .oneshot(test_request(&uri)?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                let status = resp.status();
                let body = body_to_string(resp.into_body()).await?;
                Ok::<_, TestError>((status, body))
            }
        };
        let (status, body) = get("/v1/th-mappings".into()).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body)?;
        assert_eq!(v["total_matched"], 2, "{v}");
        assert_eq!(v["mappings"][0]["state"], "pending", "{v}");
        assert_eq!(v["mappings"][1]["state"], "joined", "{v}");
        assert_eq!(v["mappings"][1]["callee_call_id"], hidden.as_str(), "{v}");
        assert_eq!(v["counts"]["held"], 2, "{v}");
        assert_eq!(v["th_callid"]["mapped"], 1, "{v}");
        let (_, body) = get(format!("/v1/th-mappings?call_id={hidden}")).await?;
        let v: Value = serde_json::from_str(&body)?;
        assert_eq!(v["total_matched"], 1, "{v}");
        assert_eq!(v["call_id"], hidden.as_str(), "{v}");
        let (_, body) = get("/v1/th-mappings?state=pending&limit=1".into()).await?;
        let v: Value = serde_json::from_str(&body)?;
        assert_eq!(v["total_matched"], 1, "{v}");
        assert_eq!(
            v["mappings"][0]["caller_call_id"], "waiting@example.com",
            "{v}"
        );
        let (status, body) = get("/v1/th-mappings?state=stuck".into()).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("conflict, pending, joined"), "{body}");
        Ok(())
    }

    /// `GET /v1/stats` counts the hidden legs by topology-hiding status, the
    /// same `th_callid` object MCP `capture_status` returns: a wrong secret
    /// shows as `undecodable`, and `undecoded_with_peer` says the caller leg
    /// WAS captured, which points at the secret rather than the capture.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn stats_counts_hidden_legs_by_th_status() -> Result<(), TestError> {
        let state = make_state();
        let (ds, _, _) = crate::test_utils::th_hidden_call_store("right", Some("wrong"))?;
        *state.dialog_store.write() = ds;
        let resp = build_router(state)
            .oneshot(test_request("/v1/stats")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK, "/v1/stats answers");
        let body = body_to_string(resp.into_body()).await?;
        let v: Value = serde_json::from_str(&body).map_err(|e| format!("JSON: {e:?}"))?;
        let t = &v["th_callid"];
        for (key, want) in [
            ("decoded", 0),
            ("no_secret", 0),
            ("undecodable", 1),
            ("unmatched", 0),
            ("mapped", 0),
            ("conflict", 0),
            ("undecoded_with_peer", 1),
        ] {
            assert_eq!(t[key], want, "th_callid.{key}: {v}");
        }
        Ok(())
    }

    /// `GET /v1/relay/stats/polled` returns the reading the operator's
    /// `--relay-stats-interval` poll obtained, with no relay access and no
    /// `--api-allow-relay-query`: reading it transmits nothing. Without a
    /// poll it says so.
    #[tokio::test]
    async fn relay_stats_polled_returns_the_polls_reading() -> Result<(), TestError> {
        use crate::output::relay_polled::{PolledReading, PolledStore};
        use crate::stats_vocab::{relay_reported, resolve_for_wire};
        let get = |state: ApiState| async move {
            let resp = build_router(state)
                .oneshot(test_request("/v1/relay/stats/polled")?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            let status = resp.status();
            let body = body_to_string(resp.into_body()).await?;
            Ok::<_, TestError>((status, body))
        };
        let (status, body) = get(make_state()).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body)?;
        assert_eq!(v["outcome"], "not_polling", "{v}");

        let store = Arc::new(PolledStore::default());
        store.start(5);
        store.record(PolledReading {
            wire: resolve_for_wire(&relay_reported(&[(
                "sessions".to_string(),
                "3".to_string(),
            )])),
            relay: "relay at 192.0.2.10:22222".to_string(),
            obtained_at: chrono::Utc::now(),
        });
        let mut state = make_state();
        state.relay_query.polled = Some(Arc::clone(&store));
        assert!(
            state.relay_query.relay.is_none() && state.relay_query.permit.is_none(),
            "the reading needs no relay access"
        );
        let (status, body) = get(state).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body)?;
        assert_eq!(v["outcome"], "ok", "{v}");
        assert_eq!(v["origin"], "polled", "{v}");
        assert_eq!(v["interval_secs"], 5, "{v}");
        assert_eq!(v["statistics"][0]["name"], "sessions", "{v}");
        assert_eq!(v["statistics"][0]["tier"], "relay_reported", "{v}");
        Ok(())
    }

    /// `GET /v1/stats` returns 200 with dialogs/streams/timing objects and
    /// correct dialog totals.
    #[tokio::test]
    async fn stats_reports_the_topology_hiding_mapping_counts() -> Result<(), TestError> {
        use crate::sip::th_mapping::{EventRefusal, ThMapping};
        let state = make_state();
        {
            let mut ds = state.dialog_store.write();
            let now = chrono::Utc::now();
            let m = |caller: &str, callee: &str| {
                Ok(ThMapping {
                    caller_call_id: caller.into(),
                    callee_call_id: callee.into(),
                })
            };
            ds.apply_th_mapping(m("a@example.com", "DLGCH_a"), now);
            ds.apply_th_mapping(m("a@example.com", "DLGCH_a"), now);
            ds.apply_th_mapping(m("b@example.com", "DLGCH_b"), now);
            ds.apply_th_mapping(m("b@example.com", "DLGCH_other"), now);
            ds.apply_th_mapping(Err(EventRefusal::NotJson), now);
        }
        let resp = build_router(state)
            .oneshot(test_request("/v1/stats")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK, "/v1/stats answers");
        let body = body_to_string(resp.into_body()).await?;
        let v: Value = serde_json::from_str(&body).map_err(|e| format!("JSON: {e:?}"))?;
        let t = &v["th_mappings"];
        for (key, want) in [
            ("accepted", 2),
            ("duplicate", 1),
            ("conflict", 1),
            ("malformed", 1),
            ("refused_full", 0),
            ("expired", 0),
            ("held", 2),
            ("pending", 2),
        ] {
            assert_eq!(t[key], want, "th_mappings.{key}: {v}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn stats_endpoint_returns_expected_fields() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let req = test_request("/v1/stats")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 2);
        assert!(parsed["dialogs"].is_object());
        assert!(parsed["streams"].is_object());
        assert!(parsed["timing"].is_object());
        assert_eq!(parsed["dialogs"]["total"], 3);
        assert!(parsed["dialogs"]["active"].is_number());
        assert!(
            parsed["dialogs"]["in_call"].is_number(),
            "the concurrent-call figure must be its own key, not left to be \
             inferred from dialogs.active: {parsed}"
        );
        assert!(parsed["streams"]["orphaned"].is_number());
        Ok(())
    }

    /// `/v1/stats` carries a capture-quality block naming the three losses
    /// separately, plus the one flag that says whether the counts above
    /// describe the whole capture.
    ///
    /// Present on every response, including a clean one. A block that
    /// appeared only when something had gone wrong would be a block no
    /// client learns exists, and the client here is frequently an agent that
    /// cannot ask a follow-up question.
    #[tokio::test]
    async fn stats_reports_capture_quality_separately() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/stats")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        let q = &parsed["capture_quality"];
        assert!(q.is_object(), "capture_quality missing from {body}");
        for field in [
            "kernel_dropped_packets",
            "interface_dropped_packets",
            "unwritten_packets",
            "invalid_timestamps",
            // Frames that arrived intact and decoded to nothing. A zero
            // dialog count means opposite things with and without this.
            "undecodable_frames",
            // A snaplen cut these short: they arrived, and the payload did
            // not. Distinct from loss, and from a decode failure.
            "snapped_frames",
            // The first fragment of a datagram arrived and the rest never
            // did (issue #926): a SIP request lost to a port-based capture
            // filter, which no other count here showed.
            "incomplete_ip_datagrams",
            // Encrypted SIP is in no dialog: zero dialogs beside a number here
            // is not a quiet network.
            "undecrypted_tls_records",
            // About the NETWORK, not the capture: STUN/TURN transactions sent
            // with no reply. An agent reading a one-way-audio complaint needs
            // this, and it used to exist only as a log line.
            "unanswered_nat_requests",
            // Also about the NETWORK: a relay torn down mid-call, which has no
            // other symptom anywhere — no SIP message says the media stopped.
            "lapsed_turn_allocations",
            // How much audio was ON those relays when they were torn down. One
            // lapsed allocation carrying nothing and one carrying four calls
            // rendered identically until relayed media became attributable.
            "lapsed_turn_allocation_streams",
            // Two ICE agents that both claimed to be controlling. ICE can
            // resolve it; a fleet where it happens constantly is misconfigured
            // whether or not any single call survived it.
            "ice_role_conflicts",
        ] {
            assert!(
                q[field].is_u64(),
                "capture_quality.{field} must be a count, got {:?}",
                q[field]
            );
        }
        assert!(
            q["degraded"].is_boolean(),
            "capture_quality.degraded must be a boolean, got {:?}",
            q["degraded"]
        );
        Ok(())
    }

    /// With a static key configured, a request without credentials gets 401.
    #[tokio::test]
    async fn auth_missing_key_returns_401() -> Result<(), TestError> {
        let state = make_state_with_key("secret-key");
        let app = build_router(state);

        let req = test_request("/v1/dialogs")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    /// Routes that answer without credentials, each by design.
    ///
    /// `/health` is a liveness probe a load balancer calls with no key.
    const UNAUTHENTICATED_ROUTES: &[&str] = &["/health"];

    /// CWE-862 (docs/assurance-case.md): every documented REST operation
    /// refuses a request that carries no credentials, except the routes in
    /// [`UNAUTHENTICATED_ROUTES`]. The operations come from the OpenAPI
    /// document, which `openapi_contract_test` proves lists exactly the routes
    /// `build_router` serves, so a route added later is swept with the rest.
    #[tokio::test]
    async fn every_rest_route_refuses_a_request_without_credentials() -> Result<(), TestError> {
        let doc: serde_json::Value =
            serde_json::from_str(&openapi_json()).map_err(|e| format!("openapi: {e:?}"))?;
        let paths = doc["paths"]
            .as_object()
            .ok_or("the document declares paths")?;
        let mut swept = 0usize;
        let mut open = Vec::new();
        for (path, item) in paths {
            let item = item.as_object().ok_or("a path item is an object")?;
            for method in ["get", "put", "post", "delete", "patch"] {
                if !item.contains_key(method) {
                    continue;
                }
                // A placeholder for every `{param}`: authentication must be
                // decided before the parameter is looked at.
                let mut uri = String::new();
                for segment in path.split('/') {
                    if !uri.is_empty() || path.starts_with('/') {
                        uri.push('/');
                    }
                    if segment.starts_with('{') && segment.ends_with('}') {
                        uri.push_str("x1");
                    } else {
                        uri.push_str(segment);
                    }
                }
                let uri = uri.replacen("//", "/", 1);
                let mut req = Request::builder()
                    .method(method.to_ascii_uppercase().as_str())
                    .uri(&uri)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .map_err(|e| format!("build {method} {uri}: {e:?}"))?;
                req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    12345,
                )));
                let app = build_router(make_state_with_key("secret-key"));
                let status = app
                    .oneshot(req)
                    .await
                    .map_err(|e| format!("oneshot {method} {uri}: {e:?}"))?
                    .status();
                swept += 1;
                // The document tells a client what to send: a route that wants
                // a credential says so, and one that does not says nothing.
                let declared = item[method]["security"]
                    .as_array()
                    .is_some_and(|s| !s.is_empty());
                if declared != (status == StatusCode::UNAUTHORIZED) {
                    open.push(format!(
                        "{} {path} -> {status}, security declared: {declared}",
                        method.to_ascii_uppercase()
                    ));
                }
                let exempt = UNAUTHENTICATED_ROUTES.contains(&path.as_str());
                if exempt == (status == StatusCode::UNAUTHORIZED) {
                    open.push(format!(
                        "{} {path} -> {status}",
                        method.to_ascii_uppercase()
                    ));
                }
            }
        }
        assert!(
            swept > 30,
            "the sweep reached the documented routes: {swept}"
        );
        assert!(
            open.is_empty(),
            "routes that did not answer 401 without credentials, an exempt route that did, or a \
             route whose documented security says otherwise:\n{}",
            open.join("\n")
        );
        Ok(())
    }

    /// The document names the token version the program mints and accepts.
    #[test]
    fn the_document_names_the_token_version_sipnab_mints() -> Result<(), TestError> {
        let token = crate::auth::mint(
            crate::test_material::key_bytes("openapi-token-version"),
            "reader",
            4_102_444_800,
            crate::auth::AUDIENCE_API,
            crate::auth::SCOPE_FULL,
        );
        let version = token.split('.').next().ok_or("a version")?;
        let doc: Value = serde_json::from_str(&openapi_json())?;
        let bearer = doc["components"]["securitySchemes"]["bearer"]["description"]
            .as_str()
            .ok_or("the scheme is described")?;
        assert!(bearer.contains(&format!("`{version}.`")), "{bearer}");
        Ok(())
    }

    /// A query value of the wrong type is a problem document like every other
    /// refusal, and the document declares the 400 on every operation.
    #[tokio::test]
    async fn a_query_value_of_the_wrong_type_is_a_problem_document() -> Result<(), TestError> {
        for uri in ["/v1/dialogs?limit=abc", "/v1/streams?limit=-1"] {
            let resp = build_router(make_state())
                .oneshot(test_request(uri)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(
                resp.headers()["content-type"],
                "application/problem+json",
                "{uri}"
            );
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| format!("body: {e:?}"))?
                .to_bytes();
            let problem: Value = serde_json::from_slice(&bytes)?;
            assert!(
                problem["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("limit")),
                "it names the parameter: {problem}"
            );
        }
        let doc: Value = serde_json::from_str(&openapi_json())?;
        for (path, item) in doc["paths"].as_object().ok_or("paths")? {
            for (method, operation) in item.as_object().ok_or("an item")? {
                for status in ["400", "403", "408"] {
                    assert!(
                        operation["responses"][status].is_object(),
                        "{method} {path} does not declare {status}"
                    );
                }
            }
        }
        Ok(())
    }

    /// A client that asks before it sends, with a declared length over the
    /// limit, is refused with the body unread: the first read is what answers
    /// `Expect: 100-continue`.
    #[tokio::test]
    async fn a_body_declared_over_the_limit_is_never_asked_for() -> Result<(), TestError> {
        struct Unread(Arc<std::sync::atomic::AtomicBool>);
        impl futures_core::Stream for Unread {
            type Item = Result<axum::body::Bytes, std::io::Error>;
            fn poll_next(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
                std::task::Poll::Ready(None)
            }
        }
        let read = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut req = test_post_with_key("/v1/persistence", "", GATE_KEY)?;
        req.headers_mut()
            .insert("content-length", "1048577".parse()?);
        req.headers_mut().insert("expect", "100-continue".parse()?);
        *req.body_mut() = Body::from_stream(Unread(Arc::clone(&read)));
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        let resp = build_router(make_state_with_gate(&gate))
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "the declared length is one byte over the limit"
        );
        assert!(
            !read.load(std::sync::atomic::Ordering::Relaxed),
            "the refused body was read"
        );
        Ok(())
    }

    /// The correct static Bearer key authenticates and gets 200.
    #[tokio::test]
    async fn auth_correct_key_returns_200() -> Result<(), TestError> {
        let state = make_state_with_key("secret-key");
        populate_dialogs(&state)?;
        let app = build_router(state);

        let req = test_request_with_header("/v1/dialogs", "Authorization", "Bearer secret-key")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        Ok(())
    }

    /// The auth-scheme is case-insensitive ([RFC 7235 section 2.1](https://www.rfc-editor.org/rfc/rfc7235.html#section-2.1)), so a
    /// lowercase `bearer` prefix on an otherwise-correct key authenticates.
    /// The scheme match compared `Bearer` case-sensitively, so a spec-legal
    /// `bearer <token>` client (the standalone metrics server's Basic check is
    /// already case-insensitive) was rejected with 401.
    #[tokio::test]
    async fn auth_lowercase_bearer_scheme_returns_200() -> Result<(), TestError> {
        let state = make_state_with_key("secret-key");
        populate_dialogs(&state)?;
        let app = build_router(state);

        let req = test_request_with_header("/v1/dialogs", "Authorization", "bearer secret-key")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        Ok(())
    }

    /// Build an `ApiState` whose verifier accepts tokens signed with `key`.
    fn make_state_with_signing_key(key: &[u8]) -> ApiState {
        ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            dialog_store: Arc::new(RwLock::new(DialogStore::new(1000, false))),
            stream_store: Arc::new(RwLock::new(StreamStore::new(1000))),
            verifier: Arc::new(crate::auth::TokenVerifier::new(
                crate::auth::VerifierConfig {
                    signing_keys: vec![key.to_vec()],
                    audience: crate::auth::AUDIENCE_API.to_string(),
                    ..Default::default()
                },
            )),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::new(100, 1024))),
            max_inline_media_bytes: None,
            content_deny_header: None,
            max_rows: crate::cli::Cli::DEFAULT_API_MAX_ROWS as usize,
            // No capture context: these fixtures build a server around bare
            // stores, which is exactly the state `source: "unknown"` and a
            // null identity exist to describe. A fixture that invented one
            // would test a shape production never produces.
            capture: None,
            source_exhausted: None,
            capture_interfaces: Vec::new(),
            capture_meter: None,
            started_at: std::time::Instant::now(),
            fleet_history: None,
            // Fixtures build a run the command line never authorized, which
            // is the state a test has to opt OUT of rather than into: a
            // fixture defaulting to an open gate would let a route that
            // forgot to consult it pass.
            persistence_gate: Arc::new(crate::output::persistence::PersistenceGate::new(false)),
            tfps: Default::default(),
            actions: Default::default(),
            alert_engine: None,
            armed_detections: Vec::new(),
            scanner_response: Default::default(),
            file_root: None,
            vcon_spools: Vec::new(),
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            pipeline_options: Default::default(),
            archive: ArchivePasswordPolicy::default(),
        }
    }

    /// A signed token with a future expiry authenticates and gets 200.
    #[tokio::test]
    async fn auth_valid_signed_token_returns_200() -> Result<(), TestError> {
        let key = crate::test_material::key_bytes("rest-router-signing");
        let state = make_state_with_signing_key(key);
        populate_dialogs(&state)?;
        let app = build_router(state);
        // exp far in the future.
        let token = crate::auth::mint(
            key,
            "id1",
            chrono::Utc::now().timestamp() + 3600,
            crate::auth::AUDIENCE_API,
            crate::auth::SCOPE_FULL,
        );
        let req =
            test_request_with_header("/v1/dialogs", "Authorization", &format!("Bearer {token}"))?;
        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        Ok(())
    }

    /// The status `uri` answers a bearer token minted with `key` and `scope`,
    /// expiring `ttl` seconds from now, on a fresh router over `state`.
    async fn inventory_status(
        state: ApiState,
        key: &[u8],
        uri: &str,
        scope: &str,
        ttl: i64,
    ) -> Result<StatusCode, TestError> {
        let token = crate::auth::mint(
            key,
            "fleet-test",
            chrono::Utc::now().timestamp() + ttl,
            crate::auth::AUDIENCE_API,
            scope,
        );
        let req = test_request_with_header(uri, "Authorization", &format!("Bearer {token}"))?;
        let resp = build_router(state)
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        Ok(resp.status())
    }

    /// An `inventory` token reads `/v1/inventory` and nothing that holds
    /// call content or process internals; `full` reads it too; `metrics`
    /// does not.
    #[tokio::test]
    async fn the_inventory_scope_reaches_the_inventory_and_nothing_else() -> Result<(), TestError> {
        let key = crate::test_material::key_bytes("rest-router-signing");
        let s = || make_state_with_signing_key(key);
        let inv = crate::auth::SCOPE_INVENTORY;
        assert_eq!(
            inventory_status(s(), key, "/v1/inventory", inv, 3600).await?,
            StatusCode::OK,
            "an inventory token must read the inventory"
        );
        for uri in ["/v1/dialogs", "/v1/runtime", "/v1/streams", "/metrics"] {
            assert_eq!(
                inventory_status(s(), key, uri, inv, 3600).await?,
                StatusCode::UNAUTHORIZED,
                "an inventory token reached {uri}"
            );
        }
        assert_eq!(
            inventory_status(s(), key, "/v1/inventory", crate::auth::SCOPE_FULL, 3600).await?,
            StatusCode::OK,
            "a full token reaches every narrow read scope, the inventory included"
        );
        for scope in [crate::auth::SCOPE_METRICS, crate::auth::SCOPE_AUDIO] {
            assert_eq!(
                inventory_status(s(), key, "/v1/inventory", scope, 3600).await?,
                StatusCode::UNAUTHORIZED,
                "a {scope} token reached the inventory"
            );
        }
        Ok(())
    }

    /// An expired token is refused, and a source over its rate is refused
    /// before its credential is looked at: the second wrong-token request
    /// from one address, on a limiter of one request per second, is 503 and
    /// not 401.
    #[tokio::test]
    async fn the_inventory_refuses_expired_tokens_and_rate_limits_first() -> Result<(), TestError> {
        let key = crate::test_material::key_bytes("rest-router-signing");
        let inv = crate::auth::SCOPE_INVENTORY;
        assert_eq!(
            inventory_status(
                make_state_with_signing_key(key),
                key,
                "/v1/inventory",
                inv,
                -1
            )
            .await?,
            StatusCode::UNAUTHORIZED,
            "an expired token is refused"
        );
        let mut state = make_state_with_signing_key(key);
        // A still clock: the two requests are in one window however slowly
        // the host runs them.
        let clock = ManualClock::new();
        state.rate_limiter = Arc::new(Mutex::new(RateLimiter::with_clock(1, 1024, clock.reader())));
        let wrong = crate::test_material::key_bytes("rest-router-not-the-signing-key");
        let first = inventory_status(state.clone(), wrong, "/v1/inventory", inv, 3600).await?;
        let second = inventory_status(state, wrong, "/v1/inventory", inv, 3600).await?;
        assert_eq!(
            first,
            StatusCode::UNAUTHORIZED,
            "a wrong token under the rate is refused as unauthenticated"
        );
        assert_eq!(
            second,
            StatusCode::SERVICE_UNAVAILABLE,
            "rate limit after auth"
        );
        Ok(())
    }

    /// The route's body is the shared builder's record, with this build's
    /// version line.
    #[tokio::test]
    async fn the_inventory_route_returns_the_shared_record() -> Result<(), TestError> {
        let key = crate::test_material::key_bytes("rest-router-signing");
        let token = crate::auth::mint(
            key,
            "fleet-test",
            chrono::Utc::now().timestamp() + 3600,
            crate::auth::AUDIENCE_API,
            crate::auth::SCOPE_INVENTORY,
        );
        let req =
            test_request_with_header("/v1/inventory", "Authorization", &format!("Bearer {token}"))?;
        let resp = build_router(make_state_with_signing_key(key))
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "an inventory token must read the inventory"
        );
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("body: {e:?}"))?
            .to_bytes();
        let v: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(v["schema_version"], 1, "{v}");
        assert_eq!(
            v["build"]["version_line"],
            crate::cli::build_version(),
            "{v}"
        );
        assert_eq!(v["signature"]["state"], "unverified", "{v}");
        Ok(())
    }

    /// A signed token whose expiry is in the past is rejected with 401.
    #[tokio::test]
    async fn auth_expired_signed_token_returns_401() -> Result<(), TestError> {
        let key = crate::test_material::key_bytes("rest-router-signing");
        let state = make_state_with_signing_key(key);
        let app = build_router(state);
        // exp already in the past — deterministic, no sleeping.
        let token = crate::auth::mint(
            key,
            "id1",
            chrono::Utc::now().timestamp() - 1,
            crate::auth::AUDIENCE_API,
            crate::auth::SCOPE_FULL,
        );
        let req =
            test_request_with_header("/v1/dialogs", "Authorization", &format!("Bearer {token}"))?;
        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    /// A token signed with the wrong key is rejected with 401.
    #[tokio::test]
    async fn auth_forged_signed_token_returns_401() -> Result<(), TestError> {
        let key = crate::test_material::key_bytes("rest-router-signing");
        let state = make_state_with_signing_key(key);
        let app = build_router(state);
        // Signed by a different key.
        let token = crate::auth::mint(
            crate::test_material::key_bytes("rest-router-other"),
            "id1",
            chrono::Utc::now().timestamp() + 3600,
            crate::auth::AUDIENCE_API,
            crate::auth::SCOPE_FULL,
        );
        let req =
            test_request_with_header("/v1/dialogs", "Authorization", &format!("Bearer {token}"))?;
        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    /// `offset`/`limit` query params page the dialog list (1 of 3 returned).
    #[tokio::test]
    async fn pagination_offset_and_limit() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // 3 dialogs
        let app = build_router(state);

        let req = test_request("/v1/dialogs?offset=1&limit=1")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 1);
        assert_eq!(parsed["offset"], 1);
        assert_eq!(parsed["limit"], 1);
        Ok(())
    }

    /// A bare port string binds to `127.0.0.1:<port>`.
    #[test]
    fn parse_bind_addr_port_only() -> Result<(), TestError> {
        let addr = parse_bind_addr("8080").map_err(|e| format!("parse: {e:?}"))?;
        assert_eq!(
            addr,
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8080)
        );
        Ok(())
    }

    /// The `:port` shorthand binds to `127.0.0.1:<port>`.
    #[test]
    fn parse_bind_addr_colon_port() -> Result<(), TestError> {
        let addr = parse_bind_addr(":9090").map_err(|e| format!("parse: {e:?}"))?;
        assert_eq!(
            addr,
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 9090)
        );
        Ok(())
    }

    /// A full `addr:port` pair parses verbatim.
    #[test]
    fn parse_bind_addr_full() -> Result<(), TestError> {
        let addr = parse_bind_addr("0.0.0.0:8080").map_err(|e| format!("parse: {e:?}"))?;
        assert_eq!(
            addr,
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)), 8080)
        );
        Ok(())
    }

    /// A non-address string is rejected.
    #[test]
    fn parse_bind_addr_invalid() -> Result<(), TestError> {
        assert!(parse_bind_addr("not-an-address").is_err());
        Ok(())
    }

    /// A cap of `0` disables the limiter rather than refusing everything.
    ///
    /// The convention `--mcp-rate-limit-per-peer`, `--hep-rate-limit-per-peer`
    /// and `--hep-rate-limit` all carry, reachable here only since the figure
    /// became `--api-rate-limit-per-peer`: an operator who spells "unlimited"
    /// the way sipnab taught them must not lock themselves out of the API.
    #[test]
    fn a_zero_cap_disables_the_limiter_rather_than_refusing_everything() -> Result<(), TestError> {
        let mut limiter = RateLimiter::new(0, 1024);
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        for i in 0..10_000 {
            assert!(
                limiter.check(ip),
                "request {i} must pass an uncapped limiter"
            );
        }
        Ok(())
    }

    /// `GET /v1/dialogs` returns at most the configured row ceiling, whatever
    /// the caller asks for.
    ///
    /// The response ceiling used to be a hard-coded 1000, so a batch consumer
    /// piping the endpoint to a file could never exceed it and a dashboard
    /// could never tighten it. Asserted on the rows themselves rather than on
    /// the echoed `limit`, because a wiring that only moved the echo would
    /// still hand back a thousand rows.
    #[tokio::test]
    async fn the_row_ceiling_bounds_a_list_response_however_much_is_asked_for()
    -> Result<(), TestError> {
        let mut state = make_state();
        state.max_rows = 2;
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs?limit=1000")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("body: {e:?}"))?
            .to_bytes();
        let json: Value = serde_json::from_slice(&body).map_err(|e| format!("json: {e:?}"))?;
        assert_eq!(
            json["total"], 3,
            "the fixture must hold more dialogs than the ceiling, or the case \
             proves nothing"
        );
        assert_eq!(
            json["dialogs"].as_array().ok_or("dialogs array")?.len(),
            2,
            "the configured ceiling must bound the rows returned"
        );
        assert_eq!(json["limit"], 2, "and the response must report it");
        Ok(())
    }

    /// `limit=0` means the default page, the same as it does on MCP.
    ///
    /// One product answered a `limit=0` three ways: `mcp::shape::resolve_limit`
    /// read it as the default, `GET /v1/tfps/labels` in this file read it as
    /// the default, and the dialog and stream list routes returned an EMPTY
    /// page. A caller who interpolates an unset variable into a URL got a
    /// successful response with no rows, which reads as "there is nothing
    /// here" rather than as a mistake.
    #[test]
    fn a_zero_limit_is_the_default_page_not_an_empty_one() -> Result<(), TestError> {
        assert_eq!(
            resolve_page_limit(Some(0), 1000),
            DEFAULT_PAGE_ROWS,
            "zero is the default page, as on the MCP door"
        );
        assert_eq!(
            resolve_page_limit(None, 1000),
            DEFAULT_PAGE_ROWS,
            "and so is an absent limit"
        );
        Ok(())
    }

    /// The server's ceiling still wins over anything the caller asks for.
    #[test]
    fn the_row_cap_bounds_every_reading_of_limit() -> Result<(), TestError> {
        assert_eq!(resolve_page_limit(Some(10_000), 25), 25, "an explicit ask");
        assert_eq!(
            resolve_page_limit(Some(0), 5),
            5,
            "and the default, on a server whose cap is below it"
        );
        assert_eq!(resolve_page_limit(Some(7), 25), 7, "an ask under the cap");
        Ok(())
    }

    /// REST honors `max_tracked_peers`, like every other listener.
    ///
    /// It used to carry its own limiter, so `[limits] max_tracked_peers` was
    /// inert here: the knob an operator sets to bound the bucket map against a
    /// spoofed-source flood reached MCP and HEP and stopped at the REST door.
    /// `rate_limit.rs` exists because this rule was written twice before, and
    /// says so in its own module doc.
    #[test]
    fn the_rest_limiter_bounds_its_peer_map() -> Result<(), TestError> {
        let mut limiter = RateLimiter::new(1_000_000, 2);
        let t0 = std::time::Instant::now();
        // Two peers fit. The third is refused rather than tracked, which is
        // the fail-closed half: letting an untracked newcomer through is
        // exactly the flood the cap exists to resist.
        for n in 0..2u8 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, n));
            assert!(limiter.check_at(ip, t0), "peer {n} is inside the bound");
        }
        assert!(
            !limiter.check_at(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 9)), t0),
            "a peer past max_tracked_peers must be refused, not admitted \
             untracked"
        );
        Ok(())
    }

    /// One window for every peer, as on the other listeners.
    ///
    /// The private limiter anchored a window per IP, so a peer's second
    /// started whenever its first request happened to land. The shared one
    /// resets a single window, which is what `--mcp-rate-limit-per-peer` and
    /// `--hep-rate-limit-per-peer` have always meant.
    #[test]
    fn the_rest_limiter_shares_one_window_with_the_other_listeners() -> Result<(), TestError> {
        let mut limiter = RateLimiter::new(2, 64);
        let t0 = std::time::Instant::now();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        assert!(limiter.check_at(ip, t0));
        assert!(limiter.check_at(ip, t0));
        assert!(!limiter.check_at(ip, t0), "the third exceeds a cap of 2");

        let next = t0 + std::time::Duration::from_millis(1_100);
        assert!(
            limiter.check_at(ip, next),
            "the window resets and the peer is served again"
        );
        Ok(())
    }

    /// A limiter with max 5 allows exactly 5 requests, then rejects the 6th.
    #[test]
    fn rate_limiter_allows_under_limit() -> Result<(), TestError> {
        let mut limiter = RateLimiter::new(5, 1024);
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

        for _ in 0..5 {
            assert!(limiter.check(ip));
        }
        // 6th should fail
        assert!(!limiter.check(ip));
        Ok(())
    }

    /// `/v1/stats` names WHICH capture its counts came from, and says
    /// `unknown` when nobody told it.
    ///
    /// The identity pairs the instance with BOTH store generations, so it is
    /// only honest if the instance and the two generations describe one
    /// moment. This handler used to release the dialog guard before taking the
    /// stream guard -- survivable while nothing tied the counts together, and
    /// not survivable once a single etag claims they belong to each other. The
    /// three guards are now held across the read, in the order `CaptureState`
    /// documents and MCP takes them.
    ///
    /// The `None` arm is asserted first because it is the one a REST-only
    /// deployment actually hits, and because `unknown` is a real answer rather
    /// than a default: it is what a reader consults before deciding whether
    /// stopping a capture is destructive, and a wrong `"live"` would be worse
    /// than an admission of ignorance.
    #[tokio::test]
    async fn stats_names_the_capture_or_admits_it_does_not_know() -> Result<(), TestError> {
        let app = build_router(make_state());
        let v: Value = serde_json::from_str(
            &body_to_string(
                app.oneshot(test_request("/v1/stats")?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?
                    .into_body(),
            )
            .await?,
        )
        .map_err(|e| format!("valid JSON: {e:?}"))?;

        assert_eq!(
            v["source"], "unknown",
            "a server nobody described must say so rather than guess: {v}"
        );
        assert!(
            v["capture_identity"].is_null(),
            "there is no capture to identify, and an identity here would name \
             one that does not exist: {v}"
        );
        assert_eq!(
            v["unsaved"], false,
            "an unknown source holds nothing, and reporting it as unsaved would \
             make every shutdown look destructive: {v}"
        );
        // Present at null rather than omitted, for the reason every optional
        // key on this endpoint is: a field that appears only sometimes is a
        // field no client learns exists.
        for key in [
            "capture_name",
            "uptime_sec",
            "writing_to",
            "source_exhausted",
        ] {
            assert!(v.get(key).is_some(), "`{key}` missing from /v1/stats: {v}");
        }
        Ok(())
    }

    /// With a capture, `/v1/stats` reports the identity from the SHARED object
    /// -- the same one MCP stamps its answers with.
    ///
    /// This is what the whole change is for. A copy would have been simpler
    /// and wrong: the identity ROTATES when `open_capture` swaps the file
    /// underneath, and two copies disagree from that moment on. A client
    /// comparing an MCP answer against this one would be told the capture
    /// changed when it had not, or that it had not when it did.
    ///
    /// So the test rotates the shared state and requires the endpoint to
    /// follow. Reading the identity once proves only that a field exists.
    #[tokio::test]
    async fn stats_follows_a_rotation_of_the_shared_capture() -> Result<(), TestError> {
        use crate::capture::session::{CaptureContext, CaptureState};

        let capture = Arc::new(RwLock::new(CaptureState::describing(CaptureContext {
            live: true,
            name: "eth0".into(),
            started: std::time::Instant::now(),
            writing_to: None,
        })));
        let mut state = make_state();
        state.capture = Some(Arc::clone(&capture));
        let app = build_router(state);

        let read = |app: axum::Router| async move {
            let body = body_to_string(
                app.oneshot(test_request("/v1/stats")?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?
                    .into_body(),
            )
            .await?;
            Ok::<Value, TestError>(
                serde_json::from_str::<Value>(&body).map_err(|e| format!("valid JSON: {e:?}"))?,
            )
        };

        let before = read(app.clone()).await?;
        assert_eq!(before["source"], "live");
        assert_eq!(before["capture_name"], "eth0");
        assert_eq!(
            before["unsaved"], true,
            "a live capture with no output file holds packets that exist \
             nowhere else: {before}"
        );
        // An OBJECT, not a string: node, instance and both store generations,
        // the same four fields MCP `capture_status` publishes under this key.
        // The instance is the half a swap changes.
        for key in ["node", "instance", "dialog_generation", "stream_generation"] {
            assert!(
                before["capture_identity"].get(key).is_some(),
                "`capture_identity.{key}` missing -- the etag must pair the \
                 instance with BOTH generations, or a client cannot tell a \
                 capture that grew from one that was swapped: {before}"
            );
        }
        let first = before["capture_identity"]["instance"]
            .as_str()
            .ok_or("a described capture has an instance")?
            .to_string();

        // STABILITY FIRST, and this is the assertion that does the work.
        //
        // "the identity changed after a rotation" is satisfied by any handler
        // that mints a fresh identity per request -- exactly the private-copy
        // design this change exists to avoid. Only the unchanged case
        // distinguishes reading the shared object from inventing one: two
        // reads with nothing in between must be identical.
        //
        // Found by mutation. The rotation assertion alone passed against a
        // handler calling `CaptureIdentity::new()` on every request.
        let again = read(app.clone()).await?;
        assert_eq!(
            again["capture_identity"]["instance"], first,
            "two reads with no swap between them returned different instances, \
             so this endpoint is minting an identity rather than reading the \
             one the capture holds: {again}"
        );

        // What `open_capture` does: a different capture is now loaded.
        capture.write().identity.rotate();

        let after = read(app).await?;
        let second = after["capture_identity"]["instance"]
            .as_str()
            .ok_or("still identified")?
            .to_string();
        assert_ne!(
            first, second,
            "the endpoint is reading its own copy of the identity, so a swap \
             MCP performed would be invisible here and the two doors would \
             disagree about which capture they describe"
        );
        Ok(())
    }

    /// `GET /v1/report` answers for the whole capture, and says what it could
    /// not see.
    ///
    /// The per-call route below answers for one Call-ID. This is the view that
    /// names orphaned media, STUN and ICMP evidence, and what the retention
    /// caps shed -- the things belonging to no single dialog and therefore
    /// invisible to every other REST route.
    ///
    /// Asserted as STRUCTURED JSON, not a string. The generator returns a
    /// String and the handler re-parses it; a handler that forgot to would
    /// still return 200 with a body that looks like JSON to a human and is a
    /// quoted blob to a parser.
    #[tokio::test]
    async fn the_capture_report_is_answerable_over_rest() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/report")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK, "/v1/report status");

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert!(
            parsed.is_object(),
            "the report must be an object a client can read fields out of, not \
             a stringified blob it has to parse a second time: {body}"
        );
        // The facts that make this a capture-level answer rather than a sum of
        // per-call ones. `complete` is the honesty flag: a findings list built
        // from a capture that lost packets is a FLOOR, and a reader who does
        // not know that reads it as a total.
        for key in ["dialogs_examined", "streams_examined", "complete"] {
            assert!(
                parsed.get(key).is_some(),
                "`{key}` missing -- the report must say what it looked at and \
                 whether it saw all of it: {parsed}"
            );
        }
        assert_eq!(
            parsed["dialogs_examined"], 3,
            "the report must describe the store it was built from: {parsed}"
        );
        Ok(())
    }

    /// `GET /v1/dialogs/:call_id/report` returns 200 with a JSON report
    /// object referencing the call.
    #[tokio::test]
    async fn get_dialog_report_returns_report() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let req = test_request("/v1/dialogs/call-1@test/report")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert!(
            body.contains("call_id") || body.contains("call-1@test"),
            "report should contain call_id, got: {body}"
        );
        assert!(parsed.is_object(), "report should be a JSON object");
        Ok(())
    }

    /// `GET /v1/dialogs/:call_id/vcon` returns the container as an OBJECT,
    /// carrying the syntax version and the Call-ID it was built from.
    ///
    /// The object check is the half with teeth. `Vcon::to_json` exists and
    /// returns a `String`, so the shortest handler that compiles hands back a
    /// stringified blob — and a client then parses JSON out of JSON, which is
    /// exactly the mistake `get_capture_report` was written to correct after
    /// MCP had been serving text under a `format: "json"` default.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn dialog_vcon_returns_a_container_object() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/call-1@test/vcon")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert!(
            parsed.is_object(),
            "the container must be an object a client reads fields out of, \
             not a string it parses a second time: {body}"
        );
        assert_eq!(
            parsed["vcon"],
            crate::output::vcon::VCON_SYNTAX_VERSION,
            "the syntax version names the draft the layout was written \
             against; a consumer keys its parser on it: {parsed}"
        );
        assert_eq!(
            parsed["dialog"][0]["sip_call_id"], "call-1@test",
            "the container must name the Call-ID it was built from: {parsed}"
        );
        Ok(())
    }

    /// `GET /v1/dialogs/{id}/vcon` reads its blind spots from the capture's
    /// facts, without analyzing every dialog of the capture, and the container
    /// still carries the (empty) list that says somebody looked.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn dialog_vcon_reads_its_blind_spots_without_analyzing_every_dialog()
    -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        crate::analysis::ANALYZE_WITH_CALLS.with(|c| c.set(0));
        let resp = app
            .oneshot(test_request("/v1/dialogs/call-1@test/vcon")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK, "the container is served");
        assert_eq!(
            crate::analysis::ANALYZE_WITH_CALLS.with(std::cell::Cell::get),
            0,
            "no full capture analysis per request"
        );
        // Process-global facts (stored vCons other tests read) may put rows in
        // the list; what this pins is that the list is there, not `null`.
        let body = body_to_string(resp.into_body()).await?;
        assert!(
            body.contains("\"blind_spots\":[") && !body.contains("\"blind_spots\":null"),
            "the container carries the list: {body}"
        );
        Ok(())
    }

    /// A dialog the run's `--content-deny-header` names is not handed out as a
    /// vCon through REST either.
    ///
    /// The flag suppresses the whole dialog's container on the command line;
    /// `GET /v1/dialogs/{id}/vcon` ignored it, so the same call came back
    /// through the server the operator started beside the export. A dialog
    /// without the header still exports.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn dialog_vcon_refuses_a_dialog_the_deny_header_names() -> Result<(), TestError> {
        // Every message carries CSeq, so naming it denies the fixture's dialog.
        let mut state = make_state();
        state.content_deny_header = Some("CSeq".to_owned());
        populate_dialogs(&state)?;
        let resp = build_router(state)
            .oneshot(test_request("/v1/dialogs/call-1@test/vcon")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = body_to_string(resp.into_body()).await?;
        assert!(
            body.contains("CSeq") && body.contains("content-deny-header"),
            "the refusal names the header and the flag: {body}"
        );

        let mut state = make_state();
        state.content_deny_header = Some("X-No-Record".to_owned());
        populate_dialogs(&state)?;
        let resp = build_router(state)
            .oneshot(test_request("/v1/dialogs/call-1@test/vcon")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK, "no header, no refusal");
        Ok(())
    }

    /// The completeness caveat reaches BOTH surfaces through this door.
    ///
    /// The caveat is the whole reason an observer vCon is defensible, and
    /// `export_dialog` duplicates it into the analysis body and an attachment
    /// on purpose. A handler that serialized some narrower projection —
    /// `DialogSummary`, a hand-built object, the analysis alone — would still
    /// pass every shape assertion above while shipping a container that reads
    /// as a complete record of the call.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn dialog_vcon_carries_the_completeness_caveat_on_both_surfaces() -> Result<(), TestError>
    {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/call-1@test/vcon")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;

        let attachment = parsed["attachments"]
            .as_array()
            .ok_or("attachments array")?
            .iter()
            .find(|a| a["purpose"] == crate::output::vcon::COMPLETENESS_PURPOSE)
            .ok_or_else(|| format!("no completeness attachment: {parsed}"))?;
        // Section 2.3.2 of core-05 makes an `encoding: "json"` body the JSON
        // value itself, so both reads index the object directly.
        let attachment_body = &attachment["body"];
        let from_attachment = attachment_body["note"]
            .as_str()
            .ok_or_else(|| format!("attachment note is not a string: {parsed}"))?;
        let analysis_body = &parsed["analysis"][0]["body"];
        let from_analysis = analysis_body["capture_completeness"]["note"]
            .as_str()
            .ok_or_else(|| format!("analysis note is not a string: {parsed}"))?;

        assert_eq!(
            from_attachment, from_analysis,
            "two caveats that disagree read as authoritative while \
             contradicting each other, which is worse than carrying none"
        );
        // NOT "SIGNALING ONLY" any more. This door attempts media like the
        // other two since 0.5.125, so the caveat states what the run actually
        // MEASURED about media rather than a fixed claim that it carries none.
        // What must never soften is the observer clause: it is the sentence
        // that stops a reader taking an observation for a recording.
        assert!(
            from_attachment.contains("OBSERVED"),
            "the caveat must say sipnab watched this call rather than took \
             part in it: {from_attachment}"
        );
        assert!(
            from_attachment.contains("not identities anyone established"),
            "the caveat must say the parties are what the headers said: {from_attachment}"
        );
        assert!(
            analysis_body["capture_completeness"]["media"].is_string(),
            "the container must SAY what happened to media rather than leave \
             a reader to infer it from an absence: {analysis_body}"
        );
        assert!(
            analysis_body["capture_completeness"]["blind_spots"].is_array(),
            "this door runs the capture analysis, so `blind_spots` must be a \
             list and not absent — absent means NOBODY LOOKED, and an export \
             that skipped the analysis would then read as a clean one: {parsed}"
        );
        Ok(())
    }

    /// An unknown Call-ID is a 404, matching every other per-call route.
    ///
    /// The alternative a handler falls into is a 200 carrying an empty or
    /// default container, which a client cannot tell from a real observation
    /// of a call that had no messages.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn unknown_call_id_has_no_vcon() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/does-not-exist@nowhere/vcon")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "an unknown Call-ID must 404 rather than return an empty container"
        );
        Ok(())
    }

    /// Two different dialogs export two different containers.
    ///
    /// Without this a handler that ignores its `call_id` and always exports
    /// the first dialog in the store passes both the success and the 404 case
    /// above, and every client silently receives one call's record under every
    /// other call's URL.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn two_dialogs_export_two_different_containers() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;

        let mut seen = Vec::new();
        for call_id in ["call-0@test", "call-1@test"] {
            let app = build_router(state.clone());
            let resp = app
                .oneshot(test_request(&format!("/v1/dialogs/{call_id}/vcon"))?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK, "{call_id} status");
            let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
                .map_err(|e| format!("valid JSON: {e:?}"))?;
            seen.push((
                parsed["dialog"][0]["sip_call_id"].clone(),
                parsed["uuid"].clone(),
            ));
        }

        assert_eq!(seen[0].0, "call-0@test", "first container names its call");
        assert_eq!(seen[1].0, "call-1@test", "second container names its call");
        assert_ne!(
            seen[0].1, seen[1].1,
            "two conversations must not share a uuid — a consumer keyed on it \
             would keep one and discard the other: {seen:?}"
        );
        Ok(())
    }

    /// Re-exporting ONE dialog returns the SAME uuid.
    ///
    /// The assertion that discriminates, and the one the other tests cannot
    /// make. "The containers differ" passes against a handler that stamps
    /// something fresh per request — a rotated capture instance, a random id,
    /// the export clock — and a consumer deduplicating on `uuid` then
    /// accumulates one copy of the conversation per poll. `created_at` is
    /// deliberately NOT asserted stable: it records when the container was
    /// written and legitimately moves.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn re_exporting_one_dialog_keeps_its_uuid() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;

        let mut uuids = Vec::new();
        for _ in 0..2 {
            let app = build_router(state.clone());
            let resp = app
                .oneshot(test_request("/v1/dialogs/call-1@test/vcon")?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK);
            let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
                .map_err(|e| format!("valid JSON: {e:?}"))?;
            uuids.push(parsed["uuid"].clone());
        }

        assert_eq!(
            uuids[0], uuids[1],
            "one dialog out of one capture is one container, however many \
             times it is asked for: {uuids:?}"
        );
        Ok(())
    }

    /// `GET /v1/streams` on an empty store returns 200 with an empty array
    /// and total 0.
    #[tokio::test]
    async fn list_streams_returns_empty() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let req = test_request("/v1/streams")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert!(parsed["streams"].is_array());
        assert_eq!(parsed["streams"].as_array().ok_or("array")?.len(), 0);
        assert_eq!(parsed["total"], 0);
        Ok(())
    }

    /// A valid-hex but unknown SSRC yields 404 Not Found.
    #[tokio::test]
    async fn get_stream_not_found() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let req = test_request("/v1/streams/0x12345678")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    /// `sipnab_messages_total` counts SIP messages (matching the standalone
    /// metrics server), not dialogs: one dialog with two messages reports 2.
    #[tokio::test]
    async fn metrics_messages_total_counts_messages_not_dialogs() -> Result<(), TestError> {
        let state = make_state();
        {
            let mut ds = state.dialog_store.write();
            let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("valid fixture timestamp")?;
            let lo = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
            let msgs = [
                build_sip(
                    "INVITE sip:bob@example.com SIP/2.0",
                    &[
                        "From: <sip:a@example.com>;tag=1",
                        "To: <sip:bob@example.com>",
                        "Call-ID: mt@test",
                        "CSeq: 1 INVITE",
                        "Content-Length: 0",
                    ],
                    b"",
                ),
                build_sip(
                    "SIP/2.0 200 OK",
                    &[
                        "From: <sip:a@example.com>;tag=1",
                        "To: <sip:bob@example.com>;tag=2",
                        "Call-ID: mt@test",
                        "CSeq: 1 INVITE",
                        "Content-Length: 0",
                    ],
                    b"",
                ),
            ];
            for raw in msgs {
                let msg = crate::sip::parser::parse_sip(
                    &raw,
                    ts,
                    lo,
                    lo,
                    5060,
                    5060,
                    TransportProto::Udp,
                )
                .map_err(|e| format!("parse: {e:?}"))?;
                ds.process_message(msg);
            }
        }

        let app = build_router(state);
        let resp = app
            .oneshot(test_request("/metrics")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(resp.into_body()).await?;
        assert!(
            body.contains("sipnab_messages_total{method=\"INVITE\"} 2"),
            "expected 2 messages, got:\n{body}"
        );
        Ok(())
    }

    /// `GET /metrics` returns 200 with `sipnab_`-prefixed exposition text.
    #[tokio::test]
    async fn get_metrics_returns_prometheus_format() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let req = test_request("/metrics")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        assert!(
            body.contains("sipnab_"),
            "metrics should contain sipnab_ prefix, got: {body}"
        );
        Ok(())
    }

    /// A wrong static Bearer key is rejected with 401.
    #[tokio::test]
    async fn auth_wrong_key_returns_401() -> Result<(), TestError> {
        let state = make_state_with_key("correct-key");
        let app = build_router(state);

        let req = test_request_with_header("/v1/dialogs", "Authorization", "Bearer wrong-key")?;

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    /// With max 1 request/second, the second request from the same IP gets
    /// 503 Service Unavailable. The limiter's clock is held still, so the two
    /// requests are in one window however slowly the host runs them.
    #[tokio::test]
    async fn rate_limit_exceeded_returns_503() -> Result<(), TestError> {
        let clock = ManualClock::new();
        // Create state with rate_limiter max_rps = 1
        let state = ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            dialog_store: Arc::new(RwLock::new(DialogStore::new(1000, false))),
            stream_store: Arc::new(RwLock::new(StreamStore::new(1000))),
            verifier: Arc::new(crate::auth::TokenVerifier::new(
                crate::auth::VerifierConfig::default(),
            )),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::with_clock(1, 1024, clock.reader()))),
            max_inline_media_bytes: None,
            content_deny_header: None,
            max_rows: crate::cli::Cli::DEFAULT_API_MAX_ROWS as usize,
            // No capture context: these fixtures build a server around bare
            // stores, which is exactly the state `source: "unknown"` and a
            // null identity exist to describe. A fixture that invented one
            // would test a shape production never produces.
            capture: None,
            source_exhausted: None,
            capture_interfaces: Vec::new(),
            capture_meter: None,
            started_at: std::time::Instant::now(),
            fleet_history: None,
            // Fixtures build a run the command line never authorized, which
            // is the state a test has to opt OUT of rather than into: a
            // fixture defaulting to an open gate would let a route that
            // forgot to consult it pass.
            persistence_gate: Arc::new(crate::output::persistence::PersistenceGate::new(false)),
            tfps: Default::default(),
            actions: Default::default(),
            alert_engine: None,
            armed_detections: Vec::new(),
            scanner_response: Default::default(),
            file_root: None,
            vcon_spools: Vec::new(),
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            pipeline_options: Default::default(),
            archive: ArchivePasswordPolicy::default(),
        };
        populate_dialogs(&state)?;

        // First request should succeed
        let app = build_router(state.clone());
        let req1 = test_request("/v1/dialogs")?;
        let resp1 = app
            .oneshot(req1)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp1.status(), StatusCode::OK);

        // Second request from same IP should be rate-limited (503)
        let app2 = build_router(state);
        let req2 = test_request("/v1/dialogs")?;
        let resp2 = app2
            .oneshot(req2)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
        Ok(())
    }

    /// A flood of requests bearing a wrong token must eventually be
    /// rate-limited (503), not answered with an unbounded stream of 401s —
    /// otherwise the Bearer token can be brute-forced at unlimited speed
    /// because failed auth never consumes the per-IP budget.
    #[test]
    fn guard_rate_limits_failed_auth_flood() -> Result<(), TestError> {
        let mut state = make_state_with_key("correct-secret");
        // Tiny per-IP budget so the flood trips the limiter quickly, on a
        // clock held still so the flood is in one window.
        let clock = ManualClock::new();
        state.rate_limiter = Arc::new(Mutex::new(RateLimiter::with_clock(3, 1024, clock.reader())));

        let ip: IpAddr = "10.0.0.1".parse()?;
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer wrong-token".parse()?);

        let mut saw_rate_limit = false;
        for _ in 0..25 {
            match guard(&state, &headers, ip) {
                Err(p) if p.status == StatusCode::SERVICE_UNAVAILABLE => {
                    saw_rate_limit = true;
                    break;
                }
                Err(p) if p.status == StatusCode::UNAUTHORIZED => {} // still under budget
                other => return Err(format!("unexpected guard result: {other:?}").into()),
            }
        }
        assert!(
            saw_rate_limit,
            "failed-auth flood must eventually be throttled with 503"
        );
        Ok(())
    }

    // ── Rate limiter under an injected clock ───────────────────────────
    //
    // The REST limiter counts a fixed one-second window. A test that reads
    // the wall clock needs every request of its burst inside one window, and
    // a loaded runner does not deliver that: at 10 ms a request, 101 requests
    // take a second, the window ends mid-burst, and the budget is back before
    // it is spent. `rate_limiter_rejects_when_per_ip_budget_exhausted` in
    // `tests/api_test.rs` failed that way once. These tests move the clock by
    // hand, so wall time cannot refill the budget.

    /// A clock a test moves by hand, for [`RateLimiter::with_clock`].
    #[derive(Clone)]
    struct ManualClock(Arc<Mutex<Instant>>);

    impl ManualClock {
        /// A clock reading the real time once, then only what `advance` adds.
        fn new() -> Self {
            Self(Arc::new(Mutex::new(Instant::now())))
        }

        /// Move the clock forward by `by`.
        fn advance(&self, by: Duration) {
            *self.0.lock() += by;
        }

        /// The clock as a limiter reads it.
        fn reader(&self) -> Arc<dyn Fn() -> Instant + Send + Sync> {
            let now = Arc::clone(&self.0);
            Arc::new(move || *now.lock())
        }
    }

    /// `make_state` with a per-peer cap of `max_rps` read through `clock`.
    fn state_with_clock(max_rps: u32, clock: &ManualClock) -> ApiState {
        let mut state = make_state();
        state.rate_limiter = Arc::new(Mutex::new(RateLimiter::with_clock(
            max_rps,
            1024,
            clock.reader(),
        )));
        state
    }

    /// The status `GET /v1/dialogs` answers from 127.0.0.1, through the
    /// router and its guard.
    async fn dialogs_status(state: &ApiState) -> Result<StatusCode, TestError> {
        let resp = build_router(state.clone())
            .oneshot(test_request("/v1/dialogs")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        Ok(resp.status())
    }

    /// Send `n` requests and fail on the first that is not 200.
    async fn spend(state: &ApiState, n: u32) -> Result<(), TestError> {
        for i in 1..=n {
            let status = dialogs_status(state).await?;
            if status != StatusCode::OK {
                return Err(format!("request {i} of {n} answered {status}").into());
            }
        }
        Ok(())
    }

    /// With the clock still, the shipped cap of 100 serves exactly 100
    /// requests from one address and refuses the 101st with 503.
    #[tokio::test]
    async fn the_default_cap_refuses_the_request_after_it() -> Result<(), TestError> {
        let clock = ManualClock::new();
        let cap = crate::cli::Cli::DEFAULT_API_RATE_LIMIT_PER_PEER;
        let state = state_with_clock(cap, &clock);
        spend(&state, cap).await?;
        assert_eq!(
            dialogs_status(&state).await?,
            StatusCode::SERVICE_UNAVAILABLE,
            "request {} in one window is over the cap of {cap}",
            cap + 1
        );
        Ok(())
    }

    /// Wall time passing in the middle of a burst does not refill the
    /// budget: only the limiter's clock decides when a window ends. This is
    /// the delay a loaded runner adds; with the wall clock deciding, the
    /// window ended during the pause and the 101st request was served.
    #[tokio::test]
    async fn wall_time_passing_mid_burst_does_not_refill_the_budget() -> Result<(), TestError> {
        let clock = ManualClock::new();
        let state = state_with_clock(100, &clock);
        spend(&state, 50).await?;
        tokio::time::sleep(crate::rate_limit::WINDOW + Duration::from_millis(50)).await;
        spend(&state, 50).await?;
        assert_eq!(
            dialogs_status(&state).await?,
            StatusCode::SERVICE_UNAVAILABLE,
            "the clock did not move, so request 101 is in the same window"
        );
        Ok(())
    }

    /// One whole window later on the limiter's clock the allowance is back.
    #[tokio::test]
    async fn a_whole_window_on_the_clock_restores_the_allowance() -> Result<(), TestError> {
        let clock = ManualClock::new();
        let state = state_with_clock(2, &clock);
        spend(&state, 2).await?;
        assert_eq!(
            dialogs_status(&state).await?,
            StatusCode::SERVICE_UNAVAILABLE,
            "the budget of 2 is spent in this window"
        );
        clock.advance(crate::rate_limit::WINDOW);
        spend(&state, 2).await?;
        Ok(())
    }

    /// One nanosecond before the window ends the request is still refused.
    #[tokio::test]
    async fn the_last_instant_of_the_window_is_still_refused() -> Result<(), TestError> {
        let clock = ManualClock::new();
        let state = state_with_clock(1, &clock);
        spend(&state, 1).await?;
        clock.advance(crate::rate_limit::WINDOW - Duration::from_nanos(1));
        assert_eq!(
            dialogs_status(&state).await?,
            StatusCode::SERVICE_UNAVAILABLE,
            "still inside the first window"
        );
        Ok(())
    }

    /// The first window starts at the clock's reading when the limiter is
    /// built, not at the wall time: a cap spent late in that window is back
    /// once the clock reaches its end.
    #[tokio::test]
    async fn the_first_window_starts_on_the_injected_clock() -> Result<(), TestError> {
        let clock = ManualClock::new();
        let state = state_with_clock(1, &clock);
        clock.advance(crate::rate_limit::WINDOW - Duration::from_millis(1));
        spend(&state, 1).await?;
        assert_eq!(
            dialogs_status(&state).await?,
            StatusCode::SERVICE_UNAVAILABLE,
            "the last instant of the window is still inside it"
        );
        clock.advance(Duration::from_millis(1));
        assert_eq!(
            dialogs_status(&state).await?,
            StatusCode::OK,
            "the clock reached the end of the window that began at construction"
        );
        Ok(())
    }

    /// One address over its cap does not spend another address's allowance.
    #[test]
    fn another_address_keeps_its_allowance() -> Result<(), TestError> {
        let clock = ManualClock::new();
        let mut limiter = RateLimiter::with_clock(1, 1024, clock.reader());
        let noisy: IpAddr = "192.0.2.10".parse()?;
        let quiet: IpAddr = "192.0.2.20".parse()?;
        assert!(
            limiter.check(noisy),
            "the first request is under its cap of 1"
        );
        assert!(!limiter.check(noisy), "over its cap of 1");
        assert!(limiter.check(quiet), "a different address has its own cap");
        Ok(())
    }

    /// A cap of 0 disables the limiter under a still clock too.
    #[test]
    fn a_zero_cap_admits_every_request() -> Result<(), TestError> {
        let clock = ManualClock::new();
        let mut limiter = RateLimiter::with_clock(0, 1024, clock.reader());
        let ip: IpAddr = "192.0.2.30".parse()?;
        for i in 0..1_000 {
            assert!(limiter.check(ip), "request {i}: 0 disables the cap");
        }
        Ok(())
    }

    /// `RateLimiter::new` counts on the real clock: three requests at a cap
    /// of 1 that all fall within one window of real time include a refusal.
    ///
    /// The windows are fixed, so a span shorter than one window touches at
    /// most two of them, and three requests in two windows put two in one.
    /// The span is measured around the three checks, so the premise is a
    /// measurement, not an assumption; a host that took a whole window for
    /// three in-process checks fails with that time in the message.
    #[test]
    fn the_real_clock_refuses_within_one_window() -> Result<(), TestError> {
        let ip: IpAddr = "192.0.2.40".parse()?;
        let started = Instant::now();
        let mut limiter = RateLimiter::new(1, 1024);
        let allowed: Vec<bool> = (0..3).map(|_| limiter.check(ip)).collect();
        let span = started.elapsed();
        assert!(
            span < crate::rate_limit::WINDOW,
            "three checks took {span:?}, a whole window: the premise does not hold"
        );
        assert!(
            allowed.contains(&false),
            "three requests within {span:?} at a cap of 1: {allowed:?}"
        );
        assert_eq!(
            allowed.first(),
            Some(&true),
            "the first request is under the cap"
        );
        Ok(())
    }

    /// `RateLimiter::new` reads the real clock for the end of a window: an
    /// address refused at its cap is served again a whole window later.
    #[test]
    fn the_real_clock_restores_the_allowance_after_a_window() -> Result<(), TestError> {
        let ip: IpAddr = "192.0.2.50".parse()?;
        let started = Instant::now();
        let mut limiter = RateLimiter::new(1, 1024);
        assert!(
            limiter.check(ip),
            "the first request of the window is served"
        );
        let refused = !limiter.check(ip);
        let span = started.elapsed();
        assert!(
            span < crate::rate_limit::WINDOW,
            "two checks took {span:?}, a whole window: the premise does not hold"
        );
        assert!(
            refused,
            "the second request within {span:?} is over the cap"
        );
        std::thread::sleep(crate::rate_limit::WINDOW);
        assert!(
            limiter.check(ip),
            "a whole window of real time later the allowance is back"
        );
        Ok(())
    }

    /// Percentile picks the rounded nearest-rank index for even- and
    /// odd-length inputs, and `None` for empty.
    #[test]
    fn percentile_computation() -> Result<(), TestError> {
        let values = vec![10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        // Nearest rank, no interpolation: p50 of 10 elements is rank
        // ceil(0.50 * 10) = 5, i.e. the 5th sample -> 50.
        assert_eq!(percentile(&values, 50), Some(50));
        assert_eq!(percentile(&values, 95), Some(100));
        assert_eq!(percentile(&[], 50), None);

        // Odd-length array: p50 of [10,20,30,40,50] is rank ceil(0.50*5) = 3 -> 30.
        let odd = vec![10, 20, 30, 40, 50];
        assert_eq!(percentile(&odd, 50), Some(30));
        assert_eq!(percentile(&odd, 0), Some(10));
        assert_eq!(percentile(&odd, 100), Some(50));

        // This door now agrees with `/v1/dialogs/rates` and MCP `group_dialogs`,
        // which quote `group_metrics::percentile_nearest_rank` for the same
        // sample. Before, `[10,20,30,40]` p50 was 30 here and 20 there.
        assert_eq!(percentile(&[10, 20, 30, 40], 50), Some(20));
        Ok(())
    }

    // ── Stream-store helpers ──────────────────────────────────────────

    /// Insert one RTP stream into the store via `process_rtp`.
    ///
    /// Returns after a single packet so the stream exists with `packet_count`
    /// of at least 1 and no loss/jitter (MOS near the codec ceiling).
    fn add_stream(
        state: &ApiState,
        ssrc: u32,
        src_port: u16,
        dst_port: u16,
    ) -> Result<(), TestError> {
        // PT 0 is PCMU, which G.113 publishes an impairment value for -- so
        // every stream built by this helper carries a GROUNDED MOS. Tests that
        // need the other case say so by naming a payload type.
        add_stream_with_pt(state, ssrc, src_port, dst_port, 0)?;
        Ok(())
    }

    /// `add_stream`, with the RTP payload type spelled out.
    ///
    /// Exists because grounding is decided by the codec and nothing else: a
    /// dynamic payload type with no SDP to name it leaves `codec` unknown, and
    /// an unknown codec scores the placeholder. That is the stream a
    /// `mos_below` bound must refuse to select.
    fn add_stream_with_pt(
        state: &ApiState,
        ssrc: u32,
        src_port: u16,
        dst_port: u16,
        pt: u8,
    ) -> Result<(), TestError> {
        use crate::capture::parse::TransportProto;
        use crate::rtp::parser::RtpHeader;

        let parsed = crate::capture::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("ts")?,
            src_addr: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            src_port,
            dst_port,
            transport: TransportProto::Udp,
            payload: vec![0u8; 12 + 160].into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        };
        let rtp = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: pt,
            sequence: 1,
            timestamp: 160,
            ssrc,
            payload_offset: 12,
        };
        let mut ss = state.stream_store.write();
        ss.process_rtp(&parsed, &rtp, parsed.timestamp);
        Ok(())
    }

    // ── list_streams branches ─────────────────────────────────────────

    /// `GET /v1/streams` returns both inserted streams with summary fields
    /// (`ssrc`, `mos`, `loss_pct`).
    #[tokio::test]
    async fn list_streams_returns_populated() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x1111_1111, 20000, 30000)?;
        add_stream(&state, 0x2222_2222, 20002, 30002)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/streams")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["total"], 2);
        assert_eq!(parsed["streams"].as_array().ok_or("array")?.len(), 2);
        // stream_summary fields
        let first = &parsed["streams"][0];
        assert!(first["ssrc"].as_str().ok_or("ssrc")?.starts_with("0x"));
        assert!(first["mos"].is_number());
        assert!(first["loss_pct"].is_number());
        Ok(())
    }

    /// `orphaned=` selects on whether a dialog claims the stream, in both
    /// directions, and `total` reflects the filtered result-set rather than
    /// the store size.
    ///
    /// The fixture used to rely on "freshly-created streams are not orphaned",
    /// which was true only because the orphan flag waited 30 seconds — so
    /// `orphaned=true` on a store of nothing but unclaimed streams answered
    /// with an empty list. Orphan status is now `associated_dialog.is_none()`,
    /// so the two arms below are a real partition of the store.
    #[tokio::test]
    async fn list_streams_orphaned_filter_selects_by_dialog_association() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x3333_3333, 21000, 31000)?;
        add_stream(&state, 0x4444_4444, 21002, 31002)?;
        // One of the two is claimed by a dialog; the other never is.
        state.stream_store.write().link_to_dialog(
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            31002,
            "claimed@example.invalid",
        );
        let app = build_router(state);

        for (query, expected_ssrc) in [
            ("/v1/streams?orphaned=true", "0x33333333"),
            ("/v1/streams?orphaned=false", "0x44444444"),
        ] {
            let resp = app
                .clone()
                .oneshot(test_request(query)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK);

            let body = body_to_string(resp.into_body()).await?;
            let parsed: Value =
                serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
            let rows = parsed["streams"].as_array().ok_or("array")?;
            assert_eq!(rows.len(), 1, "{query} returned {}", parsed["streams"]);
            assert_eq!(rows[0]["ssrc"], expected_ssrc, "{query} selected wrongly");
            // total reflects the filtered result-set (1), not the store's 2.
            assert_eq!(parsed["total"], 1, "{query} reported the store size");
        }
        Ok(())
    }

    /// A `mos_below` bound selects only streams whose MOS is a MEASUREMENT,
    /// and reports how many it held back for want of one.
    ///
    /// The bug this pins: a codec sipnab has no impairment value for still
    /// scores a number, because every surface showing MOS predates the
    /// distinction and a sudden `Option` would break four of them at once.
    /// That number is a placeholder standing in for "unknown". Applied without
    /// a grounding test, `?mos_below=5.0` therefore returned every unscoreable
    /// stream in the store dressed as a bad call -- and an operator triaging a
    /// bridge would work the list top to bottom, chasing streams whose quality
    /// nobody ever measured.
    ///
    /// MCP has tested this since `min_mos` existed. REST had not, which is the
    /// whole reason both now decide through `quality::mos_is_grounded`.
    ///
    /// Two streams, identical but for the payload type: PT 0 is PCMU and
    /// grounded; PT 96 is dynamic with no SDP to name it, so the codec is
    /// unknown and the score is the placeholder. A bound generous enough to
    /// admit both on the number alone must admit exactly one.
    #[tokio::test]
    async fn mos_below_refuses_to_select_on_a_placeholder_and_counts_what_it_held_back()
    -> Result<(), TestError> {
        let state = make_state();
        add_stream_with_pt(&state, 0x5555_5555, 23000, 33000, 0)?;
        add_stream_with_pt(&state, 0x6666_6666, 23002, 33002, 96)?;
        let app = build_router(state);

        let resp = app
            .clone()
            .oneshot(test_request("/v1/streams?mos_below=5.0")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;

        let rows = parsed["streams"].as_array().ok_or("array")?;
        assert_eq!(
            rows.len(),
            1,
            "a bound below 5.0 admitted the ungrounded stream: {}",
            parsed["streams"]
        );
        assert_eq!(
            rows[0]["ssrc"], "0x55555555",
            "the wrong stream survived the bound"
        );
        assert!(
            rows[0]["mos_grounded"].as_bool().ok_or("mos_grounded")?,
            "a row a MOS bound admitted must carry a grounded MOS"
        );
        assert_eq!(rows[0]["mos_grounding"], "published");
        assert!(
            rows[0].get("mos_note").is_none(),
            "a published score has no caveat to disclose: {}",
            rows[0]
        );
        assert_eq!(parsed["total"], 1, "total must count the filtered set");
        assert_eq!(
            parsed["ungrounded_excluded"], 1,
            "the stream the bound could not score must be counted, not silently \
             dropped -- four rows out of a store where sixty were unscoreable is \
             a different answer from four out of four"
        );
        Ok(())
    }

    /// Without a bound there is nothing to hold back, and every row still says
    /// what its MOS is worth.
    ///
    /// The counterpart to the test above, and the one that keeps its number
    /// honest: a `ungrounded_excluded` that counted ungrounded streams
    /// regardless of whether anything was filtered would report a store's
    /// codec mix as an exclusion, on a request that excluded nothing.
    #[tokio::test]
    async fn an_unbounded_list_holds_nothing_back_and_still_grounds_every_row()
    -> Result<(), TestError> {
        let state = make_state();
        add_stream_with_pt(&state, 0x7777_7777, 24000, 34000, 96)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/streams")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;

        assert_eq!(parsed["schema_version"], 2);
        assert_eq!(
            parsed["ungrounded_excluded"], 0,
            "nothing was bounded, so nothing was held back"
        );
        let row = &parsed["streams"][0];
        assert_eq!(row["ssrc"], "0x77777777");
        assert_eq!(
            row["mos_grounded"], false,
            "an unknown codec has no published impairment value"
        );
        assert_eq!(row["mos_grounding"], "unpublished");
        assert!(
            row["mos_note"]
                .as_str()
                .ok_or("an ungrounded score owes the reader a sentence")?
                .contains("placeholder"),
            "the note must say the number is a placeholder: {row}"
        );
        Ok(())
    }

    /// `mos_below` excludes a clean high-MOS stream at 1.0 and includes it
    /// at 5.0.
    #[tokio::test]
    async fn list_streams_mos_below_filter() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x4444_4444, 22000, 32000)?;
        let app = build_router(state);

        // A clean stream has high MOS; mos_below=1.0 should exclude it.
        let resp = app
            .oneshot(test_request("/v1/streams?mos_below=1.0")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["streams"].as_array().ok_or("array")?.len(), 0);

        // A generous threshold should include it.
        let state2 = make_state();
        add_stream(&state2, 0x4444_4444, 22000, 32000)?;
        let app2 = build_router(state2);
        let resp2 = app2
            .oneshot(test_request("/v1/streams?mos_below=5.0")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body2 = body_to_string(resp2.into_body()).await?;
        let parsed2: Value =
            serde_json::from_str(&body2).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed2["streams"].as_array().ok_or("array")?.len(), 1);
        Ok(())
    }

    // ── get_stream branches ───────────────────────────────────────────

    /// A `0x`-prefixed SSRC hex id resolves to its stream (200).
    #[tokio::test]
    async fn get_stream_found_by_hex() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x1234_5678, 23000, 33000)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/streams/0x12345678")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert!(parsed.is_object());
        Ok(())
    }

    /// When several streams share an SSRC (endpoint collision), the detail
    /// endpoint returns the most-active one deterministically, not the
    /// arbitrary first-inserted stream.
    #[tokio::test]
    async fn get_stream_ssrc_collision_returns_most_active() -> Result<(), TestError> {
        use crate::capture::parse::TransportProto;
        use crate::rtp::parser::RtpHeader;

        let state = make_state();
        // Stream A: same SSRC, one packet, inserted first.
        add_stream(&state, 0x1234, 20000, 30000)?;
        // Stream B: same SSRC, different endpoint, five packets.
        {
            let mut ss = state.stream_store.write();
            for seq in 1..=5u16 {
                let parsed = crate::capture::ParsedPacket {
                    frame_bytes: None,
                    frame: None,
                    timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0)
                        .ok_or("from_timestamp() returned None")?,
                    src_addr: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    dst_addr: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                    src_port: 20001,
                    dst_port: 30001,
                    transport: TransportProto::Udp,
                    payload: vec![0u8; 12 + 160].into(),
                    ip_id: None,
                    tcp_seq: None,
                    tcp_flags: None,
                    fragment_offset: None,
                    more_fragments: false,
                    ip_protocol: 17,
                    dscp: None,
                    input_origin: crate::capture::parse::InputOrigin::Wire,
                    hep: None,
                };
                let rtp = RtpHeader {
                    version: 2,
                    padding: false,
                    extension: false,
                    csrc_count: 0,
                    marker: false,
                    payload_type: 0,
                    sequence: seq,
                    timestamp: seq as u32 * 160,
                    ssrc: 0x1234,
                    payload_offset: 12,
                };
                ss.process_rtp(&parsed, &rtp, parsed.timestamp);
            }
        }

        let app = build_router(state);
        let resp = app
            .oneshot(test_request("/v1/streams/0x1234")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let v: Value = serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(
            v["packets"].as_u64().ok_or("packets")?,
            5,
            "collision must resolve to the most-active (5-packet) stream, not the 1-packet one"
        );
        Ok(())
    }

    /// A bare hex SSRC (no `0x` prefix) also resolves (200).
    #[tokio::test]
    async fn get_stream_found_without_0x_prefix() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x0000_ABCD, 24000, 34000)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/streams/0000abcd")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        Ok(())
    }

    /// A non-hex stream id yields 400 Bad Request.
    #[tokio::test]
    async fn get_stream_invalid_hex_returns_400() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/streams/not-hex-zz")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── get_dialog with associated streams (full detail path) ─────────

    /// `GET /v1/dialogs/:call_id` still returns 200 when a linked RTP
    /// stream exercises the full-detail (streams + diagnosis) path.
    #[tokio::test]
    async fn get_dialog_includes_associated_streams() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        // Associate a stream with call-1@test by linking on its media address.
        add_stream(&state, 0x5555_5555, 25000, 35000)?;
        {
            let mut ss = state.stream_store.write();
            ss.link_to_dialog(
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                25000,
                "call-1@test",
            );
        }
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs/call-1@test")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["call_id"], "call-1@test");
        Ok(())
    }

    // ── list_dialogs filters ──────────────────────────────────────────

    /// A case-insensitive `state` filter matching all dialogs returns all 3.
    #[tokio::test]
    async fn list_dialogs_state_filter_matches() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // all INVITE dialogs are in "Trying" state
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs?state=trying")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 3);
        Ok(())
    }

    /// A `state` filter matching nothing returns an empty page and a filtered
    /// total of 0 (so a client paging by `total` stops immediately).
    #[tokio::test]
    async fn list_dialogs_state_filter_excludes() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs?state=Completed")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 0);
        // total reflects the filtered result-set (0), not the store's 3.
        assert_eq!(parsed["total"], 0);
        Ok(())
    }

    /// A `from` regex filter selects the single matching dialog and the
    /// canonical `from_user` key carries the user part.
    #[tokio::test]
    async fn list_dialogs_from_regex_filter() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // from users: user0, user1, user2
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs?from=user1")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 1);
        // WS3 canonical key (was "from" before the projection unification).
        assert_eq!(parsed["dialogs"][0]["from_user"], "user1");
        Ok(())
    }

    /// An uncompilable `from` regex is ignored (no filtering, still 200).
    #[tokio::test]
    async fn list_dialogs_invalid_from_regex_is_ignored() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        // An invalid regex fails to compile -> from_regex is None -> no filtering.
        let resp = app
            .oneshot(test_request("/v1/dialogs?from=%5B")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 3);
        Ok(())
    }

    // ── list_dialogs DSL filter (PAR3: find_problems, search_messages) ─

    /// A DSL `filter` narrows the page to matching dialogs, using the same
    /// expression language the CLI `--filter` and the TUI filter dialog compile.
    /// Closes the find_problems REST gap: a program can now poll by any DSL
    /// field or alias, not only `state` and a `from` regex.
    #[tokio::test]
    async fn list_dialogs_dsl_filter_narrows() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // from users user0/user1/user2
        let app = build_router(state);

        // filter=from.user == 'user1'
        let resp = app
            .oneshot(test_request(
                "/v1/dialogs?filter=from.user%20%3D%3D%20%27user1%27",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 1);
        assert_eq!(parsed["dialogs"][0]["from_user"], "user1");
        // total reflects the filtered set, so a client paging by it terminates.
        assert_eq!(parsed["total"], 1);
        Ok(())
    }

    /// A DSL `payload` regex searches the full raw message text. Closes the
    /// search_messages REST gap: a substring in any header or body was
    /// unreachable over REST, which filtered only by state and a `from` regex.
    #[tokio::test]
    async fn list_dialogs_dsl_payload_search() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        // filter=payload =~ 'user2'  (the From header of dialog 2)
        let resp = app
            .oneshot(test_request(
                "/v1/dialogs?filter=payload%20%3D~%20%27user2%27",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 1);
        assert_eq!(parsed["dialogs"][0]["from_user"], "user2");
        Ok(())
    }

    /// An unparseable DSL `filter` is a 400 that says so, not a silent
    /// unfiltered 200. A structured query a client got wrong must fail loudly,
    /// so it learns the expression was rejected rather than acting on every row
    /// (the deliberate difference from the `from` regex, which is best-effort).
    #[tokio::test]
    async fn list_dialogs_dsl_invalid_filter_is_400() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        // filter=from.user ==   (no value: does not parse)
        let resp = app
            .oneshot(test_request("/v1/dialogs?filter=from.user%20%3D%3D")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── `filter` accepts a diagnostic alias on every route ────────────

    /// `populate_dialogs` plus answers that separate the aliases: `call-1`
    /// rings 5 s after its INVITE (post-dial delay 5 s) and `call-2` is
    /// refused with a 486, so it is `Failed`. `call-0` stays unanswered.
    ///
    /// `problems` therefore selects `call-2` alone on the shipped thresholds,
    /// and `slow-setup` selects `call-1` only when the post-dial-delay
    /// threshold is under 5 s — each alias picks a strict subset, so a route
    /// that ignored the filter could not pass by returning everything.
    fn populate_alias_fixture(state: &ApiState) -> Result<(), TestError> {
        populate_dialogs(state)?;
        let mut ds = state.dialog_store.write();
        let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("valid fixture timestamp")?;
        let localhost = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        for (i, status, after_secs) in [(1, "180 Ringing", 5), (2, "486 Busy Here", 1)] {
            let raw = build_sip(
                &format!("SIP/2.0 {status}"),
                &[
                    &format!("From: <sip:user{i}@example.com>;tag=t{i}"),
                    "To: <sip:bob@example.com>;tag=callee",
                    &format!("Call-ID: call-{i}@test"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            let msg = crate::sip::parser::parse_sip(
                &raw,
                ts + chrono::Duration::seconds(after_secs),
                localhost,
                localhost,
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?;
            ds.process_message(msg);
        }
        Ok(())
    }

    /// Percent-encode a query value, so an expansion's spaces, quotes and
    /// comparison operators reach the handler as written.
    fn query_encode(value: &str) -> String {
        value
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }

    /// GET `uri` through the full router and return the status and JSON body.
    async fn get_json(state: &ApiState, uri: &str) -> Result<(StatusCode, Value), TestError> {
        let resp = build_router(state.clone())
            .oneshot(test_request(uri)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let status = resp.status();
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON from {uri}: {e:?}"))?;
        Ok((status, parsed))
    }

    /// For every diagnostic alias, `{route}filter=<alias>` answers `200` with
    /// exactly the body `{route}filter=<its expansion>` answers.
    ///
    /// The expansion is taken from `expand_alias` with the state's own
    /// thresholds, so this is a statement about the route, not a second copy
    /// of the alias table. Returns the `problems` body for the caller's
    /// route-specific check that the alias narrowed the selection.
    async fn assert_every_alias_is_its_expansion(
        state: &ApiState,
        route: &str,
    ) -> Result<Value, TestError> {
        let mut problems = Value::Null;
        for alias in crate::sip::dsl::DIAGNOSTIC_ALIASES {
            let expansion = crate::sip::dsl::expand_alias(alias, &state.alias_thresholds)
                .ok_or_else(|| format!("{alias} is a listed alias"))?;
            let (alias_status, by_alias) =
                get_json(state, &format!("{route}filter={alias}")).await?;
            assert_eq!(
                alias_status,
                StatusCode::OK,
                "{route}filter={alias} must be accepted: {by_alias}"
            );
            let (expansion_status, by_expansion) = get_json(
                state,
                &format!("{route}filter={}", query_encode(&expansion)),
            )
            .await?;
            assert_eq!(
                expansion_status,
                StatusCode::OK,
                "{expansion}: {by_expansion}"
            );
            assert_eq!(
                by_alias, by_expansion,
                "{route}filter={alias} must answer what its expansion `{expansion}` answers"
            );
            if alias == "problems" {
                problems = by_alias;
            }
        }
        Ok(problems)
    }

    /// `GET /v1/dialogs?filter=<alias>` selects the dialogs its expansion
    /// selects. It answered `400 unexpected input at position 0` for every
    /// alias, while `--filter problems` and the MCP `filter` accepted them.
    #[tokio::test]
    async fn list_dialogs_filter_accepts_every_alias() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        let problems = assert_every_alias_is_its_expansion(&state, "/v1/dialogs?").await?;
        assert_eq!(
            problems["total"], 1,
            "problems narrows to the 486: {problems}"
        );
        assert_eq!(problems["dialogs"][0]["call_id"], "call-2@test");
        Ok(())
    }

    /// `GET /v1/aggregate?filter=<alias>` counts the dialogs its expansion
    /// counts.
    #[tokio::test]
    async fn aggregate_filter_accepts_every_alias() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        let problems =
            assert_every_alias_is_its_expansion(&state, "/v1/aggregate?by=state&").await?;
        assert_eq!(
            problems["total_matched"], 1,
            "problems narrows to the 486: {problems}"
        );
        Ok(())
    }

    /// `GET /v1/dialogs/rates?filter=<alias>` groups the dialogs its
    /// expansion groups.
    #[tokio::test]
    async fn dialog_rates_filter_accepts_every_alias() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        let problems =
            assert_every_alias_is_its_expansion(&state, "/v1/dialogs/rates?by=method&").await?;
        assert_eq!(
            problems["total_matched"], 1,
            "problems narrows to the 486: {problems}"
        );
        Ok(())
    }

    /// `GET /v1/talkers?filter=<alias>` ranks the dialogs its expansion
    /// ranks.
    #[tokio::test]
    async fn talkers_filter_accepts_every_alias() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        let problems = assert_every_alias_is_its_expansion(&state, "/v1/talkers?by=ip&").await?;
        assert_eq!(
            problems["total_matched"], 1,
            "problems narrows to the 486: {problems}"
        );
        Ok(())
    }

    /// The thresholds an alias compares against are the state's, not the
    /// shipped figures: `slow-setup` at a 3 s post-dial-delay threshold
    /// selects the call that rang after 5 s, which the shipped threshold
    /// does not.
    #[tokio::test]
    async fn a_rest_alias_compares_against_the_states_thresholds() -> Result<(), TestError> {
        let mut state = make_state();
        populate_alias_fixture(&state)?;
        let (status, shipped) = get_json(&state, "/v1/dialogs?filter=slow-setup").await?;
        assert_eq!(status, StatusCode::OK, "{shipped}");
        assert_eq!(
            shipped["total"], 0,
            "5 s is under the shipped threshold: {shipped}"
        );

        state.alias_thresholds = crate::sip::dsl::AliasThresholds {
            pdd_secs: 3.0,
            ..crate::sip::dsl::AliasThresholds::default()
        };
        let (status, tuned) = get_json(&state, "/v1/dialogs?filter=slow-setup").await?;
        assert_eq!(status, StatusCode::OK, "{tuned}");
        assert_eq!(tuned["total"], 1, "5 s is over a 3 s threshold: {tuned}");
        assert_eq!(tuned["dialogs"][0]["call_id"], "call-1@test");
        Ok(())
    }

    /// A name that is no alias is still a `400` on every route that takes a
    /// `filter`, and the detail names the text and points at the alias list,
    /// so a client with a typo learns both what was refused and where the
    /// accepted names are. Accepting aliases must not turn an unknown word
    /// into an unfiltered page.
    #[tokio::test]
    async fn an_unknown_filter_name_is_still_a_400_naming_it() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        for route in [
            "/v1/dialogs?",
            "/v1/aggregate?by=state&",
            "/v1/dialogs/rates?by=method&",
            "/v1/talkers?by=ip&",
        ] {
            let (status, body) = get_json(&state, &format!("{route}filter=slow_setup")).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route}: {body}");
            let detail = body["detail"].as_str().ok_or("a 400 carries detail")?;
            assert!(
                detail.starts_with("filter: ") && detail.contains("'slow_setup'"),
                "{route}: the detail names the refused text: {detail}"
            );
            assert!(
                detail.contains("diagnostic aliases"),
                "{route}: the detail points at the alias list: {detail}"
            );
        }
        Ok(())
    }

    // ── named filters: `named`, GET /v1/filters, GET /v1/filters/validate ──
    //
    // The lib tests run with the installed `[filters]` table empty, so these
    // drive `named` with the built-in aliases and unknown names; the pure
    // rule is driven with any table in `crate::sip::filter_request`, and
    // `tests/named_filters_api_test.rs` drives these routes with a table
    // installed.

    /// The four routes that take a `filter`, with the parameters each also
    /// needs, ready for `filter=` or `named=` to be appended.
    const FILTER_ROUTES: [&str; 4] = [
        "/v1/dialogs?",
        "/v1/aggregate?by=state&",
        "/v1/dialogs/rates?by=method&",
        "/v1/talkers?by=ip&",
    ];

    /// The `detail` of a `400` from `uri`.
    async fn detail_of_400(state: &ApiState, uri: &str) -> Result<String, TestError> {
        let (status, body) = get_json(state, uri).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        Ok(body["detail"]
            .as_str()
            .ok_or_else(|| format!("{uri}: a 400 carries detail: {body}"))?
            .to_owned())
    }

    /// `named=<alias>` answers what `filter=<alias>` answers, on each route.
    async fn assert_named_alias_is_filter_alias(route: &str) -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        for alias in crate::sip::dsl::DIAGNOSTIC_ALIASES {
            let (named_status, by_name) =
                get_json(&state, &format!("{route}named={alias}")).await?;
            let (filter_status, by_filter) =
                get_json(&state, &format!("{route}filter={alias}")).await?;
            assert_eq!(
                named_status,
                StatusCode::OK,
                "{route}named={alias}: {by_name}"
            );
            assert_eq!(filter_status, StatusCode::OK, "{route}filter={alias}");
            assert_eq!(by_name, by_filter, "{route}named={alias} is filter={alias}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn list_dialogs_named_alias_is_the_filter_alias() -> Result<(), TestError> {
        assert_named_alias_is_filter_alias(FILTER_ROUTES[0]).await
    }

    #[tokio::test]
    async fn aggregate_named_alias_is_the_filter_alias() -> Result<(), TestError> {
        assert_named_alias_is_filter_alias(FILTER_ROUTES[1]).await
    }

    #[tokio::test]
    async fn rates_named_alias_is_the_filter_alias() -> Result<(), TestError> {
        assert_named_alias_is_filter_alias(FILTER_ROUTES[2]).await
    }

    #[tokio::test]
    async fn talkers_named_alias_is_the_filter_alias() -> Result<(), TestError> {
        assert_named_alias_is_filter_alias(FILTER_ROUTES[3]).await
    }

    /// `named=problems` narrows: the fixture's 486 is the one problem call.
    #[tokio::test]
    async fn named_problems_narrows_the_dialog_list() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        let (status, body) = get_json(&state, "/v1/dialogs?named=problems").await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 1, "the one problem call: {body}");
        assert_eq!(body["dialogs"][0]["call_id"], "call-2@test", "{body}");
        Ok(())
    }

    /// A leading `@` in `named` is accepted: `named=@problems` is
    /// `named=problems`.
    #[tokio::test]
    async fn named_accepts_a_leading_at_sign() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        let (status, with_at) = get_json(&state, "/v1/dialogs?named=%40problems").await?;
        assert_eq!(status, StatusCode::OK, "{with_at}");
        assert_eq!(with_at["total"], 1, "narrowed, not every row: {with_at}");
        let (_, bare) = get_json(&state, "/v1/dialogs?named=problems").await?;
        assert_eq!(with_at, bare, "the @ is optional");
        Ok(())
    }

    /// `filter` and `named` together are a `400` on every route, with the
    /// one conflict message.
    #[tokio::test]
    async fn filter_and_named_together_are_a_400_on_every_route() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        for route in FILTER_ROUTES {
            let detail =
                detail_of_400(&state, &format!("{route}filter=problems&named=one-way")).await?;
            assert_eq!(
                detail,
                crate::sip::filter_request::CONFLICT_MESSAGE,
                "{route}: the conflict message"
            );
        }
        Ok(())
    }

    /// An unknown name is a `400` on every route, naming it and the names
    /// that are defined.
    #[tokio::test]
    async fn an_unknown_named_filter_is_a_400_on_every_route() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        let want = format!(
            "named: {}",
            crate::sip::named_filters::unknown_reference_message(
                "support",
                &crate::sip::named_filters::installed()
            )
        );
        for route in FILTER_ROUTES {
            let detail = detail_of_400(&state, &format!("{route}named=support")).await?;
            assert_eq!(detail, want, "{route}: the reason");
        }
        Ok(())
    }

    /// An empty `named` is a `400`, not an unfiltered answer.
    #[tokio::test]
    async fn an_empty_named_is_a_400_on_every_route() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        for route in FILTER_ROUTES {
            let detail = detail_of_400(&state, &format!("{route}named=")).await?;
            assert_eq!(
                detail,
                format!("named: {}", crate::sip::filter_request::EMPTY_NAME_MESSAGE),
                "{route}"
            );
        }
        Ok(())
    }

    /// An expression in `named` is refused as a name, not run as a filter.
    #[tokio::test]
    async fn an_expression_in_named_is_a_400() -> Result<(), TestError> {
        let state = make_state();
        populate_alias_fixture(&state)?;
        let detail = detail_of_400(
            &state,
            &format!("/v1/dialogs?named={}", query_encode("method == INVITE")),
        )
        .await?;
        assert!(
            detail.starts_with("named: '@method == INVITE' is not a defined filter"),
            "{detail}"
        );
        Ok(())
    }

    /// The `filter` refusal is unchanged by `named`: `filter: ` and the
    /// parser's message.
    #[tokio::test]
    async fn an_invalid_filter_keeps_its_detail() -> Result<(), TestError> {
        let state = make_state();
        let expr = "state == InCall )";
        let detail = detail_of_400(
            &state,
            &format!("/v1/dialogs?filter={}", query_encode(expr)),
        )
        .await?;
        let parser = match crate::sip::dsl::parse_filter(expr, &state.alias_thresholds) {
            Ok(_) => return Err("the parser accepted it".into()),
            Err(e) => e.to_string(),
        };
        assert_eq!(detail, format!("filter: {parser}"), "unchanged");
        Ok(())
    }

    /// `GET /v1/filters` lists the installed table: empty here.
    #[tokio::test]
    async fn the_filter_list_is_empty_with_no_table() -> Result<(), TestError> {
        let state = make_state();
        let (status, body) = get_json(&state, "/v1/filters").await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            serde_json::json!({"schema_version": 1, "filters": []}),
            "no entries"
        );
        Ok(())
    }

    /// `GET /v1/filters` is behind the bearer guard like every `/v1` route.
    #[tokio::test]
    async fn the_filter_list_needs_a_credential() -> Result<(), TestError> {
        let state = make_state_with_key("named-filters-key");
        let resp = build_router(state)
            .oneshot(test_request("/v1/filters")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no credential");
        Ok(())
    }

    /// `GET /v1/filters` with the credential answers.
    #[tokio::test]
    async fn the_filter_list_answers_with_a_credential() -> Result<(), TestError> {
        let state = make_state_with_key("named-filters-key");
        let resp = build_router(state)
            .oneshot(test_request_with_header(
                "/v1/filters",
                "authorization",
                "Bearer named-filters-key",
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK, "credential accepted");
        Ok(())
    }

    /// `GET /v1/filters` takes no write: a POST is refused.
    #[tokio::test]
    async fn the_filter_list_is_read_only() -> Result<(), TestError> {
        let state = make_state();
        let mut req = test_request("/v1/filters")?;
        *req.method_mut() = axum::http::Method::POST;
        let resp = build_router(state)
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "no write");
        Ok(())
    }

    /// The validation answer for `expr`, which must be a `200`.
    async fn validation(state: &ApiState, expr: &str) -> Result<Value, TestError> {
        let uri = format!("/v1/filters/validate?expr={}", query_encode(expr));
        let (status, body) = get_json(state, &uri).await?;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        Ok(body)
    }

    #[tokio::test]
    async fn a_valid_expression_validates_over_rest() -> Result<(), TestError> {
        let body = validation(&make_state(), "method == INVITE").await?;
        assert_eq!(
            body,
            serde_json::json!({
                "schema_version": 1,
                "expr": "method == INVITE",
                "valid": true,
                "error": null,
                "position": null
            }),
            "valid"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_alias_validates_over_rest() -> Result<(), TestError> {
        let body = validation(&make_state(), "problems").await?;
        assert_eq!(body["valid"], true, "{body}");
        Ok(())
    }

    #[tokio::test]
    async fn an_at_alias_validates_over_rest() -> Result<(), TestError> {
        let body = validation(&make_state(), "@one-way AND method == INVITE").await?;
        assert_eq!(body["valid"], true, "{body}");
        Ok(())
    }

    #[tokio::test]
    async fn an_invalid_expression_reports_position_over_rest() -> Result<(), TestError> {
        let body = validation(&make_state(), "state == InCall )").await?;
        assert_eq!(body["valid"], false, "{body}");
        assert_eq!(body["position"], 16, "{body}");
        let error = body["error"].as_str().ok_or("an error")?;
        assert!(error.contains(" at position 16: ')'"), "{error}");
        Ok(())
    }

    /// The validation's `error` is the text the same expression's `filter`
    /// `400` carries after `filter: `, on every route.
    #[tokio::test]
    async fn the_validation_error_is_the_filter_400_text() -> Result<(), TestError> {
        let state = make_state();
        for expr in ["state == InCall )", "method ==", "@nope", "staet == InCall"] {
            let body = validation(&state, expr).await?;
            let error = body["error"].as_str().ok_or("an error")?.to_owned();
            for route in FILTER_ROUTES {
                let detail =
                    detail_of_400(&state, &format!("{route}filter={}", query_encode(expr))).await?;
                assert_eq!(detail, format!("filter: {error}"), "{route} for '{expr}'");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_validation_position_counts_characters() -> Result<(), TestError> {
        let body = validation(&make_state(), "from.user == 'é' )").await?;
        assert_eq!(body["position"], 17, "{body}");
        Ok(())
    }

    #[tokio::test]
    async fn an_undefined_name_validates_false_without_a_position() -> Result<(), TestError> {
        let body = validation(&make_state(), "@nope").await?;
        assert_eq!(body["valid"], false, "{body}");
        assert_eq!(body["position"], Value::Null, "{body}");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.starts_with("'@nope' is not a defined filter")),
            "{body}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_empty_expression_validates_false() -> Result<(), TestError> {
        let body = validation(&make_state(), "").await?;
        assert_eq!(body["valid"], false, "{body}");
        assert_eq!(body["error"], "filter expression is empty", "{body}");
        assert_eq!(body["position"], Value::Null, "{body}");
        Ok(())
    }

    #[tokio::test]
    async fn the_validated_expression_is_echoed_verbatim() -> Result<(), TestError> {
        let body = validation(&make_state(), "  method ==  INVITE ").await?;
        assert_eq!(body["expr"], "  method ==  INVITE ", "{body}");
        assert_eq!(body["valid"], true, "{body}");
        Ok(())
    }

    /// No `expr` is a `400` naming the parameter, not a validation of
    /// nothing.
    #[tokio::test]
    async fn validation_without_expr_is_a_400() -> Result<(), TestError> {
        let detail = detail_of_400(&make_state(), "/v1/filters/validate").await?;
        assert!(detail.starts_with("expr"), "{detail}");
        Ok(())
    }

    /// `GET /v1/filters/validate` is behind the bearer guard.
    #[tokio::test]
    async fn validation_needs_a_credential() -> Result<(), TestError> {
        let state = make_state_with_key("named-filters-key");
        let resp = build_router(state)
            .oneshot(test_request("/v1/filters/validate?expr=problems")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no credential");
        Ok(())
    }

    /// The validation reads no dialog: it answers the same on an empty store
    /// and a populated one.
    #[tokio::test]
    async fn validation_does_not_depend_on_the_store() -> Result<(), TestError> {
        let empty = make_state();
        let full = make_state();
        populate_alias_fixture(&full)?;
        for expr in ["problems", "state == InCall )", "@nope"] {
            assert_eq!(
                validation(&empty, expr).await?,
                validation(&full, expr).await?,
                "'{expr}'"
            );
        }
        Ok(())
    }

    /// Two characters the URL must encode, `&` and `#`, reach the parser as
    /// written.
    #[tokio::test]
    async fn validation_reads_an_encoded_expression_as_written() -> Result<(), TestError> {
        let body = validation(&make_state(), "from.user == 'a&b#c'").await?;
        assert_eq!(body["expr"], "from.user == 'a&b#c'", "{body}");
        assert_eq!(body["valid"], true, "{body}");
        Ok(())
    }

    // ── list_dialogs time window (PAR3: search_by_time) ───────────────

    /// `after` excludes dialogs that opened before it. The fixture's three
    /// dialogs open at 12:00, so an `after` of 13:00 admits none. Closes the
    /// search_by_time REST gap: a wall-clock window was unreachable over REST.
    #[tokio::test]
    async fn list_dialogs_after_excludes_earlier_dialogs() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // all open at 2024-06-15T12:00:00Z
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs?after=2024-06-15T13:00:00Z")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 0);
        assert_eq!(parsed["total"], 0);
        Ok(())
    }

    /// `after` admits dialogs that opened at or after it.
    #[tokio::test]
    async fn list_dialogs_after_admits_later_dialogs() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs?after=2024-06-15T11:00:00Z")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 3);
        Ok(())
    }

    /// `before` excludes dialogs that opened after it.
    #[tokio::test]
    async fn list_dialogs_before_excludes_later_dialogs() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs?before=2024-06-15T11:00:00Z")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 0);
        Ok(())
    }

    /// `before` is EXCLUSIVE at the boundary: a dialog at exactly `before` is
    /// outside the window, while a dialog at exactly `after` is inside it. That
    /// is the half-open `[after, before)` rule REST now shares with the MCP
    /// `search_by_time` tool through `cursor::in_time_window` — before the
    /// unification `before` was inclusive here, so a boundary dialog fell into
    /// two adjacent windows at once.
    #[tokio::test]
    async fn list_dialogs_before_is_exclusive_at_the_boundary() -> Result<(), TestError> {
        // `before` == the dialogs' own instant -> excluded (exclusive upper).
        let state = make_state();
        populate_dialogs(&state)?; // all open at 2024-06-15T12:00:00Z
        let resp = build_router(state)
            .oneshot(test_request("/v1/dialogs?before=2024-06-15T12:00:00Z")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(
            parsed["dialogs"].as_array().ok_or("array")?.len(),
            0,
            "a dialog at exactly `before` is outside the half-open window"
        );

        // `after` == the same instant -> included (inclusive lower): the shared
        // boundary belongs to the next window, counted exactly once.
        let state = make_state();
        populate_dialogs(&state)?;
        let resp = build_router(state)
            .oneshot(test_request("/v1/dialogs?after=2024-06-15T12:00:00Z")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let parsed: Value = serde_json::from_str(&body_to_string(resp.into_body()).await?)
            .map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(
            parsed["dialogs"].as_array().ok_or("array")?.len(),
            3,
            "a dialog at exactly `after` is inside the window"
        );
        Ok(())
    }

    /// A timestamp that is not RFC 3339 is a 400, not a silently ignored
    /// window, so a client learns its query was malformed rather than reading
    /// an unfiltered page as the answer to its question.
    #[tokio::test]
    async fn list_dialogs_invalid_timestamp_is_400() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs?after=notatimestamp")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    // ── list_* filtered-total (pagination correctness) ────────────────

    /// With a filter applied, `total` reflects the FILTERED result-set size
    /// (what the returned rows are drawn from), not the unfiltered store, so
    /// a client paging by `total` terminates instead of over-paging.
    #[tokio::test]
    async fn list_dialogs_total_reflects_filtered_count() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // 3 dialogs: user0, user1, user2
        let app = build_router(state);

        // from=user1 matches exactly one dialog.
        let resp = app
            .oneshot(test_request("/v1/dialogs?from=user1")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"].as_array().ok_or("array")?.len(), 1);
        assert_eq!(
            parsed["total"], 1,
            "total must be the filtered count, not 3"
        );
        Ok(())
    }

    /// An `orphaned` filter that excludes every stream yields `total` 0, so a
    /// client paging by `total` stops immediately rather than requesting
    /// empty pages up to the unfiltered store size.
    #[tokio::test]
    async fn list_streams_total_reflects_filtered_count() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x9999_0001, 40000, 50000)?;
        add_stream(&state, 0x9999_0002, 40002, 50002)?;
        let app = build_router(state);

        // No SDP named either stream, so no dialog claims them and
        // `orphaned=false` excludes both.
        let resp = app
            .oneshot(test_request("/v1/streams?orphaned=false")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["streams"].as_array().ok_or("array")?.len(), 0);
        assert_eq!(
            parsed["total"], 0,
            "total must be the filtered count, not 2"
        );
        Ok(())
    }

    /// Paging by `total`/`limit` over a filtered dialog list visits exactly
    /// the filtered rows once and then terminates (no over-paging past the
    /// filtered set).
    #[tokio::test]
    async fn list_dialogs_filtered_paging_terminates() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?; // user0, user1, user2

        // Filter "user[12]" (URL-encoded) matches user1 and user2 => 2 rows.
        let filter = "/v1/dialogs?from=user%5B12%5D";
        let first = build_router(state.clone())
            .oneshot(test_request(&format!("{filter}&offset=0&limit=1"))?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let parsed: Value = serde_json::from_str(&body_to_string(first.into_body()).await?)
            .map_err(|e| format!("json: {e:?}"))?;
        let total = parsed["total"].as_u64().ok_or("total")?;
        assert_eq!(total, 2, "filtered total should be 2, not the store's 3");

        // Walk pages of size 1 by `total` and collect exactly `total` rows.
        let limit = 1u64;
        let mut collected = 0u64;
        let mut offset = 0u64;
        while offset < total {
            let uri = format!("{filter}&offset={offset}&limit={limit}");
            let r = build_router(state.clone())
                .oneshot(test_request(&uri)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            let p: Value = serde_json::from_str(&body_to_string(r.into_body()).await?)
                .map_err(|e| format!("json: {e:?}"))?;
            collected += p["dialogs"].as_array().ok_or("array")?.len() as u64;
            offset += limit;
        }
        assert_eq!(
            collected, total,
            "paging by total must visit exactly the filtered rows"
        );
        Ok(())
    }

    // ── metrics with stream data ──────────────────────────────────────

    /// `/metrics` with stream data returns 200, the Prometheus content
    /// type, and `sipnab_` metrics.
    #[tokio::test]
    async fn get_metrics_with_streams_populates_rtp() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        add_stream(&state, 0x6666_6666, 26000, 36000)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/metrics")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        // content-type header set by the handler
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("text/plain"), "got content-type: {ct}");

        let body = body_to_string(resp.into_body()).await?;
        assert!(body.contains("sipnab_"));
        Ok(())
    }

    // ── stats with empty stores ───────────────────────────────────────

    /// `/v1/stats` on empty stores reports total 0 and `null` PDD
    /// percentiles.
    #[tokio::test]
    async fn stats_empty_store_has_null_percentiles() -> Result<(), TestError> {
        let state = make_state();
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/stats")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_to_string(resp.into_body()).await?;
        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| format!("valid JSON: {e:?}"))?;
        assert_eq!(parsed["dialogs"]["total"], 0);
        // percentile(&[], _) is None -> serialized as null
        assert!(parsed["timing"]["pdd_p50_ms"].is_null());
        Ok(())
    }

    // ── auth guard arms ───────────────────────────────────────────────

    /// With no credential configured, auth is disabled and requests pass.
    #[tokio::test]
    async fn auth_no_key_configured_allows_request() -> Result<(), TestError> {
        // make_state has api_key = None -> check_auth short-circuits to Ok.
        let state = make_state();
        populate_dialogs(&state)?;
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/v1/dialogs")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        Ok(())
    }

    /// A non-Bearer scheme (`Basic ...`) is rejected with 401.
    #[tokio::test]
    async fn auth_non_bearer_scheme_returns_401() -> Result<(), TestError> {
        let state = make_state_with_key("secret-key");
        let app = build_router(state);

        // "Basic ..." does not start with "Bearer " -> 401.
        let req = test_request_with_header("/v1/dialogs", "Authorization", "Basic secret-key")?;
        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    /// An Authorization value that fails `to_str()` (non-visible-ASCII) is
    /// rejected with 401.
    #[tokio::test]
    async fn auth_non_ascii_header_returns_401() -> Result<(), TestError> {
        let state = make_state_with_key("secret-key");
        let app = build_router(state);

        // A non-visible-ASCII header value makes to_str() fail -> 401.
        let req = test_request_with_header("/v1/dialogs", "Authorization", "Bearer \u{00ff}key")?;
        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    /// `/health` bypasses the guard: 200 "ok" even with a key configured.
    #[tokio::test]
    async fn health_check_ignores_rate_limit_and_auth() -> Result<(), TestError> {
        // /health is not guarded; works even with a key configured.
        let state = make_state_with_key("secret-key");
        let app = build_router(state);

        let resp = app
            .oneshot(test_request("/health")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_to_string(resp.into_body()).await?, "ok");
        Ok(())
    }

    // ── helper unit tests ─────────────────────────────────────────────

    /// Any percentile of a single-element slice is that element.
    #[test]
    fn percentile_single_element() -> Result<(), TestError> {
        let one = vec![42];
        assert_eq!(percentile(&one, 0), Some(42));
        assert_eq!(percentile(&one, 50), Some(42));
        assert_eq!(percentile(&one, 100), Some(42));
        Ok(())
    }

    /// Percentiles of an empty slice are `None`.
    #[test]
    fn percentile_empty_is_none() -> Result<(), TestError> {
        assert_eq!(percentile(&[], 50), None);
        assert_eq!(percentile(&[], 99), None);
        Ok(())
    }

    /// A loss-free, jitter-free PCMU stream scores between 3.0 and 5.0.
    #[test]
    fn approximate_mos_clean_stream_is_high() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x7777_7777, 27000, 37000)?;
        let ss = state.stream_store.read();
        let s = ss.iter().next().ok_or("one stream")?;
        let mos = approximate_mos(s, quality::MosDelay::from_capture(&ss));
        // A loss-free, jitter-free PCMU stream should score well above 3.0.
        assert!(mos > 3.0, "expected good MOS, got {mos}");
        assert!(mos <= 5.0, "MOS should not exceed ceiling, got {mos}");
        Ok(())
    }

    /// `dialog_summary` emits the canonical projection keys (`call_id`,
    /// `method`, `timing`, `created_at`).
    #[test]
    fn dialog_summary_shape() -> Result<(), TestError> {
        let state = make_state();
        populate_dialogs(&state)?;
        let ds = state.dialog_store.read();
        let d = ds.iter().next().ok_or("one dialog")?;
        let summary = dialog_summary(d);
        assert!(summary["call_id"].is_string());
        assert_eq!(summary["method"], "INVITE");
        assert!(summary["timing"].is_object());
        assert!(summary["created_at"].is_string());
        Ok(())
    }

    /// The REST stream row CARRIES a round trip when the store has one, and
    /// omits the key when it does not.
    ///
    /// Behavioral on purpose. The parity gate in `tests/surface_parity_test.rs`
    /// scans source text, and once its REST scope had to include
    /// `src/output/model.rs` — which is where the field is DECLARED — it could
    /// no longer tell a populated field from a declared one. Deleting the
    /// round-trip fill (then `.with_round_trip(...)` in `stream_summary`, now
    /// the store lookup in `StreamSummary::of`) left that gate green, which a
    /// mutation run caught and is the only reason this test exists.
    ///
    /// A text scan cannot express "the handler fills this in". This can.
    #[test]
    fn stream_summary_carries_a_round_trip_when_one_was_reported() -> Result<(), TestError> {
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport, RtcpPacket};

        let state = make_state();
        add_stream(&state, 0x7777_7777, 29000, 39000)?;

        let seen_at = chrono::DateTime::from_timestamp(1_700_000_100, 0).ok_or("ts")?;
        {
            let mut ss = state.stream_store.write();
            ss.process_rtcp(
                &[RtcpPacket::ReceiverReport(ReceiverReport {
                    ssrc: 0x9999,
                    reports: vec![ReceptionReport {
                        ssrc: 0x7777_7777,
                        fraction_lost: 0,
                        cumulative_lost: 0,
                        highest_seq: 10,
                        jitter: 5,
                        last_sr: crate::rtp::rtcp::compact_ntp_for_test(
                            seen_at - chrono::TimeDelta::milliseconds(120),
                        ),
                        delay_since_sr: 0,
                    }],
                })],
                seen_at,
                None,
            );
        }

        let ss = state.stream_store.read();
        let s = ss.iter().next().ok_or("one stream")?;
        let v = stream_summary(s, &ss);

        let ms = v["round_trip_ms"].as_f64().ok_or_else(|| {
            format!("the REST row must carry the round trip the store resolved: {v}")
        })?;
        assert!(
            (ms - 120.0).abs() < 2.0,
            "expected ~120 ms from the SR echo, got {ms}"
        );
        assert_eq!(v["round_trip_source"], "sender_report_echo");
        Ok(())
    }

    /// A stream nobody reported on omits the key rather than reporting 0 ms.
    #[test]
    fn stream_summary_omits_the_round_trip_when_nothing_measured_one() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x6666_6666, 27000, 37000)?;
        let ss = state.stream_store.read();
        let s = ss.iter().next().ok_or("one stream")?;
        let v = stream_summary(s, &ss);

        assert!(
            v.get("round_trip_ms").is_none(),
            "no RTCP means no latency figure, and an absent key is not 0 ms: {v}"
        );
        // Anti-vacuity: the row is otherwise populated, so the absence above is
        // about the round trip and not about an empty summary.
        assert!(v["jitter_ms"].is_number() && v["mos"].is_number());
        Ok(())
    }

    /// `stream_summary` emits `0x`-prefixed SSRC, numeric MOS, and
    /// `orphaned`.
    #[test]
    fn stream_summary_shape() -> Result<(), TestError> {
        let state = make_state();
        add_stream(&state, 0x8888_8888, 28000, 38000)?;
        let ss = state.stream_store.read();
        let s = ss.iter().next().ok_or("one stream")?;
        let summary = stream_summary(s, &ss);
        assert_eq!(summary["ssrc"], "0x88888888");
        assert!(summary["mos"].is_number());
        // No SDP named this stream, so no dialog claims it — which is what
        // `orphaned` reports. It read `false` here while the flag waited out a
        // 30-second timeout that a test never advances past.
        assert_eq!(summary["orphaned"], true);
        Ok(())
    }

    /// Port 0 (OS-assigned ephemeral) parses to loopback:0.
    #[test]
    fn parse_bind_addr_port_zero() -> Result<(), TestError> {
        let addr = parse_bind_addr("0").map_err(|e| format!("parse: {e:?}"))?;
        assert_eq!(addr.port(), 0);
        assert!(addr.ip().is_loopback());
        Ok(())
    }

    /// A bare ":" is rejected (empty port).
    #[test]
    fn parse_bind_addr_colon_only_is_invalid() -> Result<(), TestError> {
        // ":" strips to empty, which is not a valid u16 and not a SocketAddr.
        assert!(parse_bind_addr(":").is_err());
        Ok(())
    }

    /// A port above `u16::MAX` is rejected on every parse branch.
    #[test]
    fn parse_bind_addr_out_of_range_port_is_invalid() -> Result<(), TestError> {
        // 70000 > u16::MAX so the bare-port branch fails, then SocketAddr parse fails.
        assert!(parse_bind_addr("70000").is_err());
        Ok(())
    }

    /// A bracketed IPv6 `[::1]:port` address parses.
    #[test]
    fn parse_bind_addr_ipv6_full() -> Result<(), TestError> {
        let addr = parse_bind_addr("[::1]:8080").map_err(|e| format!("parse: {e:?}"))?;
        assert_eq!(addr.port(), 8080);
        assert!(addr.ip().is_loopback());
        Ok(())
    }

    /// Each source IP gets its own rate-limit bucket.
    #[test]
    fn rate_limiter_separate_ips_independent() -> Result<(), TestError> {
        let clock = ManualClock::new();
        let mut limiter = RateLimiter::with_clock(1, 1024, clock.reader());
        let ip_a = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip_b = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));
        assert!(limiter.check(ip_a));
        // Different IP has its own bucket.
        assert!(limiter.check(ip_b));
        // ip_a is now over its limit.
        assert!(!limiter.check(ip_a));
        Ok(())
    }

    // ── The persistence runtime gate ────────────────────────────────

    /// A gate-carrying state with a static bearer key.
    fn make_state_with_gate(gate: &Arc<crate::output::persistence::PersistenceGate>) -> ApiState {
        ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            persistence_gate: Arc::clone(gate),
            ..make_state_with_key(GATE_KEY)
        }
    }

    /// The bearer key every persistence test authenticates with.
    const GATE_KEY: &str = "gate-test-key";

    fn test_post(uri: &str, body: &str) -> Result<Request<Body>, TestError> {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .map_err(|e| format!("build request: {e:?}"))?;
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            12345,
        )));
        Ok(req)
    }

    fn test_post_with_key(uri: &str, body: &str, key: &str) -> Result<Request<Body>, TestError> {
        let mut req = test_post(uri, body)?;
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {key}")
                .parse()
                .map_err(|e| format!("header value: {e:?}"))?,
        );
        Ok(req)
    }

    fn test_get_with_key(uri: &str, key: &str) -> Result<Request<Body>, TestError> {
        test_request_with_header(uri, "authorization", &format!("Bearer {key}"))
    }

    async fn json_of(resp: axum::response::Response) -> Result<Value, TestError> {
        Ok(
            serde_json::from_str(&body_to_string(resp.into_body()).await?)
                .map_err(|e| format!("valid JSON: {e:?}"))?,
        )
    }

    // ── The TFPS routes ──────────────────────────────────────────────

    /// A `tfps_ctl` that prints `text`, in its own directory.
    fn fake_tfps(text: &str) -> Result<tempfile::TempDir, TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("tfps_ctl");
        std::fs::write(
            &path,
            format!("#!/bin/sh\ncat <<'SIPNAB_FIXTURE'\n{text}\nSIPNAB_FIXTURE\n"),
        )
        .map_err(|e| format!("write: {e:?}"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod: {e:?}"))?;
        Ok(dir)
    }

    /// The static key the TFPS tests read with. Static keys are `full`, so
    /// it never acts; ban and unban use [`tfps_action_token`].
    const TFPS_KEY: &str = "tfps-route-test-key";
    /// The signing key the TFPS tests mint their `actions` token with.
    /// The signing key the TFPS route tests mint action tokens with.
    fn tfps_signing_key() -> &'static [u8] {
        crate::test_material::key_bytes("tfps-route-signing")
    }

    /// A token with scope `actions`, the one credential that reaches ban and
    /// unban once the server enables them.
    fn tfps_action_token() -> String {
        crate::auth::mint(
            tfps_signing_key(),
            "tfps-actions",
            chrono::Utc::now().timestamp() + 3600,
            crate::auth::AUDIENCE_API,
            crate::auth::SCOPE_ACTIONS,
        )
    }

    /// A verifier taking the static read key and tokens signed for actions.
    fn tfps_verifier() -> Arc<crate::auth::TokenVerifier> {
        Arc::new(crate::auth::TokenVerifier::new(
            crate::auth::VerifierConfig {
                signing_keys: vec![tfps_signing_key().to_vec()],
                static_keys: vec![TFPS_KEY.to_string()],
                audience: crate::auth::AUDIENCE_API.to_string(),
                ..Default::default()
            },
        ))
    }

    /// TFPS actions enabled for REST, as `--allow-action tfps:rest` does.
    fn tfps_rest_actions() -> Result<crate::security::actions::ActionPolicy, TestError> {
        Ok(
            crate::security::actions::ActionPolicy::from_settings(&["tfps:rest".to_string()], &[])
                .map_err(|e| format!("a valid value: {e:?}"))?,
        )
    }
    /// Every outcome `ban` can answer with, one per line.
    const BAN: &str = include_str!("../../tests/fixtures/tfps-ban-golden.jsonl");

    /// TFPS actions enabled for REST, acted on through a service that asks
    /// `locator` and journals into a fresh directory under `dir`.
    fn tfps_rest_service(
        dir: &tempfile::TempDir,
        locator: &crate::security::tfps::TfpsLocator,
    ) -> Result<crate::security::actions::Actions, TestError> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let journal = dir.path().join(format!("journal-for-state-{n}"));
        let (service, _) = crate::security::actions::ActionService::start(
            tfps_rest_actions()?,
            crate::security::actions::ActionLimits::default(),
            &journal,
            Arc::new(crate::security::actions::TfpsCtl::new(locator.clone())),
            1_756_900_000,
            std::time::Instant::now(),
        )
        .map_err(|e| format!("a journal in a fresh directory: {e:?}"))?;
        Ok(crate::security::actions::Actions::with_service(
            tfps_rest_actions()?,
            Arc::new(service),
        ))
    }

    /// State whose locator names the fake in `dir`.
    fn state_with_tfps(dir: &tempfile::TempDir) -> Result<ApiState, TestError> {
        let tfps = crate::security::tfps::TfpsLocator::new(Some(dir.path().join("tfps_ctl")), None);
        Ok(ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            actions: tfps_rest_service(dir, &tfps)?,
            tfps,
            verifier: tfps_verifier(),
            ..make_state_with_key(TFPS_KEY)
        })
    }

    /// State on a machine with no TFPS: the search path is an empty dir.
    fn state_without_tfps(dir: &tempfile::TempDir) -> Result<ApiState, TestError> {
        let tfps = crate::security::tfps::TfpsLocator::new(None, None)
            .with_search_path(dir.path().as_os_str());
        Ok(ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            actions: tfps_rest_service(dir, &tfps)?,
            tfps,
            verifier: tfps_verifier(),
            ..make_state_with_key(TFPS_KEY)
        })
    }

    /// The ordinary case: no TFPS, and every read says so with `200`.
    ///
    /// An action is another matter: it was enabled and asked for, and could
    /// not run, so a ban is `502` naming what is missing. An unban is refused
    /// before TFPS is asked at all, because sipnab placed no ban to lift.
    #[tokio::test]
    async fn every_tfps_route_answers_installed_false_on_a_bare_machine() -> Result<(), TestError> {
        let empty = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let resp = build_router(state_without_tfps(&empty)?)
            .oneshot(test_post_with_key(
                "/v1/tfps/ban",
                r#"{"ip":"198.51.100.20"}"#,
                &tfps_action_token(),
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let v = json_of(resp).await?;
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains(crate::security::tfps::NOT_INSTALLED_REASON)),
            "{v}"
        );
        let resp = build_router(state_without_tfps(&empty)?)
            .oneshot(test_post_with_key(
                "/v1/tfps/unban",
                r#"{"ip":"198.51.100.20"}"#,
                &tfps_action_token(),
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        for uri in [
            "/v1/tfps/status",
            "/v1/tfps/banned",
            "/v1/tfps/dropped",
            "/v1/tfps/labels",
        ] {
            let method = "GET";
            let app = build_router(state_without_tfps(&empty)?);
            let resp = app
                .oneshot(test_get_with_key(uri, TFPS_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK, "{method} {uri}");
            let v = json_of(resp).await?;
            assert_eq!(
                v,
                json!({
                    "installed": false,
                    "reason": crate::security::tfps::NOT_INSTALLED_REASON
                }),
                "{method} {uri}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_tfps_routes_answer_the_contract_when_the_peer_is_there() -> Result<(), TestError> {
        const STATUS: &str = include_str!("../../tests/fixtures/tfps-status-golden.json");
        const BANNED: &str = include_str!("../../tests/fixtures/tfps-banned-golden.jsonl");

        let dir = fake_tfps(STATUS)?;
        let resp = build_router(state_with_tfps(&dir)?)
            .oneshot(test_get_with_key("/v1/tfps/status", TFPS_KEY)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = json_of(resp).await?;
        assert_eq!(v["installed"], true);
        assert_eq!(v["status"]["blocked_now"], 3);
        assert_eq!(
            v["tfps_ctl"],
            dir.path().join("tfps_ctl").display().to_string()
        );

        let dir = fake_tfps(BANNED)?;
        let v = json_of(
            build_router(state_with_tfps(&dir)?)
                .oneshot(test_get_with_key("/v1/tfps/banned", TFPS_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?,
        )
        .await?;
        assert_eq!(v["total"], 3);
        assert_eq!(v["returned"], 3);
        assert_eq!(v["truncated"], false);
        assert_eq!(
            v["rows"][0]["detail"], "pplsip",
            "REST returns the sender's text verbatim; fencing is the MCP door's rule"
        );
        assert_eq!(
            v["rows"][2]["reason"],
            Value::Null,
            "null survives the round trip"
        );

        let dir = fake_tfps(BAN.lines().next().ok_or("a line")?)?;
        let v = json_of(
            build_router(state_with_tfps(&dir)?)
                .oneshot(test_post_with_key(
                    "/v1/tfps/ban",
                    r#"{"ip":"198.51.100.20","ttl_secs":60}"#,
                    &tfps_action_token(),
                )?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?,
        )
        .await?;
        assert_eq!(v["applied"], true, "{v}");
        assert!(
            v["id"].as_str().is_some_and(|id| id.starts_with("a-")),
            "{v}"
        );
        Ok(())
    }

    /// The labels route asks TFPS for no more than a page: the page and one
    /// row when no limit fits in it, the caller's limit when one does.
    #[tokio::test]
    async fn the_labels_route_asks_tfps_for_no_more_than_a_page() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        const LABELS: &str = include_str!("../../tests/fixtures/tfps-labels-golden.jsonl");
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let log = dir.path().join("argv");
        let path = dir.path().join("tfps_ctl");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\necho \"$@\" > '{}'\ncat <<'EOF'\n{LABELS}EOF\n",
                log.display()
            ),
        )
        .map_err(|e| format!("write: {e:?}"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod: {e:?}"))?;
        for (query, sent) in [
            ("", "log --json --limit 3"),
            ("?limit=0", "log --json --limit 3"),
            ("?limit=1", "log --json --limit 1"),
            ("?limit=99", "log --json --limit 3"),
        ] {
            let mut state = state_with_tfps(&dir)?;
            state.max_rows = 2;
            let resp = build_router(state)
                .oneshot(test_get_with_key(
                    &format!("/v1/tfps/labels{query}"),
                    TFPS_KEY,
                )?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK, "{query}");
            let argv = std::fs::read_to_string(&log)
                .map_err(|e| format!("the fake recorded its argv: {e:?}"))?;
            assert_eq!(argv.trim(), sent, "{query}");
        }
        Ok(())
    }

    /// The row cap applies here as it does to every list route.
    #[tokio::test]
    async fn a_tfps_list_is_bounded_by_the_api_row_cap() -> Result<(), TestError> {
        const LABELS: &str = include_str!("../../tests/fixtures/tfps-labels-golden.jsonl");
        let dir = fake_tfps(LABELS)?;
        let mut state = state_with_tfps(&dir)?;
        state.max_rows = 2;
        let v = json_of(
            build_router(state)
                .oneshot(test_get_with_key("/v1/tfps/labels?limit=0", TFPS_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?,
        )
        .await?;
        assert_eq!(v["total"], 3);
        assert_eq!(v["returned"], 2);
        assert_eq!(v["truncated"], true);
        Ok(())
    }

    /// A refusal TFPS signals with exit 1 is `200` with `applied: false` and
    /// the reason: TFPS's answer, reported as given.
    #[tokio::test]
    async fn a_refused_ban_is_reported_not_raised() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("tfps_ctl");
        let refused = BAN.lines().nth(2).ok_or("the self refusal")?;
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\ncat <<'SIPNAB_FIXTURE'\n{refused}\nSIPNAB_FIXTURE\necho 'error: 1 of 1 refused' >&2\nexit 1\n"
            ),
        )
        .map_err(|e| format!("write: {e:?}"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod: {e:?}"))?;
        let resp = build_router(state_with_tfps(&dir)?)
            .oneshot(test_post_with_key(
                "/v1/tfps/ban",
                r#"{"ip":"192.0.2.1"}"#,
                &tfps_action_token(),
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = json_of(resp).await?;
        assert_eq!(v["applied"], false);
        assert_eq!(v["refused"], "local");
        Ok(())
    }

    /// An address that is not one, or a body with a key the route does not
    /// know, is `400` -- and the peer is never asked.
    #[tokio::test]
    async fn a_ban_with_a_bad_address_or_an_unknown_key_is_refused() -> Result<(), TestError> {
        let dir = fake_tfps(BAN.lines().next().ok_or("a line")?)?;
        for body in [
            r#"{"ip":"not-an-address"}"#,
            r#"{"ip":"198.51.100.20","ttl":60}"#,
            r#"{"ip":"198.51.100.20","reason":"tfps has no reason option"}"#,
            r#"{}"#,
            r#"{"ip":"198.51.100.20; rm -rf /"}"#,
            // TFPS's block map is IPv4: tfps_ctl answers an IPv6 address with
            // `invalid IPv4 address syntax`, exit 1 and no JSON, so asking
            // would turn the caller's mistake into a 502.
            r#"{"ip":"2001:db8::1"}"#,
        ] {
            for route in ["/v1/tfps/ban", "/v1/tfps/unban"] {
                let resp = build_router(state_with_tfps(&dir)?)
                    .oneshot(test_post_with_key(route, body, &tfps_action_token())?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{route} {body}");
            }
        }
        Ok(())
    }

    /// The peer failing is `502`, as `application/problem+json`, with its
    /// standard error verbatim in `detail`.
    #[tokio::test]
    async fn a_failing_peer_is_a_502_problem_carrying_its_stderr() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("tfps_ctl");
        std::fs::write(
            &path,
            "#!/bin/sh\necho 'tfps.db: database is locked' >&2\nexit 3\n",
        )
        .map_err(|e| format!("write: {e:?}"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod: {e:?}"))?;
        let resp = build_router(state_with_tfps(&dir)?)
            .oneshot(test_get_with_key("/v1/tfps/status", TFPS_KEY)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
        let v = json_of(resp).await?;
        assert_eq!(v["type"], "https://sipnab.com/problems/bad-gateway");
        assert_eq!(v["status"], 502);
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("tfps.db: database is locked")),
            "{v}"
        );
        Ok(())
    }

    /// A control that stops call content reaching disk is not public.
    ///
    /// It is on the same guard as every other route, and this pins that: the
    /// route was added by hand and a forgotten `guard(...)` would leave an
    /// unauthenticated caller able to switch recording off on a production
    /// capture.
    #[tokio::test]
    async fn the_persistence_route_requires_the_api_key() -> Result<(), TestError> {
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        let app = build_router(make_state_with_gate(&gate));

        let resp = app
            .clone()
            .oneshot(test_post("/v1/persistence", r#"{"enabled":false}"#)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(
            gate.writes_permitted(),
            "a refused request must not have moved the gate"
        );

        let resp = app
            .oneshot(test_request("/v1/persistence")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "reading the gate is as guarded as moving it: it reports whether \
             this capture is writing content"
        );
        Ok(())
    }

    /// A request body past the documented 1 MiB is a 413 on every route
    /// that reads one, never the 400 a malformed body earns.
    ///
    /// Every POST route takes its JSON body fallibly, so that the guard runs
    /// first and a rejection stays a rejection. That also swallowed the body
    /// limit's own 413 and answered 400, telling a client its JSON was wrong
    /// when it was only too long. The body is valid JSON padded with spaces, so
    /// the only thing wrong with it is its size. The same body at exactly the
    /// limit is read and obeyed, which proves the limit sits at the documented
    /// 1 MiB and not below it.
    #[tokio::test]
    async fn oversized_request_body_is_rejected_with_413() -> Result<(), TestError> {
        let padded = |len: usize| {
            let json = r#"{"enabled":false}"#;
            format!("{json}{}", " ".repeat(len - json.len()))
        };
        // The documented figure, written out rather than read from the
        // constant, so a changed constant is a failure here and not a test
        // that moves with it.
        const DOCUMENTED_LIMIT: usize = 1024 * 1024;
        let over = padded(DOCUMENTED_LIMIT + 1);
        let under = padded(DOCUMENTED_LIMIT);

        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        let resp = build_router(make_state_with_gate(&gate))
            .oneshot(test_post_with_key("/v1/persistence", &over, GATE_KEY)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "/v1/persistence"
        );
        assert!(
            gate.writes_permitted(),
            "a refused body must not move the gate"
        );
        let resp = build_router(make_state_with_gate(&gate))
            .oneshot(test_post_with_key("/v1/persistence", &under, GATE_KEY)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a body at the limit is read, and this one closes the gate"
        );

        let empty = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        for uri in ["/v1/tfps/ban", "/v1/tfps/unban"] {
            let resp = build_router(state_without_tfps(&empty)?)
                .oneshot(test_post_with_key(uri, &over, &tfps_action_token())?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
        }

        #[cfg(feature = "vcon")]
        {
            let resp = build_router(make_state())
                .oneshot(test_post("/v1/vcon/validate", &over)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                resp.status(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "/v1/vcon/validate"
            );
        }
        Ok(())
    }

    /// Closing over REST is visible to the next read, and to the exporter.
    ///
    /// The second assertion is the one that matters. The handler and the
    /// exporter hold `Arc` clones of one gate; a state that had copied it
    /// would pass the round-trip and still write containers.
    #[tokio::test]
    async fn closing_the_gate_over_rest_reaches_the_exporter() -> Result<(), TestError> {
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        let app = build_router(make_state_with_gate(&gate));

        let resp = app
            .clone()
            .oneshot(test_post_with_key(
                "/v1/persistence",
                r#"{"enabled":false}"#,
                GATE_KEY,
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_of(resp).await?;
        assert_eq!(body["enabled"], false);
        assert_eq!(body["authorized"], true);

        assert!(
            !gate.writes_permitted(),
            "the exporter holds the same gate the socket moved"
        );

        let resp = app
            .oneshot(test_get_with_key("/v1/persistence", GATE_KEY)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_of(resp).await?;
        assert_eq!(body["enabled"], false, "the next read agrees");
        assert_eq!(body["authorized"], true);
        Ok(())
    }

    /// Enabling on a run the command line never authorized says so.
    ///
    /// A bare 200 would read as success to a client that asked to enable, and
    /// the client would go on believing content was being written.
    #[tokio::test]
    async fn enabling_persistence_on_an_unauthorized_run_reports_that_it_did_nothing()
    -> Result<(), TestError> {
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(false));
        let app = build_router(make_state_with_gate(&gate));

        let resp = app
            .oneshot(test_post_with_key(
                "/v1/persistence",
                r#"{"enabled":true}"#,
                GATE_KEY,
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_of(resp).await?;
        assert_eq!(body["enabled"], false, "nothing was enabled");
        assert_eq!(
            body["authorized"], false,
            "and the reason is visible: this run was never authorized, which \
             is a different answer from an operator having closed the gate"
        );
        assert!(!gate.writes_permitted());
        Ok(())
    }

    /// A body the handler cannot read never opens the gate.
    ///
    /// The dangerous direction for a parse failure is a default of `true`.
    /// Each of these is rejected with the gate left where it was.
    #[tokio::test]
    async fn a_body_the_handler_cannot_read_never_opens_the_gate() -> Result<(), TestError> {
        for body in [
            "",
            "not json",
            "{}",
            r#"{"enable":true}"#,
            r#"{"enabled":"true"}"#,
            r#"{"enabled":1}"#,
            r#"{"enabled":null}"#,
            "[true]",
        ] {
            let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
            gate.set(false);
            let app = build_router(make_state_with_gate(&gate));

            let resp = app
                .oneshot(test_post_with_key("/v1/persistence", body, GATE_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert!(
                resp.status().is_client_error(),
                "body {body:?} was accepted; a body the handler cannot read \
                 must be refused, not guessed at"
            );
            assert!(
                !gate.writes_permitted(),
                "body {body:?} reopened a closed gate"
            );
        }
        Ok(())
    }

    /// A JSON sequence never reaches the gate.
    ///
    /// Its own test rather than a row in the table above, because it is the
    /// one shape that got through. A derived `Deserialize` accepts a sequence
    /// as well as a map, filling fields in declaration order, so `[true]`
    /// arrived as `enabled: true` and reopened a gate an operator had closed.
    /// A one-field struct makes the array that does it a single token long.
    #[tokio::test]
    async fn a_json_sequence_never_reaches_the_gate() -> Result<(), TestError> {
        for body in ["[true]", "[false]", "[]", r#"[true,"ignored"]"#, "[[true]]"] {
            let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
            gate.set(false);
            let app = build_router(make_state_with_gate(&gate));

            let resp = app
                .oneshot(test_post_with_key("/v1/persistence", body, GATE_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "sequence body {body:?} was accepted"
            );
            assert!(
                !gate.writes_permitted(),
                "sequence body {body:?} reopened a closed gate"
            );
        }
        Ok(())
    }

    /// A sequence cannot close the gate either.
    ///
    /// The fix has to reject the SHAPE, not the value. A handler that refused
    /// only sequences carrying `true` would still be reading fields out of an
    /// array, and the next field added to the request struct would decide
    /// which array position meant what.
    #[tokio::test]
    async fn a_sequence_cannot_move_the_gate_in_either_direction() -> Result<(), TestError> {
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        let app = build_router(make_state_with_gate(&gate));

        let resp = app
            .oneshot(test_post_with_key("/v1/persistence", "[false]", GATE_KEY)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(
            gate.writes_permitted(),
            "a sequence closed the gate; the shape is refused, not the value"
        );
        Ok(())
    }

    /// An object with an unknown key is refused rather than half-read.
    ///
    /// `deny_unknown_fields` is what does it, and this is where that attribute
    /// is held: a caller who typed `enable` alongside `enabled` has said two
    /// things and meant one, and guessing which is the reading that ends with
    /// content on disk nobody asked for.
    #[tokio::test]
    async fn an_object_with_an_unknown_key_is_refused() -> Result<(), TestError> {
        for body in [
            r#"{"enabled":true,"enable":false}"#,
            r#"{"enabled":true,"forever":true}"#,
        ] {
            let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
            gate.set(false);
            let app = build_router(make_state_with_gate(&gate));

            let resp = app
                .oneshot(test_post_with_key("/v1/persistence", body, GATE_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "body {body:?} was accepted"
            );
            assert!(!gate.writes_permitted(), "body {body:?} moved the gate");
        }
        Ok(())
    }

    /// A key given twice never moves the gate.
    ///
    /// [RFC 8259 section 4](https://www.rfc-editor.org/rfc/rfc8259.html#section-4) leaves a repeated name's meaning to each parser.
    /// Read into a `serde_json::Value`, the last copy won, so a body a proxy
    /// in front of sipnab reads as "close" opened the gate here.
    #[tokio::test]
    async fn a_repeated_key_never_moves_the_gate() -> Result<(), TestError> {
        for body in [
            "{\"enabled\":false,\"enabled\":true}",
            "{\"enabled\":false,\"en\\u0061bled\":true}",
        ] {
            let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
            gate.set(false);
            let app = build_router(make_state_with_gate(&gate));

            let resp = app
                .oneshot(test_post_with_key("/v1/persistence", body, GATE_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "body {body:?} was accepted"
            );
            assert!(
                !gate.writes_permitted(),
                "body {body:?} reopened a closed gate"
            );
            let v = json_of(resp).await?;
            assert_eq!(
                v.to_string(),
                "{\"detail\":\"the key `enabled` appears more than once\",\"status\":400,\
                 \"title\":\"Bad Request\",\"type\":\"https://sipnab.com/problems/bad-request\"}",
                "the answer docs/rest-api.md shows, body {body:?}"
            );
        }
        Ok(())
    }

    /// A body whose Content-Type is not JSON is refused, and told why.
    #[tokio::test]
    async fn a_body_that_is_not_labeled_json_is_refused_with_the_reason() -> Result<(), TestError> {
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        gate.set(false);
        let app = build_router(make_state_with_gate(&gate));
        let mut req = test_post_with_key("/v1/persistence", r#"{"enabled":true}"#, GATE_KEY)?;
        req.headers_mut().insert(
            "content-type",
            "text/plain"
                .parse()
                .map_err(|e| format!("header value: {e:?}"))?,
        );

        let resp = app
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "a text/plain body was read"
        );
        assert!(!gate.writes_permitted(), "a text/plain body moved the gate");
        let v = json_of(resp).await?;
        assert_eq!(
            v["detail"], "the body must be JSON, sent with Content-Type application/json",
            "the refusal names the header"
        );
        Ok(())
    }

    /// A request body that never finishes arriving.
    struct BodyThatNeverEnds;

    impl futures_core::Stream for BodyThatNeverEnds {
        type Item = Result<axum::body::Bytes, std::io::Error>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Pending
        }
    }

    /// The routes that take a request body.
    fn body_routes() -> Vec<&'static str> {
        let routes = vec![
            "/v1/persistence",
            "/v1/tfps/ban",
            "/v1/tfps/unban",
            "/v1/actions/revert",
        ];
        #[cfg(feature = "vcon")]
        let routes = {
            let mut routes = routes;
            routes.extend(["/v1/vcon/validate", "/v1/vcon/analyze"]);
            routes
        };
        routes
    }

    /// Each JSON body's fields are the ones its published schema lists.
    ///
    /// The reader takes `FIELDS`; the OpenAPI document is generated from the
    /// struct. Two lists of one body drift unless something compares them:
    /// same keys, same required keys, same types, and no other key allowed.
    #[test]
    fn each_json_body_reads_the_fields_its_schema_publishes() -> Result<(), TestError> {
        let doc: Value = serde_json::from_str(&openapi_json())?;
        let bodies: [(&str, &[Field]); 4] = [
            ("PersistenceRequest", PersistenceRequest::FIELDS),
            ("TfpsBanRequest", TfpsBanRequest::FIELDS),
            ("TfpsUnbanRequest", TfpsUnbanRequest::FIELDS),
            ("ActionsRevertRequest", ActionsRevertRequest::FIELDS),
        ];
        for (name, fields) in bodies {
            let schema = &doc["components"]["schemas"][name];
            assert_eq!(
                schema["additionalProperties"],
                Value::Bool(false),
                "{name}: the schema allows no other key"
            );
            let props = schema["properties"]
                .as_object()
                .ok_or_else(|| format!("{name}: no properties"))?;
            let mut published: Vec<&str> = props.keys().map(String::as_str).collect();
            published.sort_unstable();
            let mut read: Vec<&str> = fields.iter().map(|f| f.name).collect();
            read.sort_unstable();
            assert_eq!(published, read, "{name}: keys");
            let mut required: Vec<&str> = schema["required"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            required.sort_unstable();
            let mut read_required: Vec<&str> = fields
                .iter()
                .filter(|f| f.required)
                .map(|f| f.name)
                .collect();
            read_required.sort_unstable();
            assert_eq!(required, read_required, "{name}: required keys");
            for field in fields {
                let want = match field.kind {
                    Kind::Bool => "boolean",
                    Kind::String => "string",
                    Kind::WholeNumber => "integer",
                };
                let ty = &props[field.name]["type"];
                let names = ty.as_str().map(|s| vec![s]).unwrap_or_else(|| {
                    ty.as_array()
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default()
                });
                assert!(
                    names.contains(&want),
                    "{name}.{}: published type {ty} lacks {want}",
                    field.name
                );
                assert_eq!(
                    names.contains(&"null"),
                    !field.required,
                    "{name}.{}: null is allowed exactly when the key is optional",
                    field.name
                );
            }
        }
        Ok(())
    }

    /// A ban body that names the address twice is refused before TFPS is asked.
    #[tokio::test]
    async fn a_ban_that_names_its_address_twice_is_refused() -> Result<(), TestError> {
        // No TFPS here: a body that reached the peer would answer `502`.
        let empty = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let app = build_router(state_without_tfps(&empty)?);
        let resp = app
            .oneshot(test_post_with_key(
                "/v1/tfps/ban",
                r#"{"ip":"192.0.2.1","ip":"192.0.2.2"}"#,
                &tfps_action_token(),
            )?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "a repeated ip was accepted"
        );
        let v = json_of(resp).await?;
        assert_eq!(
            v["detail"], "the key `ip` appears more than once",
            "the refusal names the repeated key"
        );
        Ok(())
    }

    /// The `+json` suffix and a `charset` parameter still name JSON.
    #[tokio::test]
    async fn a_json_suffix_and_a_charset_still_name_json() -> Result<(), TestError> {
        for content_type in [
            "application/json; charset=utf-8",
            "Application/JSON",
            "application/merge-patch+json",
        ] {
            let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
            gate.set(false);
            let app = build_router(make_state_with_gate(&gate));
            let mut req = test_post_with_key("/v1/persistence", r#"{"enabled":true}"#, GATE_KEY)?;
            req.headers_mut().insert(
                "content-type",
                content_type
                    .parse()
                    .map_err(|e| format!("header value: {e:?}"))?,
            );
            let resp = app
                .oneshot(req)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "Content-Type {content_type} was refused"
            );
            assert!(
                gate.writes_permitted(),
                "Content-Type {content_type}: the gate did not open"
            );
        }
        Ok(())
    }

    /// The guard answers before a body is read.
    ///
    /// A route that extracts its body in its signature has it read, and for
    /// JSON parsed, before the handler runs, so before the guard: a caller
    /// without a credential, or over the rate limit, still had the server
    /// take and parse up to 1 MiB. A body that never ends shows the order: a
    /// guard that runs first answers `401` at once, a route that reads first
    /// waits for the body until the 30 s request timeout.
    #[tokio::test]
    async fn the_guard_answers_before_any_body_is_read() -> Result<(), TestError> {
        for uri in body_routes() {
            let app = build_router(make_state_with_key(GATE_KEY));
            let mut req = Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from_stream(BodyThatNeverEnds))
                .map_err(|e| format!("build request: {e:?}"))?;
            req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                12345,
            )));

            let resp = tokio::time::timeout(Duration::from_secs(10), app.oneshot(req))
                .await
                .map_err(|_| {
                    format!(
                        "{uri}: no answer in 10 s; the route waited for the body before the guard"
                    )
                })?
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "{uri}: a caller without a credential is refused first"
            );
        }
        Ok(())
    }

    /// Exactly one body shape moves the gate.
    ///
    /// Stated as a sweep rather than as cases so a body shape nobody thought
    /// of has to be added to the accepted list deliberately. The two accepted
    /// rows are the whole documented surface of this route.
    #[tokio::test]
    async fn exactly_one_body_shape_moves_the_gate() -> Result<(), TestError> {
        let accepted = [
            (r#"{"enabled":true}"#, true),
            (r#"{"enabled":false}"#, false),
        ];
        let refused = [
            "",
            "null",
            "true",
            "0",
            r#""enabled""#,
            "{}",
            "[true]",
            r#"{"enabled":[true]}"#,
            r#"{"enabled":{"value":true}}"#,
        ];

        for (body, want) in accepted {
            let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
            gate.set(!want);
            let app = build_router(make_state_with_gate(&gate));
            let resp = app
                .oneshot(test_post_with_key("/v1/persistence", body, GATE_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status(), StatusCode::OK, "body {body:?} was refused");
            assert_eq!(gate.writes_permitted(), want, "body {body:?} did not land");
        }

        for body in refused {
            for start in [true, false] {
                let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
                gate.set(start);
                let app = build_router(make_state_with_gate(&gate));
                let resp = app
                    .oneshot(test_post_with_key("/v1/persistence", body, GATE_KEY)?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                assert!(
                    resp.status().is_client_error(),
                    "body {body:?} was accepted"
                );
                assert_eq!(
                    gate.writes_permitted(),
                    start,
                    "body {body:?} moved a gate it should not have touched"
                );
            }
        }
        Ok(())
    }

    /// Reading the gate does not move it.
    #[tokio::test]
    async fn reading_the_gate_leaves_it_where_it_was() -> Result<(), TestError> {
        for start_open in [true, false] {
            let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
            gate.set(start_open);
            let app = build_router(make_state_with_gate(&gate));

            for _ in 0..3 {
                let resp = app
                    .clone()
                    .oneshot(test_get_with_key("/v1/persistence", GATE_KEY)?)
                    .await
                    .map_err(|e| format!("oneshot: {e:?}"))?;
                assert_eq!(resp.status(), StatusCode::OK);
                assert_eq!(json_of(resp).await?["enabled"], start_open);
            }
            assert_eq!(gate.writes_permitted(), start_open, "reads are reads");
        }
        Ok(())
    }

    /// Both doors of the route report the same shape.
    ///
    /// A client polls `GET` and acts on `POST`; two shapes would make it parse
    /// twice and eventually parse one of them wrong.
    #[tokio::test]
    async fn both_doors_report_the_same_shape() -> Result<(), TestError> {
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        let app = build_router(make_state_with_gate(&gate));

        let posted = json_of(
            app.clone()
                .oneshot(test_post_with_key(
                    "/v1/persistence",
                    r#"{"enabled":true}"#,
                    GATE_KEY,
                )?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?,
        )
        .await?;
        let got = json_of(
            app.oneshot(test_get_with_key("/v1/persistence", GATE_KEY)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?,
        )
        .await?;
        assert_eq!(posted, got, "POST and GET answer with one shape");
        Ok(())
    }
    /// A window past what the transport can hold is narrowed, not refused.
    ///
    /// The caller still gets a measurement, and `rates.window_seconds` reports
    /// the window that was applied, so the narrowing is visible rather than
    /// silent.
    #[test]
    fn a_rest_window_past_the_transport_budget_is_narrowed() -> Result<(), TestError> {
        for requested in [crate::output::runtime::MAX_SAMPLE_SECONDS, 600, u32::MAX] {
            assert_eq!(
                rest_sample_seconds(requested),
                Ok(MAX_REST_SAMPLE_SECONDS),
                "{requested}s must come back as the window this route can \
                 actually wait out"
            );
        }
        Ok(())
    }

    /// A window the route can wait out survives intact.
    #[test]
    fn a_rest_window_inside_the_budget_is_returned_unchanged() -> Result<(), TestError> {
        for requested in [1u32, 2, MAX_REST_SAMPLE_SECONDS] {
            assert_eq!(rest_sample_seconds(requested), Ok(requested));
        }
        Ok(())
    }

    /// Zero is refused here for the same reason it is refused over MCP.
    #[test]
    fn a_rest_window_of_zero_is_refused() -> Result<(), TestError> {
        assert!(
            rest_sample_seconds(0).is_err(),
            "zero deltas is what a quiet capture reports; an empty window must \
             not be answered with one"
        );
        Ok(())
    }
    /// MCP-ROOT-CONTROL-CHARS on the REST surface: `--api-file-root` refuses a
    /// name with a control character with a 400 that says why.
    #[test]
    fn a_file_root_name_with_a_control_character_is_refused() {
        let root = std::env::temp_dir();
        for bad in ["a\nb.pcap", "a\0b.pcap"] {
            let problem = resolve_in_file_root(Some(&root), bad).err();
            assert!(
                problem
                    .as_ref()
                    .is_some_and(|p| p.status == StatusCode::BAD_REQUEST
                        && p.detail
                            .as_deref()
                            .is_some_and(|d| d.contains("control character"))),
                "{bad:?}: {problem:?}"
            );
        }
    }

    // ── RELAY-S0: one cap rule on REST ──────────────────────────────────

    /// A relay that lists `held` Call-IDs whatever the limit and records
    /// every `list` limit and query.
    struct CapRelay {
        held: usize,
        asked: std::sync::Mutex<Vec<String>>,
    }

    impl CapRelay {
        fn new(held: usize) -> Arc<Self> {
            Arc::new(Self {
                held,
                asked: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn asked(&self) -> Result<Vec<String>, TestError> {
            Ok(self.asked.lock().map_err(|e| e.to_string())?.clone())
        }

        fn lists_and_queries(&self) -> Result<(Vec<String>, usize), TestError> {
            let asked = self.asked()?;
            let lists = asked
                .iter()
                .filter(|a| a.starts_with("list"))
                .cloned()
                .collect();
            let queries = asked.iter().filter(|a| a.starts_with("query")).count();
            Ok((lists, queries))
        }
    }

    impl crate::relay::reconcile::ReadOnlyRelay for CapRelay {
        fn list(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
            limit: u32,
        ) -> anyhow::Result<ControlReply> {
            self.asked
                .lock()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .push(format!("list {limit}"));
            Ok(ControlReply::Calls(crate::relay::types::Enumeration {
                call_ids: (0..self.held)
                    .map(|n| format!("held-{n:04}@example.invalid"))
                    .collect(),
                truncated: false,
            }))
        }
        fn query(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
            call_id: &str,
        ) -> anyhow::Result<ControlReply> {
            self.asked
                .lock()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .push(format!("query {call_id}"));
            anyhow::bail!("no such call")
        }
        fn statistics(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
        ) -> anyhow::Result<ControlReply> {
            anyhow::bail!("never asked")
        }
        fn describe(&self) -> String {
            "cap relay at 192.0.2.10:22222".to_string()
        }
    }

    /// A router whose relay is `relay`, with `--relay-holdings-max` at
    /// `holdings_max`.
    fn cap_router(
        relay: &Arc<CapRelay>,
        holdings_max: Option<u32>,
    ) -> Result<axum::Router, TestError> {
        let mut state = make_state();
        state.relay_query = RelayRestConfig {
            rates: Default::default(),
            history: Default::default(),
            ask_budgets: Default::default(),
            relay: Some(
                Arc::clone(relay) as Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>
            ),
            permit: Some(live_permit()?),
            polled: None,
            routing: None,
            holdings_max,
        };
        Ok(build_router(state))
    }

    /// GET `uri` and return the status and the JSON body.
    async fn cap_get(
        app: axum::Router,
        uri: &str,
    ) -> Result<(StatusCode, serde_json::Value), TestError> {
        let resp = app
            .oneshot(test_request(uri)?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let status = resp.status();
        let body = body_to_string(resp.into_body()).await?;
        Ok((status, serde_json::from_str(&body)?))
    }

    /// A sessions scan with no `max_calls` takes `--relay-holdings-max`.
    #[tokio::test]
    async fn rest_sessions_scan_takes_the_operators_default() -> Result<(), TestError> {
        let relay = CapRelay::new(10);
        let (status, v) =
            cap_get(cap_router(&relay, Some(4))?, "/v1/relay/sessions?scan=true").await?;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(
            relay.lists_and_queries()?,
            (vec!["list 4".to_string()], 4),
            "A sessions scan with no `max_calls` takes `--relay-holdings-max`"
        );
        assert_eq!(v["cap"], 4, "{v}");
        Ok(())
    }

    /// Without the flag or `max_calls`, a REST scan takes 32.
    #[tokio::test]
    async fn rest_sessions_scan_without_either_takes_32() -> Result<(), TestError> {
        let relay = CapRelay::new(40);
        cap_get(cap_router(&relay, None)?, "/v1/relay/sessions?scan=true").await?;
        assert_eq!(
            relay.lists_and_queries()?,
            (vec!["list 32".to_string()], 32),
            "Without the flag or `max_calls`, a REST scan takes 32"
        );
        Ok(())
    }

    /// A relay holding c-1, whose one RTP socket always reports the same
    /// counters.
    struct OneCallRelay;

    impl crate::relay::reconcile::ReadOnlyRelay for OneCallRelay {
        fn list(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
            _: u32,
        ) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Calls(crate::relay::types::Enumeration {
                call_ids: vec!["c-1@example.invalid".to_string()],
                truncated: false,
            }))
        }
        fn query(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
            call_id: &str,
        ) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Call(
                crate::output::query::relay_sessions::one_rtp_socket_call(call_id, 1000, 172_000),
            ))
        }
        fn statistics(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
        ) -> anyhow::Result<ControlReply> {
            anyhow::bail!("never asked")
        }
        fn describe(&self) -> String {
            "one-call relay at 192.0.2.10:22222".to_string()
        }
    }

    fn one_call_router() -> Result<axum::Router, TestError> {
        let mut state = make_state();
        state.relay_query = RelayRestConfig {
            relay: Some(Arc::new(OneCallRelay)
                as Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>),
            permit: Some(live_permit()?),
            ..RelayRestConfig::default()
        };
        Ok(build_router(state))
    }

    /// A relay holding one call whose callee's media never arrived, beside
    /// a server whose dialog store saw that call answered.
    struct OneWayRelay;

    impl crate::relay::reconcile::ReadOnlyRelay for OneWayRelay {
        fn list(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
            _: u32,
        ) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Calls(crate::relay::types::Enumeration {
                call_ids: vec![
                    "one-way@example.invalid".to_string(),
                    "two-way@example.invalid".to_string(),
                ],
                truncated: false,
            }))
        }
        fn query(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
            call_id: &str,
        ) -> anyhow::Result<ControlReply> {
            use crate::output::query::relay_join::fixtures::{one_way, two_way};
            Ok(ControlReply::Call(if call_id.starts_with("one-way") {
                one_way(call_id)
            } else {
                two_way(call_id)
            }))
        }
        fn statistics(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
        ) -> anyhow::Result<ControlReply> {
            anyhow::bail!("never asked")
        }
        fn describe(&self) -> String {
            "one-way relay at 192.0.2.11:22222".to_string()
        }
    }

    fn one_way_router() -> Result<axum::Router, TestError> {
        let mut state = make_state();
        *state.dialog_store.write() =
            crate::output::query::relay_join::fixtures::answered_dialogs(&[
                "one-way@example.invalid",
                "two-way@example.invalid",
            ])?;
        state.relay_query = RelayRestConfig {
            relay: Some(Arc::new(OneWayRelay)
                as Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>),
            permit: Some(live_permit()?),
            ..RelayRestConfig::default()
        };
        Ok(build_router(state))
    }

    /// `problems_only=true` returns the one-way call's silent direction
    /// alone, named as the callee with its SIP user, and says what it left
    /// out.
    #[tokio::test]
    async fn success_rest_problems_only_names_the_silent_party() -> Result<(), TestError> {
        let (status, v) = cap_get(
            one_way_router()?,
            "/v1/relay/sessions?scan=true&problems_only=true",
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{v}");
        let calls = v["calls"].as_array().ok_or("calls")?;
        assert_eq!(calls.len(), 1, "{v}");
        assert_eq!(calls[0]["call_id"], "one-way@example.invalid", "{v}");
        let d = &calls[0]["directions"];
        assert_eq!(d.as_array().map(Vec::len), Some(1), "{v}");
        assert_eq!(d[0]["party"], "callee", "{v}");
        assert_eq!(d[0]["user"], "bob", "{v}");
        assert_eq!(d[0]["verdict"], "never_received", "{v}");
        assert_eq!(
            d[0]["agreement"], "neither",
            "the server captured no media: {v}"
        );
        assert_eq!(v["filter"]["calls_left_out"], 1, "{v}");
        Ok(())
    }

    /// Without a filter every direction is named, the caller too.
    #[tokio::test]
    async fn success_rest_every_direction_carries_its_party() -> Result<(), TestError> {
        let (_, v) = cap_get(one_way_router()?, "/v1/relay/sessions?scan=true").await?;
        assert!(v.get("filter").is_none(), "{v}");
        let parties: Vec<&str> = v["calls"]
            .as_array()
            .ok_or("calls")?
            .iter()
            .flat_map(|c| c["directions"].as_array().into_iter().flatten())
            .filter_map(|d| d["party"].as_str())
            .collect();
        assert_eq!(parties, ["caller", "callee", "caller", "callee"], "{v}");
        Ok(())
    }

    /// An unknown verdict word is a 400 naming the accepted words, and
    /// nothing is sent.
    #[tokio::test]
    async fn failure_rest_an_unknown_verdict_is_a_400_and_sends_nothing() -> Result<(), TestError> {
        let relay = CapRelay::new(3);
        let (status, v) = cap_get(
            cap_router(&relay, None)?,
            "/v1/relay/sessions?scan=true&verdict=silent",
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert!(v.to_string().contains("never_received"), "{v}");
        assert_eq!(
            relay.lists_and_queries()?,
            (Vec::new(), 0),
            "rest an unknown verdict is a 400 and sends nothing"
        );
        Ok(())
    }

    /// `problems_only` with a `verdict` naming no problem leaves nothing to
    /// keep: a 400, not an empty answer.
    #[tokio::test]
    async fn failure_rest_problems_only_with_only_flowing_is_a_400() -> Result<(), TestError> {
        let relay = CapRelay::new(3);
        let (status, v) = cap_get(
            cap_router(&relay, None)?,
            "/v1/relay/sessions?problems_only=true&verdict=flowing",
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(
            relay.lists_and_queries()?,
            (Vec::new(), 0),
            "a filter pair that keeps nothing sends nothing"
        );
        Ok(())
    }

    /// A relay that holds one more two-way call each time it is listed.
    struct GrowingRelay(std::sync::atomic::AtomicUsize);

    impl crate::relay::reconcile::ReadOnlyRelay for GrowingRelay {
        fn list(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
            _: u32,
        ) -> anyhow::Result<ControlReply> {
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            Ok(ControlReply::Calls(crate::relay::types::Enumeration {
                call_ids: (0..n).map(|i| format!("g-{i}@example.invalid")).collect(),
                truncated: false,
            }))
        }
        fn query(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
            call_id: &str,
        ) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Call(
                crate::output::query::relay_join::fixtures::two_way(call_id),
            ))
        }
        fn statistics(
            &self,
            _: &crate::security::transmit_guard::TransmitPermit,
        ) -> anyhow::Result<ControlReply> {
            anyhow::bail!("never asked")
        }
        fn describe(&self) -> String {
            "growing relay at 192.0.2.11:22222".to_string()
        }
    }

    fn growing_router() -> Result<axum::Router, TestError> {
        let mut state = make_state();
        state.relay_query = RelayRestConfig {
            relay: Some(
                Arc::new(GrowingRelay(std::sync::atomic::AtomicUsize::new(0)))
                    as Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>,
            ),
            permit: Some(live_permit()?),
            ..RelayRestConfig::default()
        };
        Ok(build_router(state))
    }

    /// A second ask naming the first's `snapshot_id` gets the call that
    /// started between them.
    #[tokio::test]
    async fn success_rest_changed_since_names_the_call_that_started() -> Result<(), TestError> {
        let app = growing_router()?;
        let (_, first) = cap_get(app.clone(), "/v1/relay/sessions?scan=true").await?;
        let id = first["snapshot_id"].as_str().ok_or("an id")?;
        let (status, second) = cap_get(
            app,
            &format!("/v1/relay/sessions?scan=true&changed_since={id}"),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_eq!(second["changes"]["outcome"], "ok", "{second}");
        assert_eq!(
            second["changes"]["added"],
            serde_json::json!(["g-1@example.invalid"]),
            "the call that started: {second}"
        );
        Ok(())
    }

    /// A cursor the server never gave is `cursor_expired` in a 200, never a
    /// diff.
    #[tokio::test]
    async fn failure_rest_an_unknown_cursor_is_cursor_expired() -> Result<(), TestError> {
        let (status, v) = cap_get(
            growing_router()?,
            "/v1/relay/sessions?changed_since=0123456789abcdef",
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["changes"]["outcome"], "cursor_expired", "{v}");
        assert_eq!(
            v["changes"]["added"],
            serde_json::json!([]),
            "nothing presented as a change: {v}"
        );
        Ok(())
    }

    /// Two scans at the default cap fit an engine's ask budget; the third,
    /// asked at once, sends nothing and says when the next will be.
    #[tokio::test]
    async fn success_rest_scans_spend_the_engine_s_ask_budget() -> Result<(), TestError> {
        let relay = CapRelay::new(32);
        let app = cap_router(&relay, None)?;
        for _ in 0..2 {
            let (status, v) = cap_get(app.clone(), "/v1/relay/sessions?scan=true").await?;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["calls"].as_array().map(Vec::len), Some(32), "{v}");
        }
        let (status, v) = cap_get(app, "/v1/relay/sessions?scan=true").await?;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["outcome"], "not_permitted", "{v}");
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("ask budget spent; next in ")),
            "{v}"
        );
        let (lists, queries) = relay.lists_and_queries()?;
        assert_eq!(
            (lists.len(), queries),
            (2, 64),
            "66 transactions: the burst"
        );
        Ok(())
    }

    /// A scan wider than the budget queries what it covers and names the
    /// rest with the reason.
    #[tokio::test]
    async fn failure_rest_a_scan_wider_than_the_budget_names_the_rest() -> Result<(), TestError> {
        let relay = CapRelay::new(100);
        let (status, v) = cap_get(
            cap_router(&relay, None)?,
            "/v1/relay/sessions?scan=true&max_calls=100",
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["calls"].as_array().map(Vec::len), Some(65), "{v}");
        let nq = v["not_queried"].as_array().ok_or("not_queried")?;
        assert_eq!(nq.len(), 35, "{v}");
        assert!(
            nq.iter().all(|n| n["reason"]
                .as_str()
                .is_some_and(|r| r.starts_with("ask budget spent"))),
            "{v}"
        );
        assert_eq!(relay.lists_and_queries()?.1, 65, "a list and 65 queries");
        Ok(())
    }

    /// The changes cover every call, the ones a filter leaves out too.
    #[tokio::test]
    async fn edge_rest_changes_cover_calls_a_filter_leaves_out() -> Result<(), TestError> {
        let app = growing_router()?;
        let (_, first) = cap_get(app.clone(), "/v1/relay/sessions?scan=true").await?;
        let id = first["snapshot_id"].as_str().ok_or("an id")?;
        let (_, second) = cap_get(
            app,
            &format!("/v1/relay/sessions?scan=true&problems_only=true&changed_since={id}"),
        )
        .await?;
        assert_eq!(
            second["calls"],
            serde_json::json!([]),
            "every call flows: {second}"
        );
        assert_eq!(
            second["changes"]["added"],
            serde_json::json!(["g-1@example.invalid"]),
            "the new call is named though the filter left it out: {second}"
        );
        Ok(())
    }

    /// The second sessions request reports the rate since the first, from
    /// one memory every request shares.
    #[tokio::test]
    async fn success_rest_a_second_sessions_ask_reports_the_rate() -> Result<(), TestError> {
        let app = one_call_router()?;
        let uri = "/v1/relay/sessions?call_id=c-1@example.invalid";
        let (_, first) = cap_get(app.clone(), uri).await?;
        let socket = &first["calls"][0]["tags"][0]["sockets"][0];
        assert_eq!(socket["ingress_rate"]["state"], "no_rate_yet", "{first}");
        let (status, second) = cap_get(app, uri).await?;
        assert_eq!(status, StatusCode::OK, "{second}");
        let socket = &second["calls"][0]["tags"][0]["sockets"][0];
        assert_eq!(socket["ingress_rate"]["state"], "rate", "{second}");
        assert_eq!(
            socket["ingress_rate"]["kbps"], 0.0,
            "no new bytes: {second}"
        );
        assert_eq!(
            socket["captured_rate"]["state"], "not_captured",
            "the server's capture holds no stream: {second}"
        );
        Ok(())
    }

    /// A server whose capture holds the call's stream to the socket samples
    /// the capture tier too: its first answer reads `no_rate_yet`, not
    /// `not_captured`.
    #[tokio::test]
    async fn success_rest_the_capture_tier_reads_the_servers_stream_store() -> Result<(), TestError>
    {
        let mut state = make_state();
        crate::output::query::relay_capture::add_stream_to_relay_socket(
            &mut state.stream_store.write(),
            7,
            "198.51.100.5:4000",
            "c-1@example.invalid",
        )?;
        state.relay_query = RelayRestConfig {
            relay: Some(Arc::new(OneCallRelay)
                as Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>),
            permit: Some(live_permit()?),
            ..RelayRestConfig::default()
        };
        let (_, v) = cap_get(
            build_router(state),
            "/v1/relay/sessions?call_id=c-1@example.invalid",
        )
        .await?;
        assert_eq!(
            v["calls"][0]["tags"][0]["sockets"][0]["captured_rate"]["state"], "no_rate_yet",
            "the capture holds the stream: {v}"
        );
        Ok(())
    }

    /// Each router built from its own state has its own memory.
    #[tokio::test]
    async fn edge_rest_a_new_server_starts_with_no_rate_yet() -> Result<(), TestError> {
        let uri = "/v1/relay/sessions?call_id=c-1@example.invalid";
        cap_get(one_call_router()?, uri).await?;
        let (_, v) = cap_get(one_call_router()?, uri).await?;
        assert_eq!(
            v["calls"][0]["tags"][0]["sockets"][0]["ingress_rate"]["state"], "no_rate_yet",
            "{v}"
        );
        Ok(())
    }

    /// A sessions `max_calls` applies over the operator's default.
    #[tokio::test]
    async fn rest_sessions_max_calls_applies_over_the_default() -> Result<(), TestError> {
        let relay = CapRelay::new(10);
        let (_, v) = cap_get(
            cap_router(&relay, Some(4))?,
            "/v1/relay/sessions?scan=true&max_calls=7",
        )
        .await?;
        assert_eq!(
            relay.lists_and_queries()?,
            (vec!["list 7".to_string()], 7),
            "A sessions `max_calls` applies over the operator's default"
        );
        assert!(v.get("cap_clamped").is_none(), "{v}");
        Ok(())
    }

    /// A sessions `max_calls` above 1024 is clamped, not refused, and the
    /// answer says so.
    #[tokio::test]
    async fn rest_sessions_max_calls_above_the_ceiling_is_clamped() -> Result<(), TestError> {
        let relay = CapRelay::new(1030);
        let (status, v) = cap_get(
            cap_router(&relay, None)?,
            "/v1/relay/sessions?scan=true&max_calls=2000",
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(
            relay.lists_and_queries()?,
            (vec!["list 1024".to_string()], 65),
            "A sessions `max_calls` above 1024 is clamped, not refused: one list for 1024, \
             and the queries the engine's ask budget covers"
        );
        assert_eq!(
            v["cap_clamped"],
            json!({ "requested": 2000, "ceiling": 1024 }),
            "{v}"
        );
        Ok(())
    }

    /// A sessions `max_calls` of 0 is a 400 problem and nothing is sent.
    #[tokio::test]
    async fn rest_sessions_max_calls_of_zero_is_a_400() -> Result<(), TestError> {
        let relay = CapRelay::new(3);
        let (status, v) = cap_get(
            cap_router(&relay, None)?,
            "/v1/relay/sessions?scan=true&max_calls=0",
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("at least 1")),
            "{v}"
        );
        assert!(relay.asked()?.is_empty(), "nothing was sent");
        Ok(())
    }

    /// A holdings ask with no `max_calls` takes `--relay-holdings-max`.
    #[tokio::test]
    async fn rest_holdings_take_the_operators_default() -> Result<(), TestError> {
        let relay = CapRelay::new(1);
        cap_get(cap_router(&relay, Some(9))?, "/v1/relay/holdings").await?;
        assert_eq!(
            relay.asked()?,
            vec!["list 9".to_string()],
            "A holdings ask with no `max_calls` takes `--relay-holdings-max`"
        );
        Ok(())
    }

    /// A holdings `max_calls` above 1024 asks for 1024 and says so.
    #[tokio::test]
    async fn rest_holdings_above_the_ceiling_are_clamped() -> Result<(), TestError> {
        let relay = CapRelay::new(1);
        let (status, v) = cap_get(
            cap_router(&relay, None)?,
            "/v1/relay/holdings?max_calls=4294967295",
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(
            relay.asked()?,
            vec!["list 1024".to_string()],
            "A holdings `max_calls` above 1024 asks for 1024 and says so"
        );
        assert_eq!(
            v["cap_clamped"],
            json!({ "requested": 4_294_967_295_u32, "ceiling": 1024 }),
            "{v}"
        );
        Ok(())
    }

    /// A holdings `max_calls` of 0 is a 400 problem and nothing is sent.
    #[tokio::test]
    async fn rest_holdings_max_calls_of_zero_is_a_400() -> Result<(), TestError> {
        let relay = CapRelay::new(1);
        let (status, v) =
            cap_get(cap_router(&relay, None)?, "/v1/relay/holdings?max_calls=0").await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert!(relay.asked()?.is_empty(), "nothing was sent");
        Ok(())
    }

    /// An unclamped holdings answer carries no `cap_clamped`.
    #[tokio::test]
    async fn rest_holdings_unclamped_carry_no_clamp() -> Result<(), TestError> {
        let relay = CapRelay::new(1);
        let (_, v) = cap_get(
            cap_router(&relay, None)?,
            "/v1/relay/holdings?max_calls=1024",
        )
        .await?;
        assert_eq!(
            relay.asked()?,
            vec!["list 1024".to_string()],
            "An unclamped holdings answer carries no `cap_clamped`"
        );
        assert!(v.get("cap_clamped").is_none(), "{v}");
        Ok(())
    }
}

/// Archive passwords on REST: the `Sipnab-Archive-Password` header, for one
/// request, from a loopback peer or with `--api-accept-archive-passwords`;
/// never the URL; wrong passwords limited per token per archive and audited;
/// `Cache-Control: no-store` on every response that involved one.
#[cfg(test)]
#[cfg(feature = "archive")]
mod archive_password_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    fn secret(label: &str) -> &'static str {
        crate::test_material::key_str(label)
    }

    /// A file root holding `locked.zip` (the G.711 fixture, AES-locked with
    /// `label`) and `plain.pcap`.
    fn root(label: &str) -> Result<tempfile::TempDir, TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/pcap-samples/sip-rtp-g711.pcap");
        let pcap = std::fs::read(&fixture).map_err(|e| format!("fixture: {e:?}"))?;
        std::fs::write(
            dir.path().join("locked.zip"),
            crate::capture::archive::zipped::testutil::build(
                &[("calls/a.pcap", &pcap)],
                crate::capture::archive::zipped::testutil::Lock::Aes(
                    zip::AesMode::Aes256,
                    secret(label).as_bytes(),
                ),
            )?,
        )
        .map_err(|e| format!("zip: {e:?}"))?;
        std::fs::copy(&fixture, dir.path().join("plain.pcap"))
            .map_err(|e| format!("copy: {e:?}"))?;
        Ok(dir)
    }

    fn state(root: &std::path::Path, keys: &[&str]) -> ApiState {
        ApiState {
            file_root: Some(root.to_path_buf()),
            vcon_spools: Vec::new(),
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            verifier: Arc::new(crate::auth::TokenVerifier::new(
                crate::auth::VerifierConfig {
                    static_keys: keys.iter().map(|k| (*k).to_string()).collect(),
                    ..Default::default()
                },
            )),
            ..tests_make_state()
        }
    }

    fn tests_make_state() -> ApiState {
        ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            dialog_store: Arc::new(RwLock::new(DialogStore::new(1000, false))),
            stream_store: Arc::new(RwLock::new(StreamStore::new(1000))),
            verifier: Arc::new(crate::auth::TokenVerifier::new(
                crate::auth::VerifierConfig::default(),
            )),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::new(1000, 1024))),
            max_inline_media_bytes: None,
            content_deny_header: None,
            max_rows: crate::cli::Cli::DEFAULT_API_MAX_ROWS as usize,
            capture: None,
            source_exhausted: None,
            capture_interfaces: Vec::new(),
            capture_meter: None,
            started_at: std::time::Instant::now(),
            fleet_history: None,
            persistence_gate: Arc::new(crate::output::persistence::PersistenceGate::new(false)),
            tfps: Default::default(),
            actions: Default::default(),
            alert_engine: None,
            armed_detections: Vec::new(),
            scanner_response: Default::default(),
            file_root: None,
            vcon_spools: Vec::new(),
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            pipeline_options: Default::default(),
            archive: ArchivePasswordPolicy::default(),
        }
    }

    const COMPARE: &str = "/v1/captures/compare?a=locked.zip&b=plain.pcap&dimensions=state";

    fn request(
        uri: &str,
        peer: IpAddr,
        headers: &[(&str, &str)],
    ) -> Result<Request<Body>, TestError> {
        let mut b = Request::builder().uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b
            .body(Body::empty())
            .map_err(|e| format!("request: {e:?}"))?;
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer, 40_000)));
        Ok(req)
    }

    fn loopback() -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    }

    async fn send(
        state: &ApiState,
        req: Request<Body>,
    ) -> Result<(StatusCode, HeaderMap, String), TestError> {
        let resp = build_router(state.clone())
            .oneshot(req)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("body: {e:?}"))?
            .to_bytes();
        Ok((
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        ))
    }

    fn no_store(h: &HeaderMap) -> bool {
        h.get("cache-control")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("no-store"))
    }

    #[tokio::test]
    async fn the_header_opens_for_one_request_and_is_never_remembered() -> Result<(), TestError> {
        let dir = root("rest-open")?;
        let st = state(dir.path(), &[]);
        let (status, headers, body) = send(
            &st,
            request(
                COMPARE,
                loopback(),
                &[(ARCHIVE_PASSWORD_HEADER, secret("rest-open"))],
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            no_store(&headers),
            "a request carrying a password is never cached"
        );
        assert!(!body.contains(secret("rest-open")));

        let (status, headers, body) = send(&st, request(COMPARE, loopback(), &[])?).await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("encrypted_no_password"), "{body}");
        assert!(
            no_store(&headers),
            "a response that read a locked archive is not cached"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_password_in_the_url_is_refused_as_exposed() -> Result<(), TestError> {
        let dir = root("rest-url")?;
        let st = state(dir.path(), &[]);
        for key in ["password", "archive_password", "Archive-Password"] {
            let uri = format!("{COMPARE}&{key}={}", secret("rest-url"));
            let (status, _, body) = send(&st, request(&uri, loopback(), &[])?).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{key}: {body}");
            assert!(body.contains(ARCHIVE_PASSWORD_HEADER), "{body}");
            assert!(body.contains("treat this password as exposed"), "{body}");
            assert!(!body.contains(secret("rest-url")), "{body}");
        }
        Ok(())
    }

    /// The refusal says how the password traveled. Over plain HTTP it
    /// crossed the network in the clear; over sipnab's own TLS
    /// (`--api-tls-cert`) it did not, and saying "sipnab serves plain HTTP"
    /// there was false. The flag is required either way.
    #[tokio::test]
    async fn the_remote_password_refusal_says_how_the_password_traveled() -> Result<(), TestError> {
        let dir = root("rest-remote-tls")?;
        let remote = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));
        let hdr = [(ARCHIVE_PASSWORD_HEADER, secret("rest-remote-tls"))];
        let plain = state(dir.path(), &[]);
        let (status, _, body) = send(&plain, request(COMPARE, remote, &hdr)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("plain HTTP"), "{body}");
        assert!(body.contains("Treat it as exposed"), "{body}");

        let mut over_tls = plain.clone();
        over_tls.archive.served_over_tls = true;
        let (status, _, body) = send(&over_tls, request(COMPARE, remote, &hdr)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(!body.contains("plain HTTP"), "{body}");
        assert!(!body.contains("exposed"), "{body}");
        assert!(body.contains("over TLS"), "{body}");
        assert!(body.contains("--api-accept-archive-passwords"), "{body}");
        Ok(())
    }

    #[tokio::test]
    async fn a_remote_peer_needs_the_operator_s_flag() -> Result<(), TestError> {
        let dir = root("rest-remote")?;
        let remote = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));
        let hdr = [(ARCHIVE_PASSWORD_HEADER, secret("rest-remote"))];
        let st = state(dir.path(), &[]);
        let (status, _, body) = send(&st, request(COMPARE, remote, &hdr)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("--api-accept-archive-passwords"), "{body}");
        let mut open = st.clone();
        open.archive.accept_remote = true;
        let (status, _, body) = send(&open, request(COMPARE, remote, &hdr)?).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        Ok(())
    }

    #[tokio::test]
    async fn wrong_passwords_are_limited_per_token_and_audited_without_the_password()
    -> Result<(), TestError> {
        let dir = root("rest-limit")?;
        let (tok_a, tok_b) = (secret("rest-tok-a"), secret("rest-tok-b"));
        let st = state(dir.path(), &[tok_a, tok_b]);
        let bearer_a = format!("Bearer {tok_a}");
        let bearer_b = format!("Bearer {tok_b}");
        let wrong = secret("rest-wrong");

        let logs = std::sync::Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        let sink = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || LogSink(sink.clone()))
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            // The rule for every fmt builder in src (tests/closed_stderr_test.rs).
            .log_internal_errors(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        for _ in 0..ARCHIVE_WRONG_LIMIT {
            let (status, _, body) = send(
                &st,
                request(
                    COMPARE,
                    loopback(),
                    &[
                        ("authorization", &bearer_a),
                        (ARCHIVE_PASSWORD_HEADER, wrong),
                    ],
                )?,
            )
            .await?;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(body.contains("encrypted_wrong_password"), "{body}");
        }
        let (status, headers, body) = send(
            &st,
            request(
                COMPARE,
                loopback(),
                &[
                    ("authorization", &bearer_a),
                    (ARCHIVE_PASSWORD_HEADER, wrong),
                ],
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert!(headers.get("retry-after").is_some(), "429 says when");

        // Another token is not affected.
        let (status, _, body) = send(
            &st,
            request(
                COMPARE,
                loopback(),
                &[
                    ("authorization", &bearer_b),
                    (ARCHIVE_PASSWORD_HEADER, secret("rest-limit")),
                ],
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");

        let text = String::from_utf8_lossy(&logs.lock()).into_owned();
        assert!(
            text.lines()
                .any(|l| l.contains("WARN") && l.contains("wrong archive password")),
            "the audit line is a warning: {text}"
        );
        assert!(text.contains("locked.zip"), "{text}");
        for s in [wrong, secret("rest-limit"), tok_a, tok_b] {
            assert!(!text.contains(s), "a secret reached the log");
        }
        Ok(())
    }

    /// A `MakeWriter` into a shared buffer.
    struct LogSink(std::sync::Arc<parking_lot::Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_wrong_password_limiter_is_bounded_and_forgets_after_its_window() -> Result<(), TestError>
    {
        let mut lim = WrongPasswordLimiter::default();
        let t0 = std::time::Instant::now();
        let key = ("tok".to_string(), "a.zip".to_string());
        for _ in 0..ARCHIVE_WRONG_LIMIT {
            assert!(lim.check(&key, t0).is_ok());
            lim.record(&key, t0);
        }
        assert!(lim.check(&key, t0).is_err());
        assert!(
            lim.check(&key, t0 + ARCHIVE_WRONG_WINDOW).is_ok(),
            "the window passes"
        );
        for i in 0..(WRONG_PASSWORD_KEYS + 10) {
            lim.record(&(format!("t{i}"), "a.zip".into()), t0);
        }
        assert!(
            lim.len() <= WRONG_PASSWORD_KEYS,
            "Invariant \"Every attacker-keyed map has a bound and a stated eviction policy\": bounded"
        );
        Ok(())
    }
}
