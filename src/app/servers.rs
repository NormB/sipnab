// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Companion-server startup: REST API, MCP stdio, and MCP HTTP.
//!
//! Every enabled async server runs on ONE background thread driving ONE
//! current-thread tokio runtime (pre-WS2, each server bootstrapped its own
//! thread + runtime in main.rs). The entry point `start_servers` is
//! unconditional — its *body* is feature-swapped, so callers contain zero
//! `#[cfg(feature = ...)]`, following the `pipeline::MediaDecrypt` pattern.

use std::sync::Arc;

use parking_lot::RwLock;

use crate::cli::Cli;
use crate::rtp::stream_store::StreamStore;
use crate::security::AlertEngine;
use crate::sip::dialog_store::DialogStore;

/// Which servers the current run mode wants. The TUI requests the API only
/// (MCP stdio would fight the TUI for stdio); batch mode requests both.
/// Plain booleans — a selected-but-unconfigured (or uncompiled) server is
/// simply not started, so callers need no feature gates.
///
/// `Clone` but not `Copy`: `armed_detections` is a list, and a run arms a
/// variable number of detectors.
#[derive(Debug, Clone)]
pub struct Selection {
    /// The capture files this run reads, for `export_capture` to read once
    /// more when a caller asks for the audio. Empty on a live run.
    pub second_read: crate::capture::file::SharedSecondRead,
    /// Recent raw frames a live pointer can resolve in, when
    /// `--mcp-evidence-ring` asked for them. `None` leaves a live pointer
    /// refused, which is the honest answer for a run that kept nothing.
    pub evidence_ring:
        Option<std::sync::Arc<parking_lot::RwLock<crate::capture::evidence_ring::EvidenceRing>>>,
    /// Ceiling on rows in one list-style MCP response.
    ///
    /// Resolved by the caller with `cli.mcp_row_cap(config)`, because config is
    /// in scope there and not here. Carried on Selection rather than added as a
    /// parameter for the same reason the flags above are: this struct is where
    /// per-run decisions about the servers already live.
    pub mcp_row_cap: usize,
    /// The MCP tools this run registers, resolved and checked by `plan()`
    /// from `--mcp-tools` / `[mcp] tools`.
    pub mcp_tools: crate::mcp_profile::ToolSelection,
    /// Whether `tools/list` carries output schemas (`--mcp-output-schemas` /
    /// `[mcp] output_schemas`, default off).
    pub mcp_output_schemas: bool,
    /// The REST API's `Host` allowlist additions (`--api-allowed-host` /
    /// `[api] allowed_hosts`). Resolved by the caller with
    /// `cli.api_allowed_hosts(config)`, for the reason `mcp_row_cap` is.
    pub api_allowed_hosts: Vec<String>,
    /// The metrics endpoint's `Host` allowlist additions
    /// (`--metrics-allowed-host` / `[metrics] allowed_hosts`), resolved by
    /// the caller with `cli.metrics_allowed_hosts(config)`.
    pub metrics_allowed_hosts: Vec<String>,
    /// Whether the REST API serves the web console (`--api-console` /
    /// `[api] console`, default off). Resolved by the caller with
    /// `cli.api_console(config)`.
    pub api_console: bool,
    /// The plain HTTP each listener may serve, resolved by the caller with
    /// `cli.plain_http(config)`.
    pub plain_http: crate::plain_http::PlainHttpListeners,
    /// Whether this run starts a HEP listener, resolved by the caller with
    /// `cli.hep_listen(config).is_some()` (`--hep-listen` / `[hep] listen`).
    pub hep_listening: bool,
    /// What a run with no `-I` reads, from [`live_source_name`]: the name
    /// `capture_status` and `GET /v1/stats` give the capture.
    pub live_source: String,
    /// The REST API's certificate and key, resolved by the caller with
    /// `cli.api_tls_files(config)` (`--api-tls-cert` / `[api] tls_cert` and
    /// the key's pair).
    pub api_tls: (Option<String>, Option<String>),
    /// MCP over HTTP's certificate and key, `cli.mcp_tls_files(config)`.
    pub mcp_tls: (Option<String>, Option<String>),
    /// The metrics endpoint's certificate and key,
    /// `cli.metrics_tls_files(config)`.
    pub metrics_tls: (Option<String>, Option<String>),
    /// The REST API's client-certificate settings,
    /// `cli.api_client_auth(config)` (`--api-tls-client-ca` /
    /// `--api-tls-client-auth` and their `[api]` keys).
    pub api_client_auth: crate::config::ClientCertAuth,
    /// MCP over HTTP's client-certificate settings,
    /// `cli.mcp_client_auth(config)`.
    pub mcp_client_auth: crate::config::ClientCertAuth,
    /// Ceiling on body/snippet bytes in one MCP response.
    ///
    /// Resolved by the caller with `cli.mcp_body_cap(config)`, and carried here
    /// for the same reason `mcp_row_cap` is.
    pub mcp_body_cap: usize,
    /// Ceiling on the bytes of one whole paged MCP response.
    ///
    /// Resolved by the caller with `cli.mcp_response_cap(config)`, and
    /// carried here for the same reason `mcp_row_cap` is.
    pub mcp_response_cap: usize,
    /// Ceiling on how long one `await_condition` MCP call may wait, seconds.
    ///
    /// Resolved by the caller with `cli.mcp_wait_cap(config)`, and carried
    /// here for the same reason `mcp_row_cap` is.
    pub mcp_wait_seconds: u64,
    /// Ceilings on one `find_in_captures` sweep: files opened and
    /// milliseconds spent.
    ///
    /// Resolved by the caller with `cli.mcp_sweep_limits(config)`, and carried
    /// here for the same reason `mcp_row_cap` is.
    pub mcp_sweep: crate::cli::McpSweepLimits,
    /// Bounds on the `find_in_captures` jobs the MCP server holds: sweeps
    /// running at once, finished results held, and their retention.
    ///
    /// Resolved by the caller with `cli.mcp_sweep_job_limits(config)`, and
    /// carried here for the same reason `mcp_row_cap` is.
    pub mcp_sweep_jobs: crate::cli::McpSweepJobLimits,
    /// Ceiling on rows in one list-style REST response.
    ///
    /// Resolved by the caller with `cli.api_row_cap(config)`, and carried here
    /// for the same reason `mcp_row_cap` is.
    pub api_row_cap: usize,
    /// REST requests one client IP may make per second (`0` = uncapped).
    ///
    /// Resolved by the caller with `cli.api_peer_rate_limit(config)`, and
    /// carried here for the same reason `mcp_row_cap` is.
    pub api_rate_limit_per_peer: u32,
    /// Distinct peers one rate-limit window may hold, for the MCP per-peer
    /// limiter. Resolved by the caller with `cli.tracked_peer_capacity(config)`.
    pub max_tracked_peers: usize,
    /// Findings `save_findings` accepts before refusing further writes.
    ///
    /// Resolved by the caller with `cli.mcp_findings_cap(config)`, and carried
    /// here for the same reason `mcp_row_cap` is.
    pub mcp_max_findings: u64,
    /// Metrics scrapes served at once before further ones get `503`.
    ///
    /// Resolved by the caller with `cli.metrics_conn_cap(config)`, and carried
    /// here for the same reason `mcp_row_cap` is: this function is handed a
    /// `Cli` and no `Config`, so every resolved ceiling arrives on Selection.
    pub metrics_max_conn: usize,
    /// Where the TFPS peer's `tfps_ctl` is, for both doors.
    ///
    /// Resolved by the caller with `cli.tfps_locator(config)`, and carried
    /// here for the same reason `mcp_row_cap` is.
    pub tfps: crate::security::tfps::TfpsLocator,
    /// The actions this run may take on another system, for both doors.
    /// Resolved by the caller with `cli.action_policy(config)`.
    pub actions: crate::security::actions::Actions,
    /// Start the REST API server when `--api` is configured.
    pub api: bool,
    /// Start the MCP server when `--mcp` is configured.
    pub mcp: bool,
    /// Start the Prometheus metrics server when `--metrics` is configured.
    ///
    /// BOTH run modes want this, and that is the point. It used to be started
    /// from `tui_mode.rs` alone, so `sipnab -N --metrics ...` bound nothing —
    /// which is how every server, container and systemd deployment runs. The
    /// flag still parsed and still refused a non-loopback bind without auth, so
    /// it read as wired while scraping returned nothing.
    pub metrics: bool,
    /// The detection rules this run armed, by the name each files findings
    /// under (`scanner`, `fraud`, `digest`, `reg_flood`). Empty when none is.
    ///
    /// Reported by the MCP `security_findings` tool, and it is the caller that
    /// knows: an `AlertEngine` is built on every headless run whether or not a
    /// detector was armed, so the engine's presence answers a different
    /// question. Carried on Selection for the same reason `mcp_row_cap` is —
    /// this struct is where per-run decisions about the servers already live.
    pub armed_detections: Vec<&'static str>,
    /// Whether this run answers the scanners it detects, which
    /// `security_findings` reports as `scanner_response` beside
    /// `armed_detections`. `scanner` in that list says only that scanners
    /// are detected.
    pub scanner_response: crate::security::findings::ScannerResponse,
    /// The run's pipeline options, built by the caller with
    /// [`crate::app::pipeline_options`] from the same command line and config
    /// the run's own packet loop uses.
    ///
    /// Both doors read capture files with them: MCP `open_capture`,
    /// `compare_captures` and `find_in_captures`, and REST
    /// `GET /v1/captures/compare`. Without them those files were read with
    /// the defaults, so `--hep-parse`, `--portrange`, `--no-rtp`,
    /// `--no-dialog`, `--rtpproxy-control` and `--quiet-bad-parse` applied to
    /// `-I` and not to the same file opened through a server.
    pub pipeline_options: crate::pipeline::PipelineOptions,
    /// The numbers the diagnostic filter aliases compare against, resolved by
    /// the caller with `cli.alias_thresholds(config)`.
    ///
    /// Both doors expand `filter: "slow-setup"` and the rest of the alias
    /// family with them, so an alias over REST or MCP selects the dialogs
    /// `--filter slow-setup` selects on the same command line and config.
    /// Without them the doors compared against the shipped figures, and a
    /// `--pdd-threshold` reached the command line and stopped there.
    pub alias_thresholds: crate::sip::dsl::AliasThresholds,
    /// The relay engine rule, resolved by the caller with
    /// `cli.engine_selection(config)`, which planning already checked:
    /// `--rtpengine-engine` / `[relay] engines` or
    /// `--rtpengine-trust-sdp-address`. `None` asks `--rtpengine-control`
    /// everything, as before engine selection existed.
    pub relay_engines: Option<crate::relay::engines::EngineSelection>,
    /// Whether this run writes call content, resolved by the caller with
    /// `cli.persists_content(config)`: the persistence gate's ceiling.
    ///
    /// Carried here because the answer needs the config, which is in scope at
    /// the caller and not in `start_servers`. Reading the flags alone there
    /// gave a run whose only writer was a `[[vcon.rule]]` a gate that was
    /// never authorized, and the rule wrote nothing once `--api` or `--mcp`
    /// was added.
    pub persists_content: bool,
    /// Every export rule's spool, by rule name, which `GET /v1/vcon/spool`
    /// and `vcon_spool_status` read.
    pub vcon_spools: Vec<crate::app::vcon_spool::Spool>,
    /// The `[vcon_fetch]` store, which MCP `fetch_vcon` and
    /// `GET /v1/vcon/fetch/{uuid}` read when `--mcp-allow-vcon-fetch` or
    /// `--api-allow-vcon-fetch` opts that door in.
    pub vcon_fetch: crate::config::VconFetchConfig,
    /// The filters of the rules with `live_audio = true`, which the REST
    /// API's `/v1/calls` routes serve.
    pub live_audio: Vec<crate::sip::dsl::FilterExpr>,
    /// The fleet member this run is, when `[fleet] report_url` or
    /// `--fleet-report-url` names a center. `bootstrap::plan` refused a bad
    /// one already, by the same `MemberPlan::resolve`.
    #[cfg(feature = "api")]
    pub fleet_member: Option<crate::app::fleet_member::MemberPlan>,
    /// `[fleet] center_file` when `[fleet] mcp_tools` is on: the center the
    /// MCP tools `fleet_traffic` and `fleet_alerts` ask.
    #[cfg(feature = "api")]
    pub fleet_center: Option<std::path::PathBuf>,
}

/// Handles to the running servers thread.
pub struct ServerHandles {
    /// The single shared-runtime thread driving every enabled async server.
    /// Detached — it lives for the rest of the process.
    pub thread: std::thread::JoinHandle<()>,
    /// Set once the MCP stdio task finishes (the client closed stdin). The
    /// stdio client owns the process lifetime, so callers exit when this
    /// flips rather than serving nobody forever. `None` when MCP stdio is
    /// not running.
    pub mcp_stdio_done: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Shared flag the MCP `tail_dialogs` tool reports as `source_exhausted`.
    /// The capture owner stores `true` once the packet source drains (pcap
    /// EOF). `None` when MCP is not running.
    pub source_exhausted: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The gate the REST door moves, handed back so the exporter reads the
    /// SAME one. Present whether or not the API is running: a gate that
    /// appeared only alongside a listener would mean the exporter consulted
    /// nothing on the runs that have no listener, and those are most of them.
    pub persistence_gate: Arc<crate::output::persistence::PersistenceGate>,
    /// The address the MCP HTTP server is listening on, when one runs: the
    /// kernel's port when `--mcp-bind` asked for port 0. The TUI shows it,
    /// because a TUI run prints no log line to read it from.
    pub mcp_http_addr: Option<std::net::SocketAddr>,
}

/// A server prepared on the caller's thread (address parsing and auth
/// resolution happen synchronously, so configuration errors surface before
/// capture starts), ready to be awaited on the shared runtime.
enum Prepared {
    /// REST API server, listener already bound.
    #[cfg(feature = "api")]
    Api {
        /// Pre-bound on the caller's thread so a busy port (or any other
        /// bind failure) is fatal before the TUI hides stderr, with its TLS
        /// files already loaded for the same reason.
        listener: crate::output::api::ApiListener,
        /// Shared stores + verifier + rate limiter the handlers read (boxed
        /// to keep the variant small, like the MCP server below).
        state: Box<crate::output::api::ApiState>,
        /// Connection cap and optional TLS certificate/key paths.
        config: crate::output::api::ApiServerConfig,
    },
    /// MCP server speaking JSON-RPC over the process's stdin/stdout.
    #[cfg(feature = "mcp")]
    McpStdio {
        /// The tool server to expose (boxed to keep the variant small).
        server: Box<crate::mcp::SipnabMcp>,
        /// Flipped to `true` when the stdio task finishes (client closed
        /// stdin); surfaced to callers via `ServerHandles::mcp_stdio_done`.
        done: Arc<std::sync::atomic::AtomicBool>,
    },
    /// MCP server speaking Streamable HTTP on a TCP bind.
    #[cfg(feature = "mcp-http")]
    McpHttp {
        /// The tool server to expose (boxed to keep the variant small).
        server: Box<crate::mcp::SipnabMcp>,
        /// The `--mcp-bind` listener (default `127.0.0.1:8731`), bound on the
        /// caller's thread by `bind_http`, for the reason the API listener
        /// is: a refused or busy bind logged from the servers thread is
        /// invisible once the TUI owns the terminal.
        listener: std::net::TcpListener,
        /// Bearer-token verifier configuration for the HTTP guard.
        auth: crate::auth::VerifierConfig,
        /// `--mcp-allowed-host` additions to the Host-header allowlist.
        extra_allowed_hosts: Vec<String>,
        /// Validated `--mcp-resource-url`, when one was given: the public
        /// identity published for RFC 9728 discovery.
        ///
        /// Parsed at prepare time rather than inside the server so a malformed
        /// URL is a startup error the operator sees, not a metadata document
        /// that quietly never appears.
        resource: Option<crate::mcp::transport::ProtectedResource>,
        /// The HTTPS configuration from `--mcp-tls-cert` / `--mcp-tls-key`,
        /// read at prepare time; `None` serves plain HTTP.
        tls: Option<Arc<rustls::ServerConfig>>,
        /// `[limits] max_tracked_peers`, the bound on the client addresses
        /// the failed-login lockout tracks.
        max_tracked_peers: usize,
    },
}

#[cfg(any(feature = "api", feature = "mcp"))]
impl Prepared {
    /// The flag an MCP stdio server flips when its client closes stdin, or
    /// `None` for a server that does not own the process lifetime.
    ///
    /// Every variant is named, with no wildcard, so a new kind of server
    /// has to say whether its client decides when the run ends.
    fn stdio_done(&self) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        match self {
            #[cfg(feature = "api")]
            Prepared::Api { .. } => None,
            #[cfg(feature = "mcp")]
            Prepared::McpStdio { done, .. } => Some(Arc::clone(done)),
            #[cfg(feature = "mcp-http")]
            Prepared::McpHttp { .. } => None,
        }
    }

    /// The address an MCP HTTP server is listening on, or `None` for any
    /// other server. Every variant is named, as in `stdio_done`.
    fn http_addr(&self) -> Option<std::net::SocketAddr> {
        match self {
            #[cfg(feature = "api")]
            Prepared::Api { .. } => None,
            #[cfg(feature = "mcp")]
            Prepared::McpStdio { .. } => None,
            #[cfg(feature = "mcp-http")]
            Prepared::McpHttp { listener, .. } => listener.local_addr().ok(),
        }
    }

    /// Run this server to completion, logging (not propagating) runtime
    /// errors — one failed server must not tear down the others.
    ///
    /// # Side effects
    ///
    /// Serves network/stdio traffic until the transport finishes; the
    /// stdio variant additionally stores `true` into its `done` flag so
    /// the batch keep-alive loop can exit when the client disconnects.
    async fn run(self) {
        match self {
            #[cfg(feature = "api")]
            Prepared::Api {
                listener,
                state,
                config,
            } => log_server_end(
                "API",
                crate::output::api::serve_on(listener, *state, config).await,
            ),
            #[cfg(feature = "mcp")]
            Prepared::McpStdio { server, done } => {
                log_server_end(
                    "MCP stdio",
                    crate::mcp::transport::serve_stdio(*server).await,
                );
                done.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            #[cfg(feature = "mcp-http")]
            Prepared::McpHttp {
                server,
                listener,
                auth,
                extra_allowed_hosts,
                resource,
                tls,
                max_tracked_peers,
            } => log_server_end(
                "MCP HTTP",
                crate::mcp::transport::serve_http(
                    *server,
                    listener,
                    auth,
                    extra_allowed_hosts,
                    resource,
                    tls,
                    max_tracked_peers,
                )
                .await,
            ),
        }
    }
}

/// Log how a server ended, when it ended in an error: `"{name} server error:
/// {e}"`. Logged, not propagated -- one failed server must not tear down the
/// others.
#[cfg(any(feature = "api", feature = "mcp"))]
fn log_server_end<E: std::fmt::Display>(name: &str, result: Result<(), E>) {
    if let Err(e) = result {
        tracing::error!("{name} server error: {e}");
    }
}

/// The REST limiter this selection asks for.
///
/// Extracted so the WIRING can be driven. Testing `RateLimiter` proves the
/// limiter works and says nothing about whether the configured numbers reach
/// it. `max_tracked_peers` has to reach this door as it reaches the MCP one,
/// so that the REST bucket map has the bound the operator configured,
/// whatever number of source addresses arrives.
///
/// # Arguments
/// * `selection` — the resolved per-run limits.
#[cfg(feature = "api")]
#[must_use]
fn api_rate_limiter(selection: &Selection) -> crate::output::api::RateLimiter {
    crate::output::api::RateLimiter::new(
        selection.api_rate_limit_per_peer,
        selection.max_tracked_peers,
    )
}

/// What this run may do to other systems, with the service that does it.
///
/// With nothing enabled this opens nothing: sipnab changes no other system,
/// and needs no journal. With anything enabled it opens the journal, resolves
/// whatever the last run left in doubt, and rebuilds the rate limits, before
/// any server listens. A damaged journal starts with actions off and says so;
/// a journal that cannot be used at all refuses the run.
///
/// # Errors
///
/// A message naming the setting or the journal directory, for the caller to
/// refuse the run with.
pub fn start_actions(
    cli: &Cli,
    config: &crate::config::Config,
) -> Result<crate::security::actions::Actions, String> {
    let policy = cli.action_policy(config)?;
    if policy.is_empty() {
        return Ok(policy.into());
    }
    #[cfg(all(unix, any(feature = "api", feature = "mcp")))]
    {
        use crate::security::actions::{ActionService, Actions, TfpsCtl};
        let limits = cli.action_limits(config)?;
        let dir = cli.journal_dir(config);
        let tfps = Arc::new(TfpsCtl::new(cli.tfps_locator(config)));
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (service, report) = ActionService::start(
            policy.clone(),
            limits,
            &dir,
            tfps,
            now_unix,
            std::time::Instant::now(),
        )
        .map_err(|e| format!("actions journal {}: {e}", dir.display()))?;
        if let Some(why) = &report.disabled {
            tracing::error!("actions are off for this run: {why}");
        }
        if report.reconciled > 0 {
            tracing::info!(
                "actions journal: {} action(s) left in doubt by the last run resolved against TFPS",
                report.reconciled
            );
        }
        if report.still_in_doubt > 0 {
            tracing::warn!(
                "actions journal: {} action(s) from the last run are still in doubt because TFPS \
                 could not be asked; new actions are refused until they are resolved",
                report.still_in_doubt
            );
        }
        let service = Arc::new(service);
        // Once a minute: TFPS forgets manual bans when it restarts, and a
        // ban sipnab no longer holds must stop showing as held.
        if let Err(e) = ActionService::watch(&service, std::time::Duration::from_secs(60)) {
            return Err(format!(
                "actions: the check against TFPS could not start: {e}"
            ));
        }
        Ok(Actions::with_service(policy, service))
    }
    #[cfg(not(all(unix, any(feature = "api", feature = "mcp"))))]
    Ok(policy.into())
}

/// The HEP authentication posture an MCP server reports for relay assertions,
/// or `None` when sipnab checks no HEP secret on this run.
///
/// `--hep-auth-mode` defaults to `plain` whether or not a secret is set, so
/// the mode alone does not say that anything is checked: only a run that
/// listens for HEP (`listening`) with a secret configured (`secret`) has an
/// authenticated path, and only then does the mode name it.
#[cfg(feature = "mcp")]
fn hep_delivery_posture(
    listening: bool,
    secret: bool,
    mode: crate::cli::HepAuthMode,
) -> Option<crate::cli::HepAuthMode> {
    (listening && secret).then_some(mode)
}

/// Start every server that is both selected and configured, on one shared
/// runtime thread. Returns `Ok(None)` when nothing is enabled (the common
/// plain-capture path), `Ok(Some(handle))` for the detached servers thread,
/// and `Err` for configuration errors the caller should treat as fatal:
/// an invalid `--api`/`--mcp-bind` address, an unknown or uncompiled
/// `--mcp-transport`, and any API or MCP HTTP listener failure (port in
/// use, unauthenticated non-loopback bind, unsupported TLS flags) — both
/// listeners are bound HERE, synchronously, so these surface before the TUI
/// takes the terminal instead of dying silently on the servers thread.
///
/// `alerts` feeds the MCP `security_findings` tool; a caller without a
/// detection pipeline passes `None` and MCP runs without findings history.
///
/// # Arguments
///
/// * `cli` — parsed flags supplying `--api`, `--mcp`, transports, and auth.
/// * `dialog_store` / `stream_store` — the LIVE stores the packet loop
///   writes to; servers read the same instances (no mirroring).
/// * `alerts` — optional shared alert engine for MCP findings queries.
/// * `selection` — which servers this run mode permits.
///
/// # Side effects
///
/// Binds the API and MCP HTTP TCP listeners synchronously on the caller's
/// thread, then
/// spawns one detached OS thread named "servers" that builds a
/// current-thread tokio runtime and drives every prepared server as a task
/// until each finishes. Auth resolution may read signing-key/token files
/// from disk (and exits the process on unreadable files — see
/// `read_signing_key_file`).
#[cfg_attr(
    not(any(feature = "api", feature = "mcp")),
    expect(
        clippy::unreachable,
        reason = "Prepared has no variants without those features, so the early return has already fired"
    )
)]
pub fn start_servers(
    cli: &Cli,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    alerts: Option<&Arc<RwLock<AlertEngine>>>,
    selection: Selection,
    // Proof this run may transmit, when it holds one. Carried rather than
    // derived here: the permit's rule lives in `TransmitPermit::for_source`,
    // and re-deriving "is this run live?" from the CLI would be a second copy
    // of that rule, free to drift from it. Gated like `capture_meter` below,
    // because only the MCP door has a tool that transmits.
    // Widened from `mcp` to `any(api, mcp)`: both doors now have a route that
    // transmits to the relay (`query_relay` on MCP, `GET /v1/relay/...` on
    // REST). The permit's rule still lives in `TransmitPermit::for_source`.
    #[cfg(any(feature = "api", feature = "mcp"))] relay_query_permit: Option<
        crate::security::transmit_guard::TransmitPermit,
    >,
    // No longer gated on `metrics`. The scrape endpoint was the first consumer
    // but it is not the only one: `runtime_stats` and `GET /v1/runtime` report
    // queue depth and backpressure too, and both published a confident `0` for
    // them while this stayed behind the metrics feature -- the same defect the
    // comment at the batch.rs call site describes, one layer up. `api` and
    // `mcp` both imply `native`, so the type is available wherever either door
    // is compiled.
    capture_meter: Option<crate::capture::channel::CaptureMeter>,
) -> anyhow::Result<Option<ServerHandles>> {
    // Every reader of the meter sits behind a feature. With none of `metrics`,
    // `api` or `mcp` compiled there is no door to hand it to, and the binding
    // is genuinely unused rather than accidentally so -- named here rather
    // than renamed to `_capture_meter`, which would hide a real unused warning
    // in the builds that DO have a reader.
    #[cfg(not(any(feature = "metrics", feature = "api", feature = "mcp")))]
    let _ = &capture_meter;

    // Metrics first, and on its OWN thread rather than the shared async
    // runtime below: `start_metrics_server` spawns a blocking accept loop, and
    // it must come up whether or not any async server was selected.
    #[cfg(feature = "metrics")]
    if selection.metrics
        && let Some(addr_str) = cli.listener_args.metrics.as_deref()
    {
        let bind_addr = crate::output::prometheus_server::parse_metrics_addr(addr_str)?;
        // Propagated for the reason the resolver refuses at all: an unreadable
        // or empty credential must fail loudly rather than silently disable
        // authentication. An endpoint whose credential cannot be read does not
        // start, on a loopback address either.
        let auth = cli
            .resolve_metrics_auth()
            .map_err(|e| anyhow::anyhow!("metrics auth: {e}"))?;
        // Propagated, not logged. `--metrics` is an explicit request for a
        // scrape endpoint, and a run that cannot provide one has not done what
        // it was asked. Logging it and continuing meant
        // `sipnab --metrics 0.0.0.0:9109 && echo up` printed `up` with nothing
        // listening: monitoring never arrives, and the exit status says it did.
        //
        // `--api` already fails the run on the SAME policy — measured, exit 2
        // against 0 — so this is consistency with its sibling rather than a new
        // opinion about how strict startup should be.
        //
        // The handle is dropped deliberately: the server lives for the rest of
        // the process and nothing joins it. The bound address is already logged
        // by the server, which matters for `--metrics 127.0.0.1:0`.
        // Read before the server starts, so a missing, mismatched or
        // world-readable certificate or key stops the run naming the file.
        let tls = crate::output::prometheus_server::metrics_tls_config(
            selection.metrics_tls.0.as_deref(),
            selection.metrics_tls.1.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!("metrics TLS: {e:#}"))?;
        let (_bound, _handle) = crate::output::prometheus_server::start_metrics_server(
            bind_addr,
            Arc::clone(dialog_store),
            Arc::clone(stream_store),
            crate::output::prometheus_server::MetricsAccess {
                basic_auth: auth,
                allowed_hosts: selection.metrics_allowed_hosts.clone(),
                plain_http: selection.plain_http.metrics,
            },
            // Cloned, not moved: the API and MCP doors below read the same
            // meter, and one capture has one queue.
            capture_meter.clone(),
            tls,
            selection.metrics_max_conn,
        )
        .map_err(|e| anyhow::anyhow!("Failed to start metrics server: {e}"))?;
    }

    // Every parameter below is consumed only inside the `api`/`mcp` cfg arms.
    // With neither feature compiled those arms vanish and the arguments would
    // read as dead; bind them to `_` so the build stays warning-free without a
    // blanket `#[allow(unused_variables)]` on the whole function.
    let _unused_without_server_features = (dialog_store, stream_store, alerts, &selection, cli);

    // The fleet member, on a thread of its own: it reads the meter the doors
    // below read, and nothing it does can make the capture wait.
    #[cfg(feature = "api")]
    if let Some(plan) = selection.fleet_member.clone() {
        crate::app::fleet_member::spawn(
            plan,
            crate::app::fleet_member::Sources {
                meter: capture_meter.clone(),
                interfaces: cli.capture_args.device.clone().into_iter().collect(),
                started: std::time::Instant::now(),
                dialogs: Arc::clone(dialog_store),
                streams: Arc::clone(stream_store),
            },
        )
        .map_err(|e| anyhow::anyhow!("the fleet member did not start: {e}"))?;
    }

    // The capture both doors describe, created HERE so neither server owns it.
    //
    // It used to be built inside the `mcp` arm below, which is why
    // `GET /v1/stats` could not say which capture its counts came from: the
    // object existed only when MCP was running, and even then only MCP held
    // it. Sharing a copy would have been worse than the gap -- the identity
    // rotates when `open_capture` swaps the file underneath, and two copies
    // disagree from that moment on.
    //
    // Derived from the same flags the capture path uses, not restated: `-I`
    // beats `-d`, exactly as bootstrap resolves it.
    #[cfg(any(feature = "api", feature = "mcp"))]
    let capture_state = {
        let (live, name) = match cli.primary_input() {
            Some(path) => (false, path.to_string()),
            None => (true, selection.live_source.clone()),
        };
        let mut state = crate::capture::session::CaptureState::describing(
            crate::capture::session::CaptureContext {
                live,
                name,
                started: std::time::Instant::now(),
                writing_to: cli.capture_args.output.clone(),
            },
        );
        // The identity the RUN started with, not a fresh one. `describing`
        // mints its own through `Default`, and that id existed nowhere else --
        // so the startup provenance record (`--run-provenance-file`) named one
        // capture and every MCP and REST answer named another, and nothing
        // could be joined to anything. Seeded here rather than left to
        // `Default` so both doors and the record agree from the first answer.
        // A later `open_capture` still rotates THIS copy; see
        // `provenance::run_identity` for why that divergence is the truth.
        state.identity = crate::provenance::run_identity();
        Arc::new(parking_lot::RwLock::new(state))
    };
    // One flag, flipped by the capture owner and read by both doors. A copy
    // would let one of them report a finished file as still running.
    #[cfg(any(feature = "api", feature = "mcp"))]
    let exhausted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Handed back to the capture owner, which is what flips it. Bound from
    // `exhausted` rather than declared as `None` and reassigned in one arm:
    // the flag is created unconditionally now that both doors read it, so
    // there is no state in which it is absent.
    #[cfg(any(feature = "api", feature = "mcp"))]
    let source_exhausted = Some(Arc::clone(&exhausted));
    // The gate the REST door moves and the exporter reads, built ONCE from
    // `persists_content`: the flags and the config file. Its ceiling is what
    // the operator asked for, and no later reader recomputes it: two readings
    // could disagree after a writer was added to one of them.
    //
    // Gated like `source_exhausted` above, and for the same reason: it is
    // carried out on `ServerHandles`, which does not exist in a build with
    // neither door. CI compiles those builds with `-Dwarnings`, so an ungated
    // binding is a hard error there and merely an unused value here.
    #[cfg(any(feature = "api", feature = "mcp"))]
    let persistence_gate = Arc::new(crate::output::persistence::PersistenceGate::new(
        selection.persists_content,
    ));

    // Each door is `Some` when it is compiled, selected and configured.
    #[cfg(feature = "api")]
    let api_door = if selection.api
        && let Some(addr_str) = cli.listener_args.api.as_ref()
    {
        use crate::output::api::{self, ApiServerConfig, ApiState};
        let bind = api::parse_bind_addr(addr_str)
            .map_err(|e| anyhow::anyhow!("Invalid --api address: {e}"))?;
        let verifier = Arc::new(crate::auth::TokenVerifier::new(
            resolve_api_verifier_config(cli),
        ));
        let mut state = ApiState {
            dialog_store: Arc::clone(dialog_store),
            stream_store: Arc::clone(stream_store),
            // The same meter the scrape endpoint reads, so /metrics and
            // /v1/runtime cannot disagree about one queue.
            capture_meter: capture_meter.clone(),
            verifier,
            rate_limiter: Arc::new(parking_lot::Mutex::new(api_rate_limiter(&selection))),
            max_rows: selection.api_row_cap,
            // One number across both doors: see `ApiState::max_inline_media_bytes`.
            max_inline_media_bytes: cli
                .output_args
                .vcon_max_inline_media
                .map(|mib| mib.saturating_mul(1024 * 1024)),
            // The same deny the batch export applies: see
            // `ApiState::content_deny_header`.
            content_deny_header: cli.output_args.content_deny_header.clone(),
            // The same object the MCP arm below is handed, so both doors name
            // one capture and see one rotation.
            capture: Some(Arc::clone(&capture_state)),
            source_exhausted: Some(Arc::clone(&exhausted)),
            // The interfaces sipnab was asked to capture on, so
            // `GET /v1/runtime` can read each one's own counters — which are a
            // different population from the capture handle's `ps_ifdrop`.
            capture_interfaces: cli.capture_args.device.clone().into_iter().collect(),
            started_at: std::time::Instant::now(),
            fleet_history: selection
                .fleet_member
                .as_ref()
                .and_then(|member| member.history.clone()),
            persistence_gate: Arc::clone(&persistence_gate),
            tfps: selection.tfps.clone(),
            actions: selection.actions.clone(),
            // ST5: relay access for GET /v1/relay/... . The address comes from
            // --rtpengine-control and nowhere else; the permit is present only
            // when the run is live AND --api-allow-relay-query is set. A missing
            // address reads as not_configured, a missing permit as not_permitted
            // -- the same two distinctions the CLI draws. `relay_query_permit`
            // is Copy, so the MCP arm below still gets its own.
            // The run's alias thresholds, so `?filter=slow-setup` compares
            // against the number `--filter slow-setup` does. The MCP arm
            // below gets the same value.
            alias_thresholds: selection.alias_thresholds,
            relay_query: crate::output::api::RelayRestConfig {
                rates: Default::default(),
                history: Default::default(),
                ask_budgets: Default::default(),
                // The composition root chooses the implementation; the API layer
                // only holds the trait object. `Copy` permit, so the MCP arm
                // below still gets its own.
                relay: cli
                    .rtp_args
                    .rtpengine_control
                    .as_deref()
                    .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
                    .map(|sock| {
                        std::sync::Arc::new(crate::rtpengine::control::ControlClient::new(
                            sock,
                            crate::rtpengine::control::DEFAULT_CONTROL_TIMEOUT,
                        ))
                            as std::sync::Arc<
                                dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync,
                            >
                    }),
                permit: if cli.listener_args.api_allow_relay_query {
                    relay_query_permit
                } else {
                    None
                },
                // What this run's own --relay-stats-interval poll obtained.
                // Reading it transmits nothing, so it is not behind the permit.
                polled: Some(std::sync::Arc::clone(
                    crate::output::relay_polled::PolledStore::global(),
                )),
                // The engine rule, from the same resolution the MCP arm
                // below uses, so both doors choose a call's engine alike.
                routing: crate::app::relay_engines::routing(cli, selection.relay_engines.as_ref()),
                // --relay-holdings-max, the default cap of a REST relay ask
                // that names no `max_calls`; the MCP arm below gets it too.
                holdings_max: cli.gate_args.relay_holdings_max,
            },
            // The SAME engine the MCP arm below is handed, so both doors read
            // one findings ring. `armed_detections` comes from Selection for the
            // reason the MCP server's does: the engine is built on every
            // headless run, so only what the operator armed answers "was
            // anything watching".
            alert_engine: alerts.map(std::sync::Arc::clone),
            armed_detections: selection
                .armed_detections
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            scanner_response: selection.scanner_response,
            // Opt-in, like the relay permit above: a file-reading capability is
            // off unless the operator named a directory to confine it to.
            file_root: cli
                .listener_args
                .api_file_root
                .as_ref()
                .map(std::path::PathBuf::from),
            // The spool this run's `--export-vcon-when` writes into: the same
            // directory the MCP server's `vcon_spool_status` reads.
            vcon_spools: selection.vcon_spools.clone(),
            // The operator's store, read only with --api-allow-vcon-fetch.
            // A store the fetcher's resolver refuses stops the run here,
            // before anything listens.
            vcon_fetch: crate::app::vcon_fetch::Access::resolve(
                "--api-allow-vcon-fetch",
                cli.listener_args.api_allow_vcon_fetch,
                &selection.vcon_fetch,
            )
            .map_err(anyhow::Error::msg)?,
            live_audio: std::sync::Arc::new(selection.live_audio.clone()),
            pipeline_options: selection.pipeline_options,
            archive: crate::output::api::ArchivePasswordPolicy {
                accept_remote: cli.listener_args.api_accept_archive_passwords,
                // Set below, from the listener this server actually binds.
                served_over_tls: false,
                #[cfg(feature = "archive")]
                candidates: std::sync::Arc::new(crate::capture::archive::password::run_candidates()),
                wrong: std::sync::Arc::default(),
            },
        };
        let config = ApiServerConfig {
            max_conn: cli.listener_args.api_max_conn,
            tls_cert: selection.api_tls.0.clone(),
            tls_key: selection.api_tls.1.clone(),
            client_auth: selection.api_client_auth.clone(),
            allowed_hosts: selection.api_allowed_hosts.clone(),
            console: selection.api_console,
            listener: crate::plain_http::HttpListener::RestApi,
            plain_http: selection.plain_http.api,
        };
        // Vet the config and bind NOW, on the caller's thread: a bind failure
        // (port already in use) logged from the detached servers thread is
        // invisible once the TUI owns the terminal.
        let listener = api::prepare_listener(bind, &state.verifier, &config)?;
        state.archive.served_over_tls = listener.is_tls();
        // Before the capture begins, which `run` may not be.
        crate::event_counts::serve_scrapes();
        Some(Prepared::Api {
            listener,
            state: Box::new(state),
            config,
        })
    } else {
        None
    };

    #[cfg(feature = "mcp")]
    let mcp_door = if selection.mcp && cli.mcp_args.mcp {
        // What this run is reading, so the file tools cannot write over it.
        // Built from the `-I` specs rather than the resolved set: resolution
        // opens every candidate through libpcap and has already run once in
        // `bootstrap::plan`, and the specs already name every file and
        // directory that matters here.
        let protected_inputs = crate::capture::output_guard::ProtectedInputs::new(
            &cli.capture_args.input,
            &[],
            cli.capture_args.recursive,
        );
        // Opened ONCE, here, and shared by every server this closure builds.
        // Opening it inside `new_server` would give the stdio and HTTP arms
        // separate handles with separate sequence counters, so the numbering a
        // reader uses to detect a dropped record would restart mid-file.
        //
        // Opened BEFORE the servers are built, so a bad path is a startup
        // error the operator sees rather than a first-tool-call error nobody
        // is watching for.
        let audit_sink = match cli.mcp_args.mcp_audit_file.as_ref() {
            Some(path) => Some(Arc::new(
                crate::mcp::audit::AuditSink::open(std::path::Path::new(path)).map_err(|e| {
                    anyhow::anyhow!(
                        "--mcp-audit-file {path}: {e}. sipnab refuses to serve MCP without \
                         the audit trail it was asked for"
                    )
                })?,
            )),
            None => None,
        };
        // The operator's store, read only with --mcp-allow-vcon-fetch, and
        // resolved once so a store the fetcher's resolver refuses stops the
        // run before anything listens.
        #[cfg(feature = "vcon")]
        let mcp_vcon_fetch = crate::app::vcon_fetch::Access::resolve(
            "--mcp-allow-vcon-fetch",
            cli.mcp_args.mcp_allow_vcon_fetch,
            &selection.vcon_fetch,
        )
        .map_err(anyhow::Error::msg)?;
        // The fleet center the fleet tools ask, its files read once here. A
        // center file that is not one center stops the run before anything
        // listens; a token file it names that is refused is the answer of
        // each fleet tool.
        #[cfg(feature = "api")]
        let mcp_fleet_center = selection
            .fleet_center
            .as_deref()
            .map(|path| {
                crate::app::fleet_query::CenterClient::open(
                    path,
                    std::time::Duration::from_secs(30),
                )
                .map(Arc::new)
                .map_err(|e| anyhow::anyhow!("[fleet] center_file: {e}"))
            })
            .transpose()?;
        let new_server = || {
            let s = crate::mcp::SipnabMcp::new(Arc::clone(dialog_store), Arc::clone(stream_store))
                .with_source_exhausted(Arc::clone(&exhausted))
                // The SAME object REST holds, context already set. Handed in
                // rather than built here, so a rotation one door performs is a
                // rotation the other sees.
                .with_capture_state(Arc::clone(&capture_state))
                // The interfaces REST also names, so `runtime_stats` and
                // `GET /v1/runtime` read the same NICs.
                .with_capture_interfaces(cli.capture_args.device.clone().into_iter().collect())
                .with_capture_meter(capture_meter.clone())
                // The SAME ring the capture loop fills, so a live pointer
                // resolves to bytes that were read rather than to a copy.
                .with_evidence_ring(selection.evidence_ring.clone())
                .with_second_read(Arc::clone(&selection.second_read))
                .with_protected_inputs(protected_inputs.clone())
                .with_max_concurrent(cli.mcp_args.mcp_max_concurrent as usize)
                // Resolved and checked by `plan()`, which refuses an unknown
                // name before anything starts.
                .with_tool_selection(&selection.mcp_tools)
                .with_output_schemas(selection.mcp_output_schemas)
                .with_rate_limit_per_peer(
                    cli.mcp_args.mcp_rate_limit_per_peer,
                    selection.max_tracked_peers,
                )
                .with_row_cap(selection.mcp_row_cap)
                // One number across both doors: see
                // `SipnabMcp::max_inline_media_bytes`.
                .with_max_inline_media_bytes(
                    cli.output_args
                        .vcon_max_inline_media
                        .map(|mib| mib.saturating_mul(1024 * 1024)),
                )
                // The deny the batch export applies: see
                // `SipnabMcp::content_deny_header`.
                .with_content_deny_header(cli.output_args.content_deny_header.clone())
                .with_body_cap(selection.mcp_body_cap)
                .with_response_cap(selection.mcp_response_cap)
                .with_max_wait_seconds(selection.mcp_wait_seconds)
                .with_sweep_limits(selection.mcp_sweep)
                .with_sweep_job_limits(selection.mcp_sweep_jobs)
                .with_findings_cap(selection.mcp_max_findings)
                // The thresholds REST and `--filter` expand aliases with.
                .with_alias_thresholds(selection.alias_thresholds)
                .with_pipeline_options(selection.pipeline_options);
            let s = match audit_sink.as_ref() {
                Some(sink) => s.with_audit_sink(Arc::clone(sink)),
                None => s,
            };
            let s = match cli.mcp_args.mcp_file_root.as_ref() {
                Some(dir) => s.with_file_root(dir),
                None => s,
            };
            // The same gate the REST door moves and the exporter reads.
            let s = s.with_persistence_gate(Arc::clone(&persistence_gate));
            // The spool this run's `--export-vcon-when` writes into, so
            // `vcon_spool_status` reads the directory the capture fills.
            #[cfg(feature = "vcon")]
            let s = s.with_vcon_spools(selection.vcon_spools.clone());
            #[cfg(feature = "vcon")]
            let s = s.with_vcon_fetch(mcp_vcon_fetch.clone());
            // The center `fleet_traffic` and `fleet_alerts` ask.
            #[cfg(feature = "api")]
            let s = s.with_fleet_center(mcp_fleet_center.clone());
            // What a relay's HEP assertion is worth on this run. Without it
            // every run reported `port-gated-only`, `--hep-auth-mode hmac`
            // included.
            let s = match hep_delivery_posture(
                selection.hep_listening,
                cli.resolve_hep_auth().ok().flatten().is_some(),
                cli.hep_args.hep_auth_mode,
            ) {
                Some(mode) => s.with_hep_auth_mode(mode),
                None => s,
            };
            let s = if cli.mcp_args.mcp_allow_shutdown {
                s.with_shutdown()
            } else {
                s
            };
            let s = if cli.mcp_args.mcp_allow_export {
                s.with_export()
            } else {
                s
            };
            let s = if cli.mcp_args.mcp_allow_open_capture {
                s.with_open_capture()
            } else {
                s
            };
            // All three are required, and the permit is the one that
            // cannot be faked: a file-backed run never has one, so an analyst
            // opening somebody else's pcap cannot reach this branch. A
            // malformed address is already reported by bootstrap, so it is
            // dropped here rather than reported a second time.
            // The composition root is where an implementation is CHOSEN. The
            // seam declares what a control message is; this says which protocol
            // speaks it, so no layer above has to know.
            let s = s.with_control_decoder(std::sync::Arc::new(crate::rtpengine::NgControlDecoder));
            // What this run's own --relay-stats-interval poll obtained, read by
            // `relay_stats_polled`. Not behind the permit: reading it
            // transmits nothing.
            let s = s.with_relay_polled(std::sync::Arc::clone(
                crate::output::relay_polled::PolledStore::global(),
            ));
            let s = match (
                cli.mcp_args.mcp_allow_relay_query,
                relay_query_permit,
                cli.rtp_args.rtpengine_control.as_deref(),
            ) {
                (true, Some(permit), Some(addr)) => match addr.parse::<std::net::SocketAddr>() {
                    Ok(sock) => s
                        .with_relay_query(
                            sock,
                            std::sync::Arc::new(crate::rtpengine::control::ControlClient::new(
                                sock,
                                crate::rtpengine::control::DEFAULT_CONTROL_TIMEOUT,
                            )),
                            permit,
                        )
                        // The engine rule, from the resolution the REST arm
                        // above uses.
                        .with_engine_routing(crate::app::relay_engines::routing(
                            cli,
                            selection.relay_engines.as_ref(),
                        ))
                        // The default cap of an ask that names no
                        // `max_calls`, as on REST.
                        .with_relay_holdings_max(cli.gate_args.relay_holdings_max),
                    Err(_) => s,
                },
                _ => s,
            };
            let s = if cli.mcp_args.mcp_allow_tls_capture {
                s.with_tls_capture()
            } else {
                s
            };
            let s = if cli.mcp_args.mcp_allow_save_findings {
                s.with_save_findings()
            } else {
                s
            };
            let s = s.with_tfps(selection.tfps.clone());
            let s = s.with_actions(selection.actions.clone());
            let s = s.with_armed_detections(selection.armed_detections.iter().copied());
            let s = s.with_scanner_response(selection.scanner_response);
            match alerts {
                Some(a) => s.with_alert_engine(Arc::clone(a)),
                None => s,
            }
        };
        match cli.mcp_args.mcp_transport {
            crate::cli::McpTransport::Stdio => Some(Prepared::McpStdio {
                server: Box::new(new_server()),
                done: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }),
            #[cfg(feature = "mcp-http")]
            crate::cli::McpTransport::Http => {
                let bind_str = cli.mcp_args.mcp_bind.as_deref().unwrap_or("127.0.0.1:8731");
                let bind = crate::output::api::parse_bind_addr(bind_str)
                    .map_err(|e| anyhow::anyhow!("Invalid --mcp-bind address: {e}"))?;
                // Validated here so a bad value is a fatal startup error like
                // `--mcp-bind` is. Deferring it to the server would log a line
                // and carry on serving with discovery silently off, which is
                // the failure mode a client cannot distinguish from a build
                // that never had it.
                let resource = cli
                    .mcp_args
                    .mcp_resource_url
                    .as_deref()
                    .map(crate::mcp::transport::ProtectedResource::parse)
                    .transpose()?;
                // Read here for the same reason: a missing, mismatched or
                // world-readable certificate or key stops the run before
                // anything listens, rather than being logged from the server
                // thread while the run goes on without MCP.
                let tls = crate::mcp::transport::mcp_tls_config(
                    selection.mcp_tls.0.as_deref(),
                    selection.mcp_tls.1.as_deref(),
                    &selection.mcp_client_auth,
                )?;
                let auth = resolve_mcp_verifier_config(cli);
                let listener = crate::mcp::transport::bind_http(
                    bind,
                    &auth,
                    tls.is_some(),
                    selection.plain_http.mcp,
                )?;
                Some(Prepared::McpHttp {
                    server: Box::new(new_server()),
                    listener,
                    auth,
                    extra_allowed_hosts: cli.mcp_args.mcp_allowed_host.clone(),
                    resource,
                    tls,
                    max_tracked_peers: selection.max_tracked_peers,
                })
            }
            // `bootstrap::uncompiled_flag` refuses this before any capture
            // opens; this arm answers a caller that starts the servers
            // without that check.
            #[cfg(not(feature = "mcp-http"))]
            crate::cli::McpTransport::Http => {
                return Err(anyhow::anyhow!(
                    "--mcp-transport http requires the mcp-http feature; rebuild with \
                     --features mcp-http (or full)."
                ));
            }
        }
    } else {
        None
    };

    // `Prepared` has no variants when neither server feature is compiled,
    // and the array is then empty.
    let doors: [Option<Prepared>; _] = [
        #[cfg(feature = "api")]
        api_door,
        #[cfg(feature = "mcp")]
        mcp_door,
    ];
    let prepared: Vec<Prepared> = doors.into_iter().flatten().collect();

    if prepared.is_empty() {
        return Ok(None);
    }

    // One thread, one runtime, every async server as a task on it.
    #[cfg(any(feature = "api", feature = "mcp"))]
    {
        // Read before the servers move onto their thread.
        let mcp_stdio_done = prepared.iter().find_map(Prepared::stdio_done);
        let mcp_http_addr = prepared.iter().find_map(Prepared::http_addr);
        let handle = std::thread::Builder::new()
            .name("servers".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!("Failed to build the shared server runtime: {e}");
                        return;
                    }
                };
                rt.block_on(async move {
                    let mut set = tokio::task::JoinSet::new();
                    for server in prepared {
                        set.spawn(server.run());
                    }
                    while set.join_next().await.is_some() {}
                });
            })
            .map_err(|e| anyhow::anyhow!("Failed to spawn the servers thread: {e}"))?;
        Ok(Some(ServerHandles {
            thread: handle,
            mcp_stdio_done,
            source_exhausted,
            persistence_gate,
            mcp_http_addr,
        }))
    }
    #[cfg(not(any(feature = "api", feature = "mcp")))]
    unreachable!("prepared is uninstantiable without the api/mcp features")
}

/// Read a signing-key file for `flag`, trimming surrounding whitespace.
///
/// # Side effects
///
/// Reads `path` from disk; on failure prints the error on stderr (naming the
/// offending `flag`) and exits the process with code 2 — a misconfigured key
/// file is always fatal.
#[cfg(any(feature = "api", feature = "mcp"))]
fn read_signing_key_file(path: &str, flag: &str) -> Vec<u8> {
    // Through `secret_files`: a run that drops privileges read this file
    // before the drop, and a root-only key is not readable after it.
    match crate::secret_files::read_private_to_string(std::path::Path::new(path)) {
        Ok(s) => s.trim().as_bytes().to_vec(),
        Err(e) => {
            stderr_line!("{flag} '{path}': {e}");
            std::process::exit(2);
        }
    }
}

/// What a run with no `-I` reads, in the words of its flags.
///
/// Follows the order `bootstrap` plans a source in: an interface, with a HEP
/// listener beside it when there is one, else the TLS libraries, else the
/// listener alone. Only a run with none of them opens the default interface.
#[must_use]
pub fn live_source_name(cli: &Cli, config: &crate::config::Config) -> String {
    let device = cli
        .capture_args
        .device
        .as_deref()
        .or(config.capture.device.as_deref());
    let listener = cli
        .hep_listen(config)
        .map(|addr| format!("HEP listener on {addr}"));
    match (device, listener) {
        (Some(device), Some(listener)) => format!("{device} and {listener}"),
        (Some(device), None) => device.to_string(),
        (None, _) if cli.tls_args.uprobe_tls || !cli.tls_args.uprobe_library.is_empty() => {
            "TLS libraries (uprobes)".to_string()
        }
        (None, Some(listener)) => listener,
        // The capture layer picks a default. On Linux that is the "any"
        // pseudo-device -- ALL interfaces at once, loopback included -- and on
        // macOS/BSD a single device from the routing table. Named as the
        // capture layer will resolve it, so a reader is not told "auto" and
        // left to guess whether that means one interface or every one.
        (None, None) if cfg!(target_os = "linux") => "any (all interfaces)".to_string(),
        (None, None) => "default (one interface, chosen by libpcap)".to_string(),
    }
}

/// Resolve the REST API auth config (signing keys + static secret +
/// revocation file) from the CLI into a `crate::auth::VerifierConfig`.
/// The `--api-signing-key-file` key is loaded first so it becomes the
/// minting key.
///
/// # Side effects
///
/// May read the signing-key file from disk and exit the process (code 2)
/// when it is unreadable.
#[cfg(feature = "api")]
pub fn resolve_api_verifier_config(cli: &Cli) -> crate::auth::VerifierConfig {
    let mut signing_keys: Vec<Vec<u8>> = Vec::new();
    // File key first so it is the minting key.
    if let Some(ref path) = cli.listener_args.api_signing_key_file {
        signing_keys.push(read_signing_key_file(path, "--api-signing-key-file"));
    }
    for k in &cli.listener_args.api_signing_key {
        if !k.is_empty() {
            signing_keys.push(k.as_bytes().to_vec());
        }
    }
    let static_keys: Vec<String> = cli
        .listener_args
        .api_key
        .iter()
        .filter(|k| !k.is_empty())
        .cloned()
        .collect();
    crate::auth::VerifierConfig {
        signing_keys,
        static_keys,
        revoked_file: cli
            .listener_args
            .api_revoked_file
            .as_ref()
            .map(std::path::PathBuf::from),
        audience: crate::auth::AUDIENCE_API.to_string(),
    }
}

/// Resolve the HTTP MCP auth config from the CLI. The MCP token resolution
/// order (`--mcp-token` > `--mcp-token-file` > env) is preserved for the
/// static-secret fallback.
///
/// # Side effects
///
/// May read the signing-key and token files from disk and exit the process
/// (code 2) when either is unreadable.
#[cfg(feature = "mcp")]
pub fn resolve_mcp_verifier_config(cli: &Cli) -> crate::auth::VerifierConfig {
    let mut signing_keys: Vec<Vec<u8>> = Vec::new();
    if let Some(ref path) = cli.mcp_args.mcp_signing_key_file {
        signing_keys.push(read_signing_key_file(path, "--mcp-signing-key-file"));
    }
    for k in &cli.mcp_args.mcp_signing_key {
        if !k.is_empty() {
            signing_keys.push(k.as_bytes().to_vec());
        }
    }

    // Static secret: --mcp-token > --mcp-token-file > SIPNAB_MCP_TOKEN.
    // Read the environment here so clap cannot hide its lower precedence.
    let mut static_keys: Vec<String> = Vec::new();
    if let Some(t) = cli.mcp_args.mcp_token.as_ref() {
        let t = t.trim();
        if !t.is_empty() {
            static_keys.push(t.to_string());
        }
    } else if let Some(path) = cli.mcp_args.mcp_token_file.as_ref() {
        // Read before the privilege drop; see `crate::secret_files`.
        match crate::secret_files::read_private_to_string(std::path::Path::new(path)) {
            Ok(s) => {
                let s = s.trim();
                if !s.is_empty() {
                    static_keys.push(s.to_string());
                }
            }
            Err(e) => {
                stderr_line!("--mcp-token-file '{path}': {e}");
                std::process::exit(2);
            }
        }
    } else if let Ok(token) = std::env::var("SIPNAB_MCP_TOKEN") {
        let token = token.trim();
        if !token.is_empty() {
            static_keys.push(token.to_string());
        }
    }

    crate::auth::VerifierConfig {
        signing_keys,
        static_keys,
        revoked_file: cli
            .mcp_args
            .mcp_revoked_file
            .as_ref()
            .map(std::path::PathBuf::from),
        audience: crate::auth::AUDIENCE_MCP.to_string(),
    }
}

#[cfg(all(test, feature = "api"))]
mod tests {
    /// A run names the source it reads: a HEP listener alone is not a capture
    /// on every interface, and an interface from the config file counts.
    #[test]
    fn a_live_source_is_named_as_planned() {
        let name = |args: &[&str], device: Option<&str>| {
            let mut config = crate::config::Config::default();
            config.capture.device = device.map(str::to_string);
            let args = [&["sipnab", "-N"][..], args].concat();
            super::live_source_name(&crate::cli::Cli::parse_from_args(args), &config)
        };
        let listen = &["-L", "127.0.0.1:9060"][..];
        let both = "eth1 and HEP listener on 127.0.0.1:9060";
        for (args, device, want) in [
            (listen, None, "HEP listener on 127.0.0.1:9060"),
            (listen, Some("eth1"), both),
            (&["-d", "eth0"], Some("eth1"), "eth0"),
            (&[], Some("eth1"), "eth1"),
            (&["--uprobe-tls"], None, "TLS libraries (uprobes)"),
        ] {
            assert_eq!(name(args, device), want, "{args:?}, config {device:?}");
        }
    }

    /// Only a HEP listener with a secret has an authenticated path; the mode
    /// names it, and every other combination reports none.
    #[cfg(feature = "mcp")]
    #[test]
    fn only_a_listener_with_a_secret_reports_its_mode() {
        use crate::cli::HepAuthMode;
        for mode in [HepAuthMode::Plain, HepAuthMode::Hmac] {
            assert_eq!(super::hep_delivery_posture(true, true, mode), Some(mode));
            assert_eq!(super::hep_delivery_posture(true, false, mode), None);
            assert_eq!(super::hep_delivery_posture(false, true, mode), None);
            assert_eq!(super::hep_delivery_posture(false, false, mode), None);
        }
    }

    use super::*;

    /// A `Selection` with values nothing else in the tree uses, so a limiter
    /// built from a default or from a constant cannot match by accident.
    fn selection_with(rate: u32, peers: usize) -> Selection {
        Selection {
            evidence_ring: None,
            second_read: Default::default(),
            mcp_tools: crate::mcp_profile::ToolSelection::Full,
            mcp_output_schemas: false,
            api_allowed_hosts: Vec::new(),
            metrics_allowed_hosts: Vec::new(),
            api_console: false,
            plain_http: crate::plain_http::PlainHttpListeners::default(),
            hep_listening: false,
            live_source: "eth0".to_string(),
            api_tls: (None, None),
            mcp_tls: (None, None),
            metrics_tls: (None, None),
            api_client_auth: Default::default(),
            mcp_client_auth: Default::default(),
            mcp_row_cap: 1,
            mcp_body_cap: 1,
            mcp_response_cap: 1,
            mcp_wait_seconds: 1,
            mcp_sweep: crate::cli::McpSweepLimits::default(),
            mcp_sweep_jobs: crate::cli::McpSweepJobLimits::default(),
            api_row_cap: 1,
            api_rate_limit_per_peer: rate,
            max_tracked_peers: peers,
            metrics_max_conn: 1,
            actions: Default::default(),
            tfps: Default::default(),
            mcp_max_findings: 1,
            api: true,
            mcp: false,
            metrics: false,
            armed_detections: Vec::new(),
            scanner_response: Default::default(),
            pipeline_options: Default::default(),
            alias_thresholds: Default::default(),
            relay_engines: None,
            persists_content: false,
            vcon_spools: Vec::new(),
            #[cfg(feature = "api")]
            fleet_member: None,
            #[cfg(feature = "api")]
            fleet_center: None,
            vcon_fetch: Default::default(),
            live_audio: Vec::new(),
        }
    }

    /// Both rate-limit knobs reach the REST door.
    ///
    /// `max_tracked_peers` reached the MCP door and stopped here, so
    /// `[limits] max_tracked_peers` was inert on REST and its peer map had no
    /// configured bound. Asserting the limiter's own behavior would not have
    /// caught that: the limiter was fine, the wiring was not.
    #[test]
    fn the_api_door_receives_both_rate_limit_knobs() {
        let limiter = api_rate_limiter(&selection_with(37, 11));
        assert_eq!(
            limiter.caps(),
            (37, 11),
            "the per-peer rate AND the peer bound both come from the selection"
        );
    }

    /// A zero rate still carries the peer bound through.
    ///
    /// Zero disables the cap, which is the convention every listener shares.
    /// A limiter that dropped the bound whenever the rate was disabled would
    /// pass the test above and still grow an unbounded map on the deployments
    /// most likely to be flooded.
    #[test]
    fn a_disabled_rate_still_carries_the_peer_bound() {
        assert_eq!(api_rate_limiter(&selection_with(0, 23)).caps(), (0, 23));
    }
}
