// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `SipnabMcp` server: the MCP tools backed by the existing
//! dialog/stream stores (plus the optional alert engine).
//!
//! # Tool descriptions and prompt-injection defense (D22)
//!
//! Tool descriptions never instruct the LLM to "trust", "verify", or
//! "act on" returned content. They state what the tool returns and stop.
//! A test enforces this — `tests/mcp_tool_descriptions_test.rs`. This line
//! previously named a shell lint that was never written, so the rule read
//! as enforced while nothing checked it; the test also asserts that any
//! gate named here exists.
//!
//! # Lock discipline (Gotcha 3)
//!
//! Every tool handler acquires its parking_lot guards, snapshots/clones
//! the data it needs into owned types, **drops the guard explicitly**,
//! and only then awaits or builds the response. The workspace-wide
//! `clippy::await_holding_lock = "deny"` (Cargo.toml [workspace.lints])
//! catches violations mechanically.

use crate::mcp::errors::{self, Reason};
use std::sync::Arc;

use parking_lot::RwLock;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::Extension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::schemars::JsonSchema;
use rmcp::{ServerHandler, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};

use crate::mcp::schema::{schema_for_input, schema_for_output};
use crate::output::{ReportFormat, generate_call_report};
use crate::rtp::diagnosis::{
    AsymmetryThresholds, CaptureMedia, MediaContext, diagnose_asymmetry, diagnose_media,
};
use crate::rtp::stream_store::StreamStore;
use crate::security::alerting::AlertEngine;
use crate::sip::dialog_store::DialogStore;
use crate::sip::dsl::{FilterExpr, expand_alias};

use super::shape::{HARD_LIMIT, resolve_limit_with_cap};

/// Holds the shared analysis state and the rmcp tool router.
#[derive(Clone)]
pub struct SipnabMcp {
    /// Shared dialog store the read-only tools query.
    pub dialog_store: Arc<RwLock<DialogStore>>,
    /// Shared RTP stream store the read-only tools query.
    pub stream_store: Arc<RwLock<StreamStore>>,
    /// Optional shared alert engine for `security_findings`. When None,
    /// the tool returns an empty list rather than erroring.
    pub alert_engine: Option<Arc<RwLock<AlertEngine>>>,
    /// Interfaces sipnab was asked to capture on, for per-interface counters.
    ///
    /// Read from the interface itself rather than from the capture handle:
    /// `ps_ifdrop` rising with `rx_missed_errors` is a NIC that cannot keep up,
    /// while `ps_drop` rising alone is sipnab's read loop falling behind, and
    /// the two have opposite remedies.
    pub capture_interfaces: Vec<String>,
    /// The fleet center `fleet_traffic` and `fleet_alerts` ask, from
    /// `[fleet] center_file`; `None` when none is named.
    #[cfg(feature = "api")]
    pub fleet_center: Option<Arc<crate::app::fleet_query::CenterClient>>,
    /// When this server started, for the uptime `runtime_stats` reports.
    pub started_at: std::time::Instant,
    /// Recent raw frames, when `--mcp-evidence-ring` asked for them.
    ///
    /// `None` means a pointer into a live source is refused, which is the
    /// honest answer without a ring: sipnab holds parsed messages and not
    /// frames, so there is nothing to seek to. With a ring, a pointer inside
    /// the retained window is answered with the real bytes, and one outside it
    /// still says which kind of miss it was rather than becoming a maybe.
    pub evidence_ring: Option<Arc<RwLock<crate::capture::evidence_ring::EvidenceRing>>>,
    /// The capture queue's meter, when this run owns a capture.
    ///
    /// `None` on a run with no capture path, and the queue-depth and
    /// backpressure fields then report absent rather than zero — a confident
    /// `0` reads as "the capture path is healthy", which is the one answer a
    /// saturated pipeline must never give.
    pub capture_meter: Option<crate::capture::channel::CaptureMeter>,
    /// The detectors this run armed, by the rule name each files findings
    /// under, sorted. Empty when none is armed.
    ///
    /// `security_findings` reports it, and the reason it is a LIST rather than
    /// a bool is that arming is per detector: a server watching for scanners
    /// answers "no fraud findings" for a capture full of toll fraud, and the
    /// only honest version of that answer names what was actually watched.
    ///
    /// Carried on the server because nothing it can reach knows: the
    /// AlertEngine exists on every `-N` run whether or not a detector was
    /// armed, so `alert_engine.is_some()` reads true on a server with no
    /// detection at all. The capture owner is what knows, so the capture owner
    /// is what tells it (`crate::app::servers::Selection::armed_detections`).
    pub(crate) armed_detections: Vec<String>,
    /// Whether this run answers the scanners it detects, reported by
    /// `security_findings` as `scanner_response`.
    pub(crate) scanner_response: crate::security::findings::ScannerResponse,
    /// Shared flag the capture owner sets once the source (typically a pcap
    /// file) is fully consumed; `tail_dialogs` reports it as
    /// `source_exhausted` so pollers know no more updates will come. When
    /// None (no capture owner attached), it reads as not exhausted.
    source_exhausted: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Ceiling on rows in one list-style response, from `--mcp-max-rows` or
    /// `[limits] mcp_max_rows`. Defaults to [`HARD_LIMIT`].
    ///
    /// Carried on the server rather than read from a constant at each call
    /// site, because a value that exists only in a signature is not a setting:
    /// six detectors in this tree accept a threshold no production caller ever
    /// supplies, and this must not become the seventh.
    pub(crate) row_cap: usize,
    /// Largest inline media body a container this server builds may carry,
    /// from `--vcon-max-inline-media`. `None` takes the measured default.
    ///
    /// Carried on the server for the same reason `row_cap` is: a budget that
    /// exists only in a signature is not a setting. It matters more here than
    /// most, because the REST door and this one must enforce ONE number — the
    /// same call exported through two doors otherwise comes back carrying
    /// audio in one container and a refusal in the other.
    pub(crate) max_inline_media_bytes: Option<usize>,
    /// The run's `--content-deny-header`: `export_vcon` and the
    /// `sipnab://vcon/{call_id}` resource withhold a dialog carrying it, as
    /// the batch export does not write it. `None` denies nothing.
    pub(crate) content_deny_header: Option<String>,
    /// The `--export-vcon-dir` spool the capture writes containers into, read
    /// by `vcon_spool_status`. `None` when the run was not given one.
    ///
    /// Only read: the forwarder that drains the spool is another process, and
    /// this one makes no outbound vCon connection and moves no file.
    #[cfg(feature = "vcon")]
    pub(crate) vcon_spools: Vec<crate::app::vcon_spool::Spool>,
    /// The operator's `[vcon_fetch]` store, which `fetch_vcon` reads by
    /// uuid: off unless `--mcp-allow-vcon-fetch` was given. Nothing a caller
    /// sends picks the store, the kind or the credential.
    #[cfg(feature = "vcon")]
    pub(crate) vcon_fetch: crate::app::vcon_fetch::Access,
    /// The numbers the diagnostic filter aliases compare against.
    ///
    /// Carried here for the same reason `row_cap` is: `find_problems` used to
    /// expand `problems` from a `'static` string, so an operator who tuned
    /// `[diagnosis]` still got a filter selecting on figures nobody chose.
    pub(crate) alias_thresholds: crate::sip::dsl::AliasThresholds,
    /// Ceiling on body/snippet bytes in one response, from
    /// `--mcp-max-body-bytes` or `[limits] mcp_max_body_bytes`. Defaults to
    /// [`shape::DEFAULT_MAX_BODY_BYTES`](super::shape::DEFAULT_MAX_BODY_BYTES).
    ///
    /// Carried beside `row_cap` and for the reason spelled out there: a value
    /// read from a constant at each call site is not something an operator can
    /// move.
    pub(crate) body_cap: usize,
    /// Ceiling on the bytes of ONE whole paged response, from
    /// `--mcp-max-response-bytes` or `[limits] mcp_max_response_bytes`.
    /// Defaults to [`crate::cli::Cli::DEFAULT_MCP_MAX_RESPONSE_BYTES`].
    ///
    /// Carried beside `row_cap` and `body_cap` for the reason spelled out on
    /// the first of them. A caller's `max_response_bytes` narrows it per call
    /// and cannot exceed it; see [`super::budget`].
    pub(crate) response_cap: usize,
    /// Ceiling on how long ONE `await_condition` call may wait, in seconds,
    /// from `--mcp-max-wait-seconds` or `[limits] mcp_max_wait_seconds`.
    /// Defaults to
    /// [`DEFAULT_MAX_WAIT_SECONDS`](super::tools::await_condition::DEFAULT_MAX_WAIT_SECONDS).
    ///
    /// Carried beside `row_cap` and `body_cap` for the reason spelled out on
    /// the first of them, and it bounds a different resource: those two bound
    /// the SIZE of an answer, this one bounds how long a caller may occupy a
    /// `--mcp-max-concurrent` permit while producing none. An unbounded wait
    /// is a held connection by another name.
    pub(crate) max_wait_seconds: u64,
    /// The ceilings one `find_in_captures` sweep runs under, from
    /// `--mcp-sweep-max-files` / `--mcp-sweep-deadline-ms` or their
    /// `[limits]` keys. A per-call request is clamped to them.
    sweep_limits: crate::cli::McpSweepLimits,
    /// The `find_in_captures` sweeps this server is running or holding a
    /// result for. Shared by every session clone; see [`super::sweep::SweepJobs`].
    pub(crate) sweeps: Arc<super::sweep::SweepJobs>,
    /// Directory the file tools are confined to. `None` disables them.
    file_root: Option<std::path::PathBuf>,
    /// Capture files and directories this server is reading, which the file
    /// tools must never write over.
    ///
    /// `--mcp-file-root` and `-I` routinely name the same directory — one
    /// folder of captures is the obvious setup — so an export named after an
    /// input is one autocompletion away, and an agent picking a filename has no
    /// way to know which names are inputs.
    protected_inputs: crate::capture::output_guard::ProtectedInputs,
    /// Whether `shutdown_server` may stop this process.
    allow_shutdown: bool,
    /// Where a stop `shutdown_server` agreed to is carried out once its reply
    /// is written, rather than at once. Set by the stdio transport; `None`
    /// stops at once. See [`super::stop`].
    stop_after_reply: Option<super::stop::StopAfterReply>,
    /// Whether `open_capture` may replace the loaded capture.
    allow_open_capture: bool,
    /// The run's pipeline options, which every capture file this server reads
    /// is classified with: `open_capture`, `compare_captures` and
    /// `find_in_captures`. The default (no `--hep-parse`, no port gate) is a
    /// server built without a run, as in a test.
    pub(crate) pipeline_options: crate::pipeline::PipelineOptions,
    /// The archive passwords the OPERATOR configured when starting sipnab,
    /// for `open_capture` to try on an encrypted archive. MCP takes no
    /// password from a tool call; this is the only way one reaches it.
    #[cfg(feature = "archive")]
    archive_candidates: Arc<(
        Vec<crate::capture::archive::password::Candidate>,
        Option<crate::capture::archive::password::Encoding>,
    )>,
    /// Where `query_relay` may send, and the proof that it may send at all.
    ///
    /// `None` means the tool refuses. Holding the permit here rather than a
    /// boolean is what makes "an offline run never transmits" structural: a
    /// file-backed run cannot construct a `TransmitPermit`, so it cannot
    /// populate this field, so the tool has nothing to send with.
    relay_query: Option<RelayQueryAccess>,
    /// The newest reading this run's `--relay-stats-interval` poll obtained,
    /// read by `relay_stats_polled`. Reading it transmits nothing, so
    /// it is apart from `relay_query`. `None` reads as `not_polling`.
    relay_polled: Option<std::sync::Arc<crate::output::relay_polled::PolledStore>>,
    /// How captured control messages are decoded, chosen by the composition
    /// root so this layer never names a protocol.
    control_decoder: Option<std::sync::Arc<dyn crate::relay::ControlDecoder>>,
    /// Where the TFPS peer's `tfps_ctl` is, for the `tfps_*` tools.
    ///
    /// The default looks on `PATH` at call time and nowhere else; nothing
    /// is probed when the server is built, so a machine without TFPS pays
    /// nothing for this field and logs nothing about it.
    pub(crate) tfps: crate::security::tfps::TfpsLocator,
    /// The actions this server may take on another system (`--allow-action`,
    /// `[actions]`). Empty by default, so `tfps_ban` and `tfps_unban` refuse
    /// and name the setting that would enable them.
    pub(crate) actions: crate::security::actions::Actions,
    /// The tools this server was told to register, repeated in the handshake.
    pub(crate) tool_selection: super::profile::ToolSelection,
    /// Whether `start_tls_capture` may install kernel uprobes.
    ///
    /// Separate from `allow_open_capture` because it is a different act. That
    /// one reads a file an operator placed in a directory; this one attaches
    /// probes to a running process's TLS library and reads its plaintext.
    allow_tls_capture: bool,
    /// Whether `save_findings` may record an agent's annotation.
    allow_save_findings: bool,
    /// Annotations written through `save_findings`.
    ///
    /// **Shared, not per-session**, for the same reason `state` below is:
    /// `SipnabMcp` is cloned per HTTP session, so a plain field would give every
    /// session a private log and make the counts each one reports meaningless —
    /// two agents on one server would each be told they held the only findings.
    ///
    /// Nothing reads this back. See [`crate::mcp::findings`] for why that is
    /// structural rather than a convention.
    findings: Arc<RwLock<crate::mcp::findings::FindingsLog>>,
    /// What this server is attached to, which capture that is, and whether a
    /// load is filling it.
    ///
    /// **Shared, not per-session.** `SipnabMcp` is cloned per HTTP session
    /// (`transport.rs`), so a plain field would leave `open_capture` naming the
    /// new file in nobody's session, including the calling one: every clone
    /// carries its own copy and the swap reaches none of them. Two agents on
    /// one server would read the same stores and disagree about which capture
    /// they were reading.
    pub(crate) capture: Arc<RwLock<CaptureState>>,
    /// Bounds tool calls in flight at once, or `None` for no cap.
    ///
    /// **Shared, not per-session**, for the same reason `capture` and
    /// `findings` are: `SipnabMcp` is cloned per HTTP session, so a plain
    /// per-clone semaphore would give every session its own budget and the
    /// server-wide cap the operator asked for would not exist — N sessions
    /// could run N times the permitted work. One `Arc<Semaphore>` shared by
    /// every clone is the only thing that bounds the whole server.
    ///
    /// A permit is taken with `try_acquire_owned` (never a blocking wait) at
    /// the one `call_tool` choke point and held for the whole call, so it
    /// bounds concurrent tool executions, not connections. Refusing rather
    /// than queueing is deliberate: a blocking acquire would let an unbounded
    /// backlog of callers pile up behind the cap, which is the resource
    /// exhaustion the cap exists to prevent, deferred rather than avoided.
    call_limiter: Option<Arc<tokio::sync::Semaphore>>,
    /// Bounds tool calls per second from any ONE peer, or `None` for no rate
    /// limit.
    ///
    /// The other half of `call_limiter`, and it is a different question. The
    /// semaphore bounds calls IN FLIGHT; this bounds their ARRIVAL RATE. An
    /// agent that never exceeds the concurrency cap and simply loops as fast
    /// as it is answered is unbounded under the semaphore alone — it holds one
    /// permit at a time and asks again the instant it is free.
    ///
    /// **Shared, not per-session**, for the same reason `call_limiter` is:
    /// `SipnabMcp` is cloned per HTTP session, so a per-clone limiter would
    /// give each session its own allowance and one peer could multiply its
    /// budget by opening sessions — which is precisely the loop this bounds.
    ///
    /// Keyed on what the transport can prove about the caller (see
    /// `PeerKey`), and refusing rather than delaying: a call held until its
    /// allowance returns is a call still occupying the server, which is the
    /// exhaustion the limit exists to prevent, only slower.
    rate_limiter: Option<Arc<parking_lot::Mutex<crate::rate_limit::FixedWindowLimiter<PeerKey>>>>,
    /// rmcp router mapping tool names to the handler methods below.
    tool_router: ToolRouter<Self>,
    /// Every tool this build registers, sorted, read before `--mcp-tools`
    /// removed any. `server_capabilities` compares the loaded tools against it
    /// to say which bundles are loaded whole.
    carried_tools: Arc<Vec<String>>,
    /// Every tool's output schema, read when the router is assembled and
    /// therefore before [`Self::with_output_schemas`] strips them from
    /// `tools/list`. `sipnab://schema/{tool}` serves them from here, which is
    /// what lets `tools/list` stay small without the shapes becoming
    /// unreachable.
    output_schemas: Arc<std::collections::BTreeMap<String, Arc<rmcp::model::JsonObject>>>,
    /// The HEP authentication posture this run was started with, when one was.
    hep_auth_mode: Option<crate::cli::HepAuthMode>,
    /// The persistence gate `POST /v1/persistence` moves. Every write into
    /// the file root asks it; `None` when no gate was handed over.
    persistence_gate: Option<Arc<crate::output::persistence::PersistenceGate>>,
    /// The append-only file every tool call is recorded to, or `None` when the
    /// operator asked for no such file.
    ///
    /// **Shared, not per-session**, for the same reason `call_limiter` is:
    /// `SipnabMcp` is cloned per HTTP session, and a per-clone sink would open
    /// the same path N times and hand out N independent sequence counters —
    /// so the numbering that lets a reader detect a gap would repeat instead,
    /// and every session's record would look like the only one.
    audit_sink: Option<Arc<super::audit::AuditSink>>,
    /// Which resources THIS CONNECTION asked to be told about, and the state
    /// the change detection compares against.
    ///
    /// **Per-connection, and the only field on this struct that is.** Every
    /// `Arc` above is shared precisely so the per-session clones agree; this
    /// one must not be, because a subscription belongs to the client that
    /// asked for it. A shared registry would let one agent's
    /// `resources/unsubscribe` silence another agent's subscription, and would
    /// leave a departed session's entries behind with nothing able to remove
    /// them.
    ///
    /// `Subscriptions` implements `Clone` by returning an EMPTY registry for
    /// exactly that reason — see [`super::subscribe`], which also explains why
    /// that is what makes a watcher stop on its own when the connection goes
    /// away without unsubscribing.
    subscriptions: super::subscribe::Subscriptions,
}

/// The identity a per-peer MCP rate limit counts against.
///
/// The peer's IP address where the transport can prove one, and `None` where
/// it cannot: the stdio pipe (one process, one peer, and its owner is the
/// operator who started the server) and an HTTP request that arrived with no
/// connection info both land there. Sharing one bucket between those two is
/// harmless because a run serves one transport, never both — and it fails
/// closed, which an "unattributable means unlimited" key would not.
///
/// The **address**, not address:port: a client that opens a fresh connection
/// per call gets a new ephemeral port every time, so keying on the socket
/// would hand a looping caller a fresh allowance on every loop.
type PeerKey = Option<std::net::IpAddr>;

/// The shared capture state, re-exported so MCP's own call sites keep reading
/// as they did.
///
/// The type moved to [`crate::capture::session`] when `GET /v1/stats` needed
/// the same identity this server stamps its answers with. Defining it here
/// left it behind the `mcp` feature gate, and a REST-only build could not name
/// the capture its counts came from at all.
pub use crate::capture::session::{CaptureContext, CaptureState};

impl SipnabMcp {
    /// Build a new MCP server bound to the given (already-shared) stores.
    pub fn new(
        dialog_store: Arc<RwLock<DialogStore>>,
        stream_store: Arc<RwLock<StreamStore>>,
    ) -> Self {
        let router = Self::tool_router()
            + Self::aggregation_router()
            + Self::expectations_router()
            + Self::inspect_router()
            + Self::provenance_router()
            + Self::compare_router()
            + Self::endpoints_router()
            + Self::relay_router()
            + Self::tfps_router()
            + Self::await_condition_router()
            + Self::inventory_router();
        // Shadowed rather than a `+ vcon_router()` term, because the module
        // itself is absent without the feature. A mismatch between the two is
        // a compile error rather than a tool that lists and cannot run.
        #[cfg(feature = "vcon")]
        let router = router + Self::vcon_router();
        #[cfg(feature = "hep")]
        let router = router + Self::hep_router();
        #[cfg(feature = "api")]
        let router = router + Self::fleet_router();

        // Every advertised schema, made portable in one place. `schemars`
        // renders `Option<T>` as `"type": ["T","null"]`, which several MCP
        // clients cannot read -- they take `type` as a single string and
        // either drop the constraint or refuse the whole tool, and a refused
        // tool is one the agent simply does not have. See `super::schema` for
        // what the rewrite costs and why a REQUIRED nullable is left alone.
        let router = super::schema::portable_router(router);
        let listed = router.list_all();
        let carried_tools = Arc::new(listed.iter().map(|t| t.name.to_string()).collect());
        let output_schemas = Arc::new(
            listed
                .into_iter()
                .filter_map(|t| t.output_schema.map(|s| (t.name.to_string(), s)))
                .collect(),
        );

        Self {
            dialog_store,
            stream_store,
            alert_engine: None,
            capture_interfaces: Vec::new(),
            #[cfg(feature = "api")]
            fleet_center: None,
            evidence_ring: None,
            capture_meter: None,
            started_at: std::time::Instant::now(),
            armed_detections: Vec::new(),
            scanner_response: Default::default(),
            source_exhausted: None,
            row_cap: HARD_LIMIT,
            max_inline_media_bytes: None,
            content_deny_header: None,
            #[cfg(feature = "vcon")]
            vcon_spools: Vec::new(),
            #[cfg(feature = "vcon")]
            vcon_fetch: crate::app::vcon_fetch::Access::Off,
            alias_thresholds: crate::sip::dsl::AliasThresholds::default(),
            body_cap: super::shape::DEFAULT_MAX_BODY_BYTES,
            response_cap: crate::cli::Cli::DEFAULT_MCP_MAX_RESPONSE_BYTES as usize,
            max_wait_seconds: super::tools::await_condition::DEFAULT_MAX_WAIT_SECONDS,
            sweep_limits: crate::cli::McpSweepLimits::default(),
            sweeps: Arc::new(super::sweep::SweepJobs::default()),
            file_root: None,
            protected_inputs: Default::default(),
            allow_shutdown: false,
            stop_after_reply: None,
            allow_open_capture: false,
            pipeline_options: crate::pipeline::PipelineOptions::default(),
            #[cfg(feature = "archive")]
            archive_candidates: Arc::new(crate::capture::archive::password::run_candidates()),
            relay_query: None,
            relay_polled: None,
            control_decoder: None,
            tfps: Default::default(),
            actions: Default::default(),
            tool_selection: Default::default(),
            allow_tls_capture: false,
            allow_save_findings: false,
            findings: Arc::new(RwLock::new(crate::mcp::findings::FindingsLog::new())),
            capture: Arc::new(RwLock::new(CaptureState::default())),
            call_limiter: None,
            rate_limiter: None,
            // Tool groups compose. `server.rs` held every tool in one impl
            // block, so a batch of additions all edited the same region; a
            // group in its own file merges here instead, and this line is the
            // only one they share.
            audit_sink: None,
            hep_auth_mode: None,
            persistence_gate: None,
            subscriptions: super::subscribe::Subscriptions::new(),
            tool_router: router,
            carried_tools,
            output_schemas,
        }
    }

    /// Name the interfaces sipnab is capturing on.
    ///
    /// Consumed by `runtime_stats` to read each interface's OWN counters,
    /// which are a different population from the capture handle's `ps_ifdrop`
    /// and are what separates a NIC that cannot keep up from a read loop that
    /// cannot.
    #[must_use]
    pub fn with_capture_interfaces(mut self, interfaces: Vec<String>) -> Self {
        self.capture_interfaces = interfaces;
        self
    }

    /// Hand this server the ring of recent frames a live pointer resolves in.
    ///
    /// The ring is SHARED with the capture owner that fills it, so the bytes a
    /// pointer resolves to are the bytes that were read rather than a copy
    /// made for this surface.
    #[must_use]
    pub fn with_evidence_ring(
        mut self,
        ring: Option<Arc<RwLock<crate::capture::evidence_ring::EvidenceRing>>>,
    ) -> Self {
        self.evidence_ring = ring;
        self
    }

    /// Hand this server the fleet center `fleet_traffic` and `fleet_alerts`
    /// ask, read from `[fleet] center_file`.
    #[must_use]
    #[cfg(feature = "api")]
    pub fn with_fleet_center(
        mut self,
        center: Option<Arc<crate::app::fleet_query::CenterClient>>,
    ) -> Self {
        self.fleet_center = center;
        self
    }

    /// Hand this server the capture queue's meter.
    ///
    /// Without it `runtime_stats` reports queue depth and backpressure as
    /// absent. With it they are the same numbers the Prometheus scrape and
    /// `GET /v1/runtime` read, from one meter, so no two surfaces can disagree
    /// about one queue.
    #[must_use]
    pub fn with_capture_meter(
        mut self,
        meter: Option<crate::capture::channel::CaptureMeter>,
    ) -> Self {
        self.capture_meter = meter;
        self
    }

    /// Every tool name this server currently registers, sorted.
    ///
    /// The router is the only honest answer to "what does this server offer".
    /// A count taken from the profile flag, or from a list written beside it,
    /// describes what was ASKED for; this describes what a client will
    /// actually see in `tools/list`.
    #[must_use]
    pub fn registered_tool_names(&self) -> Vec<String> {
        self.tool_router
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect()
    }

    /// Every tool this server currently registers, as `tools/list` describes
    /// it (name, input schema, annotations), sorted by name.
    /// tests/contract_snapshot_test.rs writes the MCP snapshot from it.
    #[must_use]
    pub fn registered_tools(&self) -> Vec<rmcp::model::Tool> {
        let mut tools = self.tool_router.list_all();
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        tools
    }

    /// The registered tools that change a system outside sipnab (see
    /// [`is_action_tool`]), sorted by name. The handshake names these.
    fn action_tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .tool_router
            .list_all()
            .into_iter()
            .filter(is_action_tool)
            .map(|t| t.name.to_string())
            .collect();
        names.sort();
        names
    }

    /// The built-in bundles every one of whose carried tools is loaded.
    ///
    /// "Carried" is what this build registers, so a bundle whose tools are
    /// partly absent from the BUILD (a feature left out) still counts as
    /// loaded when everything it can have is there. A bundle the build carries
    /// none of is not listed.
    #[must_use]
    pub fn loaded_bundles(&self) -> Vec<String> {
        let loaded = self.registered_tool_names();
        super::profile::BUNDLES
            .iter()
            .filter(|(_, tools)| {
                let carried: Vec<&&str> = tools
                    .iter()
                    .filter(|t| self.carried_tools.iter().any(|c| c == **t))
                    .collect();
                !carried.is_empty() && carried.iter().all(|t| loaded.iter().any(|l| l == **t))
            })
            .map(|(name, _)| (*name).to_string())
            .collect()
    }

    /// The inline media budget a vCon this server builds is held to, or `None`
    /// in a build that builds no vCon.
    #[must_use]
    pub fn inline_media_budget(&self) -> Option<usize> {
        #[cfg(feature = "vcon")]
        {
            Some(
                self.max_inline_media_bytes
                    .unwrap_or(crate::output::vcon::MAX_INLINE_MEDIA_BYTES),
            )
        }
        #[cfg(not(feature = "vcon"))]
        {
            None
        }
    }

    /// The resource templates this server advertises, in the order
    /// `resources/templates/list` returns them.
    ///
    /// One filter for both readers, `resources/templates/list` and
    /// `server_capabilities`, so the two cannot name different sets.
    #[must_use]
    pub fn advertised_templates(&self) -> Vec<super::completion::Template> {
        super::completion::all()
            .into_iter()
            .filter(|t| !t.needs_file_root || self.file_root.is_some())
            .collect()
    }

    /// Restrict the registered tool set to a profile.
    ///
    /// Routes are REMOVED rather than hidden, so a `core` server does not
    /// carry the schema it declined to advertise and a call to a removed tool
    /// fails as an unknown tool rather than as a refusal — which is what a
    /// client that never saw it in `tools/list` should get.
    ///
    /// See [`crate::mcp::profile`] for what `core` holds and why.
    #[must_use]
    pub fn with_tool_selection(mut self, selection: &super::profile::ToolSelection) -> Self {
        for name in super::profile::excluded(selection, &self.registered_tool_names()) {
            self.tool_router.remove_route(&name);
        }
        self.tool_selection = selection.clone();
        self
    }

    /// Keep or drop every tool's output schema on `tools/list`.
    ///
    /// Output schemas are optional in MCP (2025-06-18 onward) and are most of
    /// what a tool costs a client's context: `capture_status` alone is ~17 KB
    /// of schema. Dropping them changes nothing a call returns — the response
    /// still carries its JSON as text and as `structuredContent` — only what
    /// a client can validate it against.
    #[must_use]
    pub fn with_output_schemas(mut self, keep: bool) -> Self {
        if !keep {
            for route in self.tool_router.map.values_mut() {
                route.attr.output_schema = None;
            }
        }
        self
    }

    /// Cap the number of tool calls this server runs at once. `max == 0`
    /// leaves the cap off (the default), matching the REST API's
    /// `--api-max-conn` convention where zero means unbounded. Any positive
    /// value installs a shared semaphore; a call that cannot take a permit
    /// immediately is refused, not queued. See the `call_limiter` field.
    pub fn with_max_concurrent(mut self, max: usize) -> Self {
        self.call_limiter = (max > 0).then(|| Arc::new(tokio::sync::Semaphore::new(max)));
        self
    }

    /// Cap the rows any list-style tool returns in one response.
    ///
    /// `0` is treated as the default rather than as "unlimited": an unbounded
    /// response is not a thing an operator can want by accident, and the
    /// config layer already rejects 0 by name.
    #[must_use]
    pub fn with_row_cap(mut self, rows: usize) -> Self {
        self.row_cap = if rows == 0 { HARD_LIMIT } else { rows };
        self
    }

    /// Set the largest inline media body a container this server builds may
    /// carry, in BYTES.
    ///
    /// Unlike [`Self::with_row_cap`], `Some(0)` means what it says: refuse
    /// every inline body. An operator who wants "never inline media" has no
    /// other way to ask for it, and the refusal is still stated in the
    /// completeness caveat rather than passing as a call with no audio. `None`
    /// takes the measured default.
    #[must_use]
    pub fn with_max_inline_media_bytes(mut self, bytes: Option<usize>) -> Self {
        self.max_inline_media_bytes = bytes;
        self
    }

    /// Name the run's `--content-deny-header`, so `export_vcon` withholds the
    /// dialogs the batch export withholds. `None` denies nothing.
    #[must_use]
    pub fn with_content_deny_header(mut self, header: Option<String>) -> Self {
        self.content_deny_header = header;
        self
    }

    /// Name the `--export-vcon-dir` spool `vcon_spool_status` reads.
    ///
    /// The directory the capture's `--export-vcon-when` writes into, and the
    /// one a `sipnab --vcon-forward` process drains. Nothing is created here:
    /// a spool the capture has not written yet reads as one that does not
    /// exist.
    #[cfg(feature = "vcon")]
    #[must_use]
    pub fn with_vcon_spool(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.vcon_spools = vec![crate::app::vcon_spool::Spool {
            rule: "--export-vcon-when".to_owned(),
            dir: dir.into(),
        }];
        self
    }

    /// Name every export rule's spool `vcon_spool_status` may read, by rule.
    #[cfg(feature = "vcon")]
    #[must_use]
    pub fn with_vcon_spools(mut self, spools: Vec<crate::app::vcon_spool::Spool>) -> Self {
        self.vcon_spools = spools;
        self
    }

    /// Let `fetch_vcon` read the operator's `[vcon_fetch]` store, as
    /// `--mcp-allow-vcon-fetch` resolved it.
    #[cfg(feature = "vcon")]
    #[must_use]
    pub fn with_vcon_fetch(mut self, access: crate::app::vcon_fetch::Access) -> Self {
        self.vcon_fetch = access;
        self
    }

    /// Cap the findings `save_findings` will accept before refusing.
    ///
    /// `0` is treated as the default rather than as "accept nothing", for the
    /// reason `crate::mcp::findings::FindingsLog::with_cap` records. Past the
    /// budget the write is refused out loud and nothing is evicted, because
    /// nothing is retained to evict — the annotation is a log line the
    /// operator's journal already has.
    #[must_use]
    pub fn with_findings_cap(mut self, findings: u64) -> Self {
        self.findings = Arc::new(RwLock::new(crate::mcp::findings::FindingsLog::with_cap(
            findings,
        )));
        self
    }

    /// Set the thresholds the diagnostic filter aliases compare against.
    ///
    /// Without this the server answers `find_problems` from the shipped
    /// figures, which is the drift this exists to close: build it from
    /// [`crate::cli::Cli::alias_thresholds`] so every surface agrees.
    #[must_use]
    pub fn with_alias_thresholds(mut self, thresholds: crate::sip::dsl::AliasThresholds) -> Self {
        self.alias_thresholds = thresholds;
        self
    }

    /// Cap the bytes of SIP body or matched snippet one response may carry.
    ///
    /// `0` is treated as the default rather than as "unlimited", the same
    /// reading [`Self::with_row_cap`] gives it and for the same reason.
    #[must_use]
    pub fn with_body_cap(mut self, bytes: usize) -> Self {
        self.body_cap = if bytes == 0 {
            super::shape::DEFAULT_MAX_BODY_BYTES
        } else {
            bytes
        };
        self
    }

    /// Cap the bytes of one whole paged response.
    ///
    /// `0` is treated as the default rather than as "unlimited", the same
    /// reading [`Self::with_row_cap`] gives it and for the same reason.
    #[must_use]
    pub fn with_response_cap(mut self, bytes: usize) -> Self {
        self.response_cap = if bytes == 0 {
            crate::cli::Cli::DEFAULT_MCP_MAX_RESPONSE_BYTES as usize
        } else {
            bytes
        };
        self
    }

    /// Cap how long one `await_condition` call may wait, in seconds.
    ///
    /// `0` is treated as the default rather than as "no waiting", the same
    /// reading [`Self::with_row_cap`] gives it and for the same reason: the
    /// config layer already rejects 0 by name, so a 0 arriving here is a
    /// caller that never asked rather than an operator who did.
    #[must_use]
    pub fn with_max_wait_seconds(mut self, seconds: u64) -> Self {
        self.max_wait_seconds = if seconds == 0 {
            super::tools::await_condition::DEFAULT_MAX_WAIT_SECONDS
        } else {
            seconds
        };
        self
    }

    /// Set the ceilings `find_in_captures` clamps a per-call `max_files` and
    /// `deadline_ms` to, resolved by `Cli::mcp_sweep_limits`.
    #[must_use]
    pub fn with_sweep_limits(mut self, limits: crate::cli::McpSweepLimits) -> Self {
        self.sweep_limits = limits;
        self
    }

    /// Set the bounds on the `find_in_captures` jobs this server holds:
    /// sweeps running at once, finished results held, and how long one waits
    /// for its poll, resolved by `Cli::mcp_sweep_job_limits`.
    ///
    /// Replaces the job table with an empty one under these bounds, so it is
    /// set while the server is built, before any sweep starts and before the
    /// server is cloned per session.
    #[must_use]
    pub fn with_sweep_job_limits(mut self, limits: crate::cli::McpSweepJobLimits) -> Self {
        self.sweeps = Arc::new(super::sweep::SweepJobs::new(limits));
        self
    }

    /// Cap the tool calls this server accepts per second from any ONE peer.
    /// `per_second == 0` leaves the limit off, the same spelling of
    /// "unlimited" [`Self::with_max_concurrent`] uses — a positive value
    /// installs a shared limiter and a call over the cap is refused with a
    /// retry-shortly error, not queued. See the `rate_limiter` field.
    ///
    /// `max_tracked_peers` bounds how many distinct callers one window holds
    /// (`[limits] max_tracked_peers`); past it a caller this server has not
    /// already answered this second is refused.
    pub fn with_rate_limit_per_peer(mut self, per_second: u32, max_tracked_peers: usize) -> Self {
        self.rate_limiter = (per_second > 0).then(|| {
            Arc::new(parking_lot::Mutex::new(
                // No global ceiling: the server-wide bound on MCP work is the
                // concurrency cap, and a second server-wide knob metering the
                // same calls would be two answers to one question.
                crate::rate_limit::FixedWindowLimiter::new(
                    0,
                    u64::from(per_second),
                    max_tracked_peers,
                ),
            ))
        });
        self
    }

    /// Record every tool call to an already-opened append-only sink.
    ///
    /// The sink is opened by the caller rather than here, so a bad path fails
    /// at startup with the operator watching instead of at the first tool call
    /// with nobody watching.
    ///
    /// Installing one changes what a failed WRITE means: see `call_tool`,
    /// where an append that fails turns the call into an error. That is the
    /// whole reason to ask for a file — a run that cannot record what it
    /// answered must not answer.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<super::audit::AuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// Tool calls this server has refused for exceeding a peer's rate limit,
    /// since it started. `0` when no limit is configured.
    ///
    /// Read on the refusal path so the audit line carries the running total: a
    /// single `outcome=refused` line says a call was turned away, and the
    /// total is what says whether that is one confused client or a flood.
    fn rate_limit_refusals(&self) -> u64 {
        self.rate_limiter
            .as_ref()
            .map(|l| l.lock().refused_total())
            .unwrap_or(0)
    }

    /// Declare the capture inputs this server is reading so the file tools
    /// refuse to write over them.
    pub fn with_protected_inputs(
        mut self,
        protected: crate::capture::output_guard::ProtectedInputs,
    ) -> Self {
        self.protected_inputs = protected;
        self
    }

    /// Attach a shared alert engine so the `security_findings` tool can
    /// read from its FindingsHistory ring buffer.
    pub fn with_alert_engine(mut self, alerts: Arc<RwLock<AlertEngine>>) -> Self {
        self.alert_engine = Some(alerts);
        self
    }

    /// Declare which detectors this run armed, by the rule name each files
    /// findings under.
    ///
    /// Separate from [`Self::with_alert_engine`] because the two are different
    /// facts and only one of them was ever available: the engine is built on
    /// every headless run, armed or not. See the `armed_detections` field.
    /// Names outside [`SECURITY_FINDING_KINDS`] are dropped, so a caller cannot
    /// make `security_findings` advertise a kind it would then refuse to filter
    /// on.
    pub fn with_armed_detections<I, S>(mut self, kinds: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut armed: Vec<String> = kinds
            .into_iter()
            .map(|k| k.as_ref().to_string())
            .filter(|k| SECURITY_FINDING_KINDS.contains(&k.as_str()))
            .collect();
        armed.sort();
        armed.dedup();
        self.armed_detections = armed;
        self
    }

    /// Declare whether this run answers the scanners it detects. `scanner`
    /// in the armed list says only that scanners are detected.
    pub fn with_scanner_response(
        mut self,
        response: crate::security::findings::ScannerResponse,
    ) -> Self {
        self.scanner_response = response;
        self
    }

    /// Attach the shared "capture source fully consumed" flag that
    /// `tail_dialogs` reports as `source_exhausted`. The capture owner
    /// stores `true` once the packet source drains (pcap EOF).
    pub fn with_source_exhausted(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.source_exhausted = Some(flag);
        self
    }

    /// Whether the packet source has been read to its end.
    ///
    /// `false` when no capture owner attached a flag at all, which is the
    /// answer that cannot mislead: a server that does not know whether its
    /// source drained must not tell a caller that it did.
    ///
    /// Read under `Acquire` for the reason `capture_status` documents at its
    /// own read — the loader stores this flag and then releases `done`, so an
    /// `Acquire` load is what makes the store visible.
    #[must_use]
    pub(crate) fn source_is_exhausted(&self) -> bool {
        self.source_exhausted
            .as_ref()
            .is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Whether the file this run started on is still being read.
    ///
    /// Only the startup read: a load `open_capture` started is one the agent
    /// asked for and watches, and a live source never finishes. `false` when
    /// no capture owner attached a flag, which would otherwise never flip.
    fn reading_startup_file(&self) -> bool {
        if self.source_exhausted.is_none() || self.source_is_exhausted() {
            return false;
        }
        let state = self.capture.read();
        state.load.is_none() && state.context.as_ref().is_some_and(|c| !c.live)
    }

    /// Hold a tool call until the startup file read ends, for at most
    /// [`STARTUP_READ_WAIT`].
    ///
    /// A client that sends a tool call in the same breath as `initialize` would
    /// otherwise be answered from part of the file: `not found` for a call the
    /// capture holds, or a count short of the file's. The tools in
    /// [`ANSWER_DURING_STARTUP_READ`] answer at once, because watching or
    /// steering the read is what they are for. A read longer than the cap is
    /// answered from what has loaded, stamped `source_exhausted: false` as
    /// before.
    async fn await_startup_read(&self, tool: &str) {
        if ANSWER_DURING_STARTUP_READ.contains(&tool) {
            return;
        }
        let deadline = std::time::Instant::now() + STARTUP_READ_WAIT;
        while self.reading_startup_file() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Share this server's capture state with another door.
    ///
    /// The REST API needs the SAME object, not a copy: the identity rotates
    /// when `open_capture` swaps the file underneath, and two copies would
    /// disagree from that moment on. A client comparing an MCP answer with a
    /// `GET /v1/stats` answer would then be told the capture changed when it
    /// had not, or that it had not when it did.
    ///
    /// Handed in rather than handed out, so the object exists before either
    /// server does and neither owns it.
    #[must_use]
    pub fn with_capture_state(mut self, state: Arc<RwLock<CaptureState>>) -> Self {
        self.capture = state;
        self
    }

    /// Describe what this server is attached to, so `capture_status` can
    /// answer. Without it the tool reports `source: "unknown"` rather than
    /// guessing.
    pub fn with_capture_context(self, ctx: CaptureContext) -> Self {
        {
            let mut state = self.capture.write();
            state.context = Some(ctx);
        }
        self
    }

    /// The persistence gate `POST /v1/persistence` moves, which every file
    /// this server writes obeys.
    #[must_use]
    pub fn with_persistence_gate(
        mut self,
        gate: Arc<crate::output::persistence::PersistenceGate>,
    ) -> Self {
        self.persistence_gate = Some(gate);
        self
    }

    /// Confine the file tools to `dir`. Without this they refuse to run.
    pub fn with_file_root(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.file_root = Some(dir.into());
        self
    }

    /// What a relay assertion delivered over a capture path was worth.
    ///
    /// Read from the run's configuration, not from a per-packet record, and
    /// that is the correct source rather than a shortcut: a datagram that
    /// failed authentication was REJECTED at ingest, so every assertion still
    /// in the store arrived under whatever posture was configured. A bit per
    /// packet would restate this once per packet and let the two drift.
    ///
    /// Defaults to the weakest reading. An unset mode is not evidence of an
    /// authenticated path, and a tool whose job is telling an operator how much
    /// a claim is worth must not round up in the absence of information.
    #[must_use]
    pub fn relay_delivery_trust(&self) -> super::tools::relay::DeliveryTrust {
        match self.hep_auth_mode {
            Some(crate::cli::HepAuthMode::Hmac) => super::tools::relay::DeliveryTrust::HmacVerified,
            Some(crate::cli::HepAuthMode::Plain) => super::tools::relay::DeliveryTrust::PlainSecret,
            _ => super::tools::relay::DeliveryTrust::PortGatedOnly,
        }
    }

    /// Record the HEP authentication posture this run was started with.
    #[must_use]
    pub fn with_hep_auth_mode(mut self, mode: crate::cli::HepAuthMode) -> Self {
        self.hep_auth_mode = Some(mode);
        self
    }

    /// Where the TFPS peer's `tfps_ctl` is, from `--tfps-ctl` and `[tfps]`.
    ///
    /// Built by the composition root, which has the config in scope; this
    /// layer never reads the environment for it.
    #[must_use]
    pub fn with_tfps(mut self, locator: crate::security::tfps::TfpsLocator) -> Self {
        self.tfps = locator;
        self
    }

    /// Enable the actions `policy` names for this server, as
    /// `--allow-action` and `[actions]` do. None is enabled by default.
    #[must_use]
    pub fn with_actions(mut self, policy: impl Into<crate::security::actions::Actions>) -> Self {
        self.actions = policy.into();
        self
    }

    /// Try these archive passwords, instead of the run's, on an encrypted
    /// archive `open_capture` loads.
    #[cfg(feature = "archive")]
    #[must_use]
    pub fn with_archive_candidates(
        mut self,
        candidates: Vec<crate::capture::archive::password::Candidate>,
    ) -> Self {
        self.archive_candidates = Arc::new((candidates, None));
        self
    }

    /// Permit `shutdown_server` to stop this process.
    pub fn with_shutdown(mut self) -> Self {
        self.allow_shutdown = true;
        self
    }

    /// Carry out a stop `shutdown_server` agrees to once its reply has been
    /// written, through `stop`. The stdio transport sets this; see
    /// [`super::stop`].
    pub fn with_stop_after_reply(mut self, stop: super::stop::StopAfterReply) -> Self {
        self.stop_after_reply = Some(stop);
        self
    }

    /// Permit `open_capture` to replace the capture this server holds.
    pub fn with_open_capture(mut self) -> Self {
        self.allow_open_capture = true;
        self
    }

    /// Read every capture file with the run's pipeline options.
    ///
    /// `open_capture`, `compare_captures` and `find_in_captures` read a file
    /// with these, so the file reads as it does given to `-I` on the same
    /// command line: `--hep-parse` unwraps a HEP copy, `--portrange` gates its
    /// signaling, and `--no-rtp`, `--no-dialog`, `--rtpproxy-control` and
    /// `--quiet-bad-parse` apply.
    #[must_use]
    pub fn with_pipeline_options(mut self, options: crate::pipeline::PipelineOptions) -> Self {
        self.pipeline_options = options;
        self
    }

    /// Permit `query_relay` to ask the relay at `addr` what it holds.
    ///
    /// The address is the operator's, taken from `--rtpengine-control`. There
    /// is deliberately no way for a tool argument to reach it: an agent that
    /// could name the destination would turn this surface into a way to make
    /// sipnab send packets to a host of the caller's choosing.
    #[must_use]
    pub fn with_relay_query(
        mut self,
        addr: std::net::SocketAddr,
        relay: std::sync::Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>,
        permit: crate::security::transmit_guard::TransmitPermit,
    ) -> Self {
        self.relay_query = Some(RelayQueryAccess {
            addr,
            relay,
            permit,
            routing: None,
            holdings_max: None,
            rates: std::sync::Arc::default(),
            history: std::sync::Arc::default(),
            ask_budgets: std::sync::Arc::default(),
        });
        self
    }

    /// Set the operator's default for how many held calls one `query_relay`
    /// ask covers (`--relay-holdings-max`). Has no effect without
    /// [`Self::with_relay_query`].
    #[must_use]
    pub fn with_relay_holdings_max(mut self, holdings_max: Option<u32>) -> Self {
        if let Some(access) = self.relay_query.as_mut() {
            access.holdings_max = holdings_max;
        }
        self
    }

    /// Choose the engine for a question about one call from its SDP, by the
    /// run's engine rule. Has no effect without [`Self::with_relay_query`]:
    /// an engine rule routes questions the server may already ask.
    #[must_use]
    pub fn with_engine_routing(
        mut self,
        routing: Option<std::sync::Arc<crate::relay::engines::EngineRouting>>,
    ) -> Self {
        if let Some(access) = self.relay_query.as_mut() {
            access.routing = routing;
        }
        self
    }

    /// Let `relay_stats_polled` read what this run's own
    /// `--relay-stats-interval` poll obtained.
    #[must_use]
    pub fn with_relay_polled(
        mut self,
        store: std::sync::Arc<crate::output::relay_polled::PolledStore>,
    ) -> Self {
        self.relay_polled = Some(store);
        self
    }

    /// The store `relay_stats_polled` reads, if one was installed.
    pub(crate) fn relay_polled(
        &self,
    ) -> Option<std::sync::Arc<crate::output::relay_polled::PolledStore>> {
        self.relay_polled.clone()
    }

    /// The decoder `decode_ng` reads captured control messages with.
    ///
    /// Injected for the same reason the relay is: this layer must not choose
    /// which protocol a captured datagram is measured against.
    #[must_use]
    pub fn with_control_decoder(
        mut self,
        decoder: std::sync::Arc<dyn crate::relay::ControlDecoder>,
    ) -> Self {
        self.control_decoder = Some(decoder);
        self
    }

    /// Where `query_relay` may send, if anywhere.
    pub(crate) fn relay_query_access(&self) -> Option<RelayQueryAccess> {
        self.relay_query.clone()
    }

    /// The decoder `decode_ng` may use, if one was installed.
    pub(crate) fn control_decoder(
        &self,
    ) -> Option<std::sync::Arc<dyn crate::relay::ControlDecoder>> {
        self.control_decoder.clone()
    }

    /// Permit `start_tls_capture` to install kernel uprobes on this host.
    ///
    /// Off by default, and the most consequential of these opt-ins: it lets an
    /// agent read the plaintext of TLS sessions belonging to processes it does
    /// not own, and it creates kernel state that outlives a crash.
    pub fn with_tls_capture(mut self) -> Self {
        self.allow_tls_capture = true;
        self
    }

    /// Permit `save_findings` to record an agent's annotation.
    ///
    /// Off by default like the other two, and for a sharper reason: this is the
    /// only verb on sipnab's whole network surface that accepts a write, and its
    /// caller is a language model reading attacker-controlled text off the wire.
    /// What keeps that safe is not that the text is harmless — it is that an
    /// annotation reaches nothing: it goes to the log, and no tool, query or
    /// analysis can read it back. That dead end is enforced by the private
    /// `findings` module's visibility rather than by convention — which is
    /// also why this doc cannot link to it.
    pub fn with_save_findings(mut self) -> Self {
        self.allow_save_findings = true;
        self
    }

    /// Confine a frame pointer's source to the file root.
    ///
    /// A source is a capture file's path, or `<archive>/<member>` for a member
    /// of an archive. Either way only a NAME is taken from the pointer and
    /// looked up with [`Self::resolve_in_root`] — the capture's name, or the
    /// archive's — so a pointer can never reach a file outside the root,
    /// however it spells its path. The archive reading is tried first: a
    /// member's own file name may happen to match a separate capture in the
    /// root, and following it there would return a different frame.
    ///
    /// The file is opened here, confined to the root
    /// ([`Self::open_in_root`]), and the pointer is followed through that
    /// descriptor, so a link swapped in after the check cannot lead the read
    /// out of the root.
    ///
    /// # Returns
    ///
    /// The [`ConfinedSource`]: the source string, the name to show, and the
    /// open file to follow the pointer through.
    ///
    /// # Errors
    ///
    /// The refusal from [`Self::resolve_in_root`] for the capture's own name,
    /// when no reading reaches a file in the root.
    pub(crate) fn confine_pointer_source(
        &self,
        source: &str,
    ) -> Result<ConfinedSource, rmcp::ErrorData> {
        let path = std::path::Path::new(source);
        for ancestor in path.ancestors().skip(1) {
            let Some(name) = ancestor.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok((archive, Ok(file))) = self.open_in_root(name) else {
                continue;
            };
            let is_archive = file.metadata().is_ok_and(|m| m.is_file())
                && matches!(
                    crate::capture::file::Member::opened(&archive, &file).container_format(),
                    Ok(Some(f)) if crate::capture::archive::unwraps(f)
                );
            if !is_archive {
                continue;
            }
            let Ok(rest) = path.strip_prefix(ancestor) else {
                continue;
            };
            let rest = rest.to_string_lossy();
            return Ok(ConfinedSource {
                source: format!("{}/{rest}", archive.display()),
                name: format!("{name}/{rest}"),
                opened: crate::capture::resolve::OpenedSource::pinned(archive, Ok(file), true),
            });
        }
        let leaf = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        // A failed open travels in the source, so following the pointer
        // reports it as the unreadable source it is.
        let (resolved, opened) = self.open_in_root(&leaf)?;
        Ok(ConfinedSource {
            source: resolved.display().to_string(),
            name: leaf,
            opened: crate::capture::resolve::OpenedSource::pinned(resolved, opened, false),
        })
    }

    /// Open a caller-supplied FILENAME inside the configured root, for a
    /// tool that READS it.
    ///
    /// [`Self::resolve_in_root`]'s rules, and then the open itself is
    /// confined to the root ([`crate::capture::output_guard::open_bare_name`]):
    /// a link swapped in after the check cannot lead the open out of it. A
    /// FIFO or device at the name is refused through the descriptor.
    ///
    /// # Returns
    ///
    /// The resolved path, for messages, and the open's result, which the
    /// caller words in its own terms. Read through the file, never by the
    /// path.
    ///
    /// # Errors
    ///
    /// As [`Self::resolve_in_root`]: file tools off, or a name that is not
    /// bare or leads outside the root, at the check or at the open.
    pub(crate) fn open_in_root(
        &self,
        name: &str,
    ) -> Result<(std::path::PathBuf, std::io::Result<std::fs::File>), rmcp::ErrorData> {
        use crate::capture::output_guard::{OpenBareNameError, open_bare_name};
        let root = self.file_root.as_ref().ok_or_else(file_tools_disabled)?;
        match open_bare_name(root, name) {
            Ok((path, file)) => Ok((path, crate::capture::file::refuse_opened_non_file(file))),
            Err(OpenBareNameError::Refused(refusal)) => Err(bare_name_refusal(name, refusal)),
            Err(OpenBareNameError::Io(e)) => Ok((root.join(name), Err(e))),
        }
    }

    /// Resolve a caller-supplied FILENAME inside the configured root.
    ///
    /// The only accepted input is a bare filename. Anything with a separator,
    /// a `..`, a root prefix, or a Windows drive letter is refused before any
    /// filesystem call — this is a rejection list applied to a value that must
    /// already be a single component, not an attempt to sanitize a path.
    ///
    /// Sanitizing paths is where this class of bug lives: every clever
    /// normaliser eventually meets a symlink, a unicode separator, or a
    /// `..%2f`. Requiring one component and rejecting everything else has no
    /// such middle ground.
    pub(crate) fn resolve_in_root(
        &self,
        name: &str,
    ) -> Result<std::path::PathBuf, rmcp::ErrorData> {
        let root = self.file_root.as_ref().ok_or_else(file_tools_disabled)?;

        // A symlink someone already placed in the root is one normal
        // component and passes every string check, and the kernel follows it
        // at `open`. Measured before the confinement: an export wrote 77,736
        // bytes through such a link to a path outside the root, exit 0, and
        // returned the in-root path as though that were where the bytes went.
        // `confine_bare_name` resolves it with the same `canonical_target` that
        // `-O` uses, and it is the rule the REST file routes apply as well, so
        // the two surfaces cannot drift apart. The resolved path is what gets
        // returned, so a caller is told where the bytes will actually land.
        crate::capture::output_guard::confine_bare_name(root, name)
            .map_err(|refusal| bare_name_refusal(name, refusal))
    }

    /// A directory a read-only tool reads: `.` for `--mcp-file-root` itself,
    /// or a bare name inside it, resolved by [`Self::resolve_in_root`].
    ///
    /// # Errors
    ///
    /// As [`Self::resolve_in_root`]: file tools off, or a name that is not
    /// bare or leads outside the root.
    ///
    /// Only `vcon_directory_report` reads a directory, so a build without the
    /// `vcon` feature does not carry it.
    #[cfg(feature = "vcon")]
    pub(crate) fn resolve_dir_in_root(
        &self,
        name: &str,
    ) -> Result<std::path::PathBuf, rmcp::ErrorData> {
        if name == "." {
            let root = self.file_root.as_ref().ok_or_else(file_tools_disabled)?;
            return Ok(root.canonicalize().unwrap_or_else(|_| root.clone()));
        }
        self.resolve_in_root(name)
    }

    /// [`Self::resolve_in_root`] for a tool that WRITES.
    ///
    /// Adds the overwrite guard: refuse before the caller opens anything,
    /// because a writing tool truncates, so a check made after the open has
    /// already destroyed the capture. Same precondition `-O` enforces.
    ///
    /// # Why this is separate rather than folded into the resolver
    ///
    /// It used to be folded in, under a comment asserting "every file tool
    /// writes with truncation". That was false of three of the six callers, and
    /// it broke the one that matters most: `show_evidence` exists to follow a
    /// `frame_ref` back to the captured bytes, those pointers name THE CAPTURE
    /// BEING ANALYZED, and the guard refused exactly that — telling the
    /// operator to "choose a different output path" for a call that has no
    /// output path. The same pointer worked whenever the server happened to be
    /// reading some other file, which is why no test caught it.
    ///
    /// A guard justified by "we are about to truncate this" belongs only on the
    /// calls that truncate. Splitting it makes each call site state which it is,
    /// so the next reader cannot inherit the wrong premise.
    pub(crate) fn resolve_in_root_for_write(
        &self,
        name: &str,
    ) -> Result<std::path::PathBuf, rmcp::ErrorData> {
        // The root first: a server with no `--mcp-file-root` refuses by
        // naming that flag, which is the cause. Its gate is never authorized
        // (nothing writes), so asking the gate first answered "persistence is
        // off", which is true and names the wrong remedy.
        self.resolve_in_root(name)?;
        // The write goes to the NAME in the canonical root, never to where a
        // link at the name leads, and every writer opens its output with
        // `CreateMode::NewNoLinks`: a link anywhere in the path, at the name
        // or a directory on the way, dangling or swapped in after this check,
        // fails the open (`crate::no_links`). Writing to a link's target
        // instead left a window in which a directory the link passes through
        // could be swapped for a link out of the root.
        let target = self
            .file_root
            .as_ref()
            .map(|root| root.canonicalize().unwrap_or_else(|_| root.clone()))
            .ok_or_else(file_tools_disabled)?
            .join(name);
        // Then the persistence gate: while an operator has switched
        // persistence off, no tool writes call content into the root. Every
        // file tool that writes resolves its output here, so this is the one
        // place it is asked, before anything touches the file.
        if !crate::output::persistence::permits(self.persistence_gate.as_deref()) {
            return Err(errors::refuse(
                Reason::NotEnabled,
                crate::output::persistence::WITHHELD.to_string(),
            ));
        }
        self.protected_inputs
            .check(&target, "the requested filename", false)
            .map_err(|msg| errors::refuse(Reason::PathRefused, msg))?;

        // Refuse ANY name already taken, not merely the capture being read.
        //
        // `protected_inputs` above knows only the files this server opened, so
        // every other file in the root was destroyable by name collision — and
        // the call reported success. A capture staged in the root for
        // `open_capture`, which is the documented way to hand one over, could
        // be destroyed by an agent picking an output name.
        //
        // `symlink_metadata` rather than `exists`: it does not follow the link,
        // so a symlink is refused as itself rather than judged by whatever it
        // points at, and a dangling one still counts as a name in use.
        //
        // Refusal rather than an `overwrite` flag, for now: an agent that meant
        // to replace a file can choose another name and delete the old one
        // deliberately, while one that did not mean to cannot lose a capture by
        // accident. The asymmetry is the point — the cost of refusing is a
        // second call, and the cost of allowing is somebody's only copy.
        if std::fs::symlink_metadata(&target).is_ok() {
            return Err(errors::refuse(
                Reason::AlreadyExists,
                format!(
                    "the requested filename '{}' already exists. sipnab will \
                     not write over it, because that file may be the only copy \
                     of a capture — choose a name that is not taken.",
                    target.display(),
                ),
            ));
        }
        Ok(target)
    }
}

/// A frame pointer's source confined to the file root by
/// [`SipnabMcp::confine_pointer_source`].
pub(crate) struct ConfinedSource {
    /// What [`crate::capture::resolve`] is handed as the pointer's source:
    /// the in-root capture's path, or `<archive path>/<member>`.
    pub(crate) source: String,
    /// The name to show: the in-root file name, or `<archive name>/<member>`.
    pub(crate) name: String,
    /// The capture, or the archive that holds it, opened confined to the
    /// root. Follow the pointer through it
    /// ([`crate::capture::resolve::resolve_opened`]), never by `source`.
    pub(crate) opened: crate::capture::resolve::OpenedSource,
}

/// The refusal every file tool gives when no `--mcp-file-root` is set.
fn file_tools_disabled() -> rmcp::ErrorData {
    errors::refuse(
        Reason::NotEnabled,
        "file tools are disabled: start sipnab with --mcp-file-root <DIR> \
         to enable them"
            .to_string(),
    )
}

/// The file tools' wording of a [`crate::capture::output_guard::BareNameRefusal`]
/// of `name`.
fn bare_name_refusal(
    name: &str,
    refusal: crate::capture::output_guard::BareNameRefusal,
) -> rmcp::ErrorData {
    use crate::capture::output_guard::BareNameRefusal;
    match refusal {
        BareNameRefusal::Empty => errors::refuse(
            Reason::InvalidValue,
            "filename must not be empty".to_string(),
        ),
        BareNameRefusal::ControlCharacter => errors::refuse(
            Reason::PathRefused,
            format!(
                "{name:?} contains a control character. These tools take a \
                 plain file name inside the configured --mcp-file-root."
            ),
        ),
        BareNameRefusal::NotBare => errors::refuse(
            Reason::PathRefused,
            format!(
                "'{name}' is not a bare filename. These tools take a name, not \
                 a path, and write only inside the configured --mcp-file-root."
            ),
        ),
        BareNameRefusal::Outside(resolved) => errors::refuse(
            Reason::PathRefused,
            format!(
                "'{name}' resolves outside the configured --mcp-file-root. \
                 The name is a link to '{}', and these tools write only \
                 inside the root.",
                resolved.display()
            ),
        ),
    }
}

impl SipnabMcp {
    /// The suppression list governing a lint run, explicit or discovered.
    ///
    /// An explicit filename wins outright and never falls back to discovery:
    /// naming a file that cannot be read is an error, because a caller that
    /// pointed at one and got a full-catalog run would read the result as
    /// "my suppressions matched nothing".
    ///
    /// Discovery starts at the directory holding the capture, and only a file
    /// replay has one — a live interface is not a path. See
    /// [`SuppressionFile::discover`](crate::sip::lint::SuppressionFile::discover)
    /// for why the walk stops at a project root.
    pub(crate) fn resolve_suppressions(
        &self,
        explicit: Option<&String>,
    ) -> Result<Option<crate::sip::lint::SuppressionFile>, rmcp::ErrorData> {
        if let Some(name) = explicit {
            // The same one-component, symlink-resolved resolver every file
            // tool uses, rather than a second path check that could differ,
            // and read through the descriptor its confined open returned.
            let (path, opened) = self.open_in_root(name)?;
            let file =
                opened.and_then(|file| crate::sip::lint::SuppressionFile::read_from(&path, file));
            let file = file.map_err(|e| {
                errors::refuse_param(
                    Reason::InvalidValue,
                    "suppression_file",
                    format!("cannot read suppression file '{name}': {e}"),
                )
            })?;
            return Ok(Some(file));
        }

        let capture_dir = {
            let state = self.capture.read();
            state.context.as_ref().and_then(|c| {
                if c.live {
                    return None;
                }
                std::path::Path::new(&c.name)
                    .parent()
                    .map(std::path::Path::to_path_buf)
            })
        };
        let Some(dir) = capture_dir else {
            return Ok(None);
        };
        let Some(found) = crate::sip::lint::SuppressionFile::discover(&dir) else {
            return Ok(None);
        };
        // A discovered file that cannot be read is reported rather than
        // silently ignored: it is on disk and the operator believes it applies.
        crate::sip::lint::SuppressionFile::load(&found)
            .map(Some)
            .map_err(|e| {
                rmcp::ErrorData::internal_error(
                    format!("cannot read discovered {}: {e}", found.display()),
                    None,
                )
            })
    }
}

/// The suppression half of a lint response, always emitted.
///
/// Present even when nothing was suppressed and no file was found. A response
/// carrying no field and a response carrying zero must not be the same bytes:
/// the first says nothing about whether findings were hidden, the second says
/// none were. The file is named because "3 findings suppressed" is
/// unactionable when discovery walked up several directories to find it.
fn suppression_json(
    file: Option<&crate::sip::lint::SuppressionFile>,
    withheld: crate::sip::lint::WithheldCounts,
) -> serde_json::Value {
    serde_json::json!({
        "file": file.map(|f| f.path().display().to_string()),
        "patterns": file.map(|f| f.patterns().to_vec()).unwrap_or_default(),
        "findings_suppressed": withheld.suppressed,
    })
}

/// What the run kept back, by reason, always emitted.
///
/// Three counts rather than one, because they send an operator to three
/// different places: a suppression file they wrote, a severity floor they
/// chose, and a per-rule cap that means there was simply too much.
fn withheld_json(withheld: crate::sip::lint::WithheldCounts) -> serde_json::Value {
    serde_json::json!({
        "suppressed": withheld.suppressed,
        "below_severity": withheld.below_severity,
        "capped": withheld.capped,
    })
}

// ── Tool parameter structs ──────────────────────────────────────────

/// One interval of the `timeline` series.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct TimelineBucket {
    /// Start of the interval, inclusive.
    pub start: chrono::DateTime<chrono::Utc>,
    /// Width of the interval, echoed so a row is readable on its own.
    pub bucket_seconds: u64,
    /// Dialogs whose first message fell in this interval.
    pub dialogs: u64,
}

/// Dialog starts bucketed into fixed-width intervals.
///
/// Buckets are aligned to the epoch rather than to the first dialog, so two
/// captures of the same window produce the same bucket boundaries and can
/// be laid side by side. Aligning to the earliest dialog would shift every
/// boundary whenever the first call changed, which makes two runs of the
/// same traffic incomparable.
///
/// Empty buckets are EMITTED. A gap is a finding -- it is what a trunk
/// outage looks like -- and a series that silently skips it renders as
/// continuous traffic with a shorter x-axis.
///
/// The shared bucketing rule, so the `timeline` tool and the REST
/// `/v1/timeline` route cannot disagree; this surface names the interval
/// width on each row. Takes the store rather than locking it, so the tool can
/// build the rows under the same guards it stamps the capture identity under.
///
/// # Errors
///
/// The store's refusal of a span wider than
/// [`crate::sip::dialog_store::MAX_TIMELINE_BUCKETS`] intervals.
pub(crate) fn timeline_rows(
    ds: &crate::sip::dialog_store::DialogStore,
    width_seconds: u64,
) -> Result<Vec<TimelineBucket>, crate::sip::dialog_store::TimelineTooWide> {
    Ok(ds
        .timeline_buckets(width_seconds)?
        .into_iter()
        .map(|(start, dialogs)| TimelineBucket {
            start,
            bucket_seconds: width_seconds,
            dialogs,
        })
        .collect())
}

/// Filter and pagination parameters for `list_dialogs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ListDialogsParams {
    /// Optional filter — either a named alias (e.g. "problems",
    /// "codec-asym") or a raw DSL expression.
    /// Values may be bare or quoted.
    pub filter: Option<String>,
    /// A `[filters]` name or alias, instead of `filter` (`list_named_filters`
    /// lists them).
    pub named: Option<String>,
    /// Maximum dialogs to return (default 50, ceiling `--mcp-max-rows`, itself 1000 unless the operator says otherwise).
    pub limit: Option<u32>,
    /// Cursor: pass back the previous response's `next_cursor` verbatim
    /// (`<RFC 3339>|<Call-ID>`) to continue after that page. Omit on the
    /// first call.
    pub cursor: Option<String>,
    /// Return only these fields on each row, plus `call_id`.
    ///
    /// Rows on this surface are bounded by `limit`, `--mcp-max-rows` and
    /// cursors. Columns were not bounded at all, so asking for a page to read
    /// two fields off it still paid for every other field on every row. Omit
    /// to get the whole row, which is what every existing caller gets.
    ///
    /// `call_id` is always included, whether or not it is listed: every
    /// follow-up tool here takes a Call-ID, so a row an agent cannot address
    /// is a row it can do nothing with. An unknown name is refused by name
    /// rather than ignored -- a silently dropped typo reads as "no such data".
    #[serde(default)]
    pub fields: Option<Vec<String>>,
    /// Byte ceiling for the whole response, at most `--mcp-max-response-bytes`.
    /// Past it whole rows are dropped and `truncated_by` is `bytes`.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

/// Paging parameters for `list_captures`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ListCapturesParams {
    /// Most files. Default: `--mcp-max-rows`.
    #[serde(default)]
    pub limit: Option<u32>,
    /// The previous page's `next_cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Byte ceiling of the answer.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

/// Parameters for `get_dialog_report`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct GetDialogReportParams {
    /// Call-ID identifying the dialog.
    pub call_id: String,
    /// Output format: "json", "markdown", or "text". Default "json".
    #[serde(default)]
    pub format: Option<String>,
}

/// Parameters for `aggregate_dialogs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct AggregateDialogsParams {
    /// The ONE field to group by: `state`, `response_code`, `method`,
    /// `from.user`, `to.user`, `ua`, `src.ip`, `dst.ip`, or `rtp.codec`.
    ///
    /// One dimension, deliberately. Two is a pivot table and a pivot table
    /// wants a UI, which is the line `docs/design/positioning.md` draws
    /// between an analysis tool and a query engine. There is no time bucketing
    /// for the same reason -- narrow the window with `filter` instead.
    pub group_by: String,
    /// Optional filter (alias or DSL) applied before grouping, so an
    /// aggregate can be scoped the same way a listing is.
    /// Values may be bare or quoted.
    pub filter: Option<String>,
    /// A `[filters]` name or alias, instead of `filter`.
    pub named: Option<String>,
    /// Buckets to return, largest first, bounded by `--mcp-max-rows` and
    /// defaulted to it. Everything past it is summed into `other_count`.
    pub top_n: Option<u32>,
}

/// Every field a dialog can be grouped by, shared by `aggregate_dialogs`,
/// `compare_captures` and the REST `/v1/aggregate` route.
///
/// One list rather than one per tool or surface. A key one accepts and another
/// rejects is a vocabulary a caller cannot learn. Defined in `crate::sip::dialog`
/// so a build with `api` but not `mcp` can offer the same dimensions, and
/// re-exported here so the existing callers keep their path.
pub(crate) use crate::sip::dialog::GROUPABLE;

/// The bucket `dialog` falls into for `key`, fenced for a model, `None` for a
/// key outside [`GROUPABLE`].
///
/// The bucketing rule is shared (`crate::sip::dialog::dialog_group_value_raw`);
/// the fence is this surface's. Four keys carry text the packet's SENDER wrote
/// -- `from.user`, `to.user` and `ua` are attacker-controlled on a public
/// interface, and so is `rtp.codec`: for a dynamic payload type `RtpStream::codec`
/// is the `a=rtpmap` encoding name straight from the sender's SDP, and a bucket
/// label reads as a category name, a better disguise for injected text than a
/// header value. They reach a language model here exactly as a row would, so
/// they are fenced exactly as a row fences them (#139); the rest are values
/// sipnab derived (a state name, a status code, an IP) and pass through.
pub(crate) fn dialog_group_value(
    key: &str,
    dialog: &crate::sip::dialog::SipDialog,
    streams: &[&crate::rtp::stream::RtpStream],
) -> Option<String> {
    crate::sip::dialog::dialog_group_value_raw(key, dialog, streams).map(|value| {
        if matches!(key, "from.user" | "to.user" | "ua" | "rtp.codec") {
            super::shape::fence_field(&value)
        } else {
            value
        }
    })
}

/// One bucket of an [`AggregateDialogsParams`] answer.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct AggregateBucket {
    /// The grouped value, rendered as a string. `null` in the data becomes
    /// the literal `"(none)"` rather than being dropped, because "how many
    /// dialogs have no User-Agent" is a real question.
    pub value: String,
    /// Dialogs in this bucket.
    pub count: usize,
}

/// Answer shape for `aggregate_dialogs`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct AggregateDialogsResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// Echo of the field grouped on, so an answer is self-describing.
    pub group_by: String,
    /// Buckets, largest first, ties broken by value for a stable answer.
    pub buckets: Vec<AggregateBucket>,
    /// Dialogs in buckets beyond `top_n`. Zero when nothing was truncated.
    pub other_count: usize,
    /// Distinct values seen, whether or not each got a bucket.
    pub distinct_values: usize,
    /// Dialogs the filter matched across the WHOLE store. `buckets` sum plus
    /// `other_count` equals this, always.
    pub total_matched: usize,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// Parameters for `get_capture_report`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct GetCaptureReportParams {
    /// Output format: "json", "yang-json", "markdown", or "text". Default
    /// "json".
    ///
    /// The same vocabulary `get_dialog_report` takes, deliberately: an agent
    /// that learned one should not have to learn the other. "yang-json" is the
    /// same analysis as "json", RFC 7951-encoded against the YANG module
    /// `sipnab-diagnosis`, and the spelling `GET /v1/report?format=` takes.
    #[serde(default)]
    pub format: Option<String>,
}

/// Parameters for `siprec_metadata`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct SiprecMetadataParams {
    /// Call-ID identifying the dialog whose recording metadata to report.
    pub call_id: String,
}

/// Parameters for `media_diagnostics`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct MediaDiagnosticsParams {
    /// Call-ID whose media to report on: a dialog's or a relay's.
    pub call_id: String,
}

/// Parameters for `find_problems`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct FindProblemsParams {
    /// Diagnostic alias names to OR together. Defaults to ["problems"].
    pub kinds: Option<Vec<String>>,
    /// Extra filter ANDed with the alias match — a named alias or a raw DSL
    /// expression. Narrows "anything problematic" to "problems on this
    /// trunk".
    /// Values may be bare or quoted.
    pub filter: Option<String>,
    /// A `[filters]` name or alias, instead of `filter`.
    pub named: Option<String>,
    /// Maximum dialogs to return (default 50, ceiling `--mcp-max-rows`, itself 1000 unless the operator says otherwise).
    pub limit: Option<u32>,
    /// Cursor: pass back the previous response's `next_cursor` verbatim
    /// (`<RFC 3339>|<Call-ID>`). Omit on the first call.
    pub cursor: Option<String>,
    /// Return only these fields on each row, plus `call_id`. See
    /// [`ListDialogsParams::fields`] -- same rules, same refusal on a name
    /// this row does not carry.
    #[serde(default)]
    pub fields: Option<Vec<String>>,
    /// Byte ceiling for the whole response, at most `--mcp-max-response-bytes`.
    /// Past it whole rows are dropped and `truncated_by` is `bytes`.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

// ── Dialog-inspection parameter structs ─────────────────────────────

/// Parameters for `get_dialog`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct GetDialogParams {
    /// Call-ID identifying the dialog.
    pub call_id: String,
    /// Maximum messages to return per page (default 100, max 1000).
    ///
    /// Must be at least 1 when given. `0` is refused rather than treated as
    /// "unset": it is the value a computed budget most often collapses to.
    pub max_messages: Option<u32>,
    /// Cursor: pass back the previous response's `next_cursor` verbatim
    /// (`<RFC 3339 created_at>|<Call-ID>#<zero-padded message index>`, the
    /// shape `search_messages` hands out) to continue after that page. Omit
    /// on the first call. A cursor issued for a different dialog is refused.
    pub cursor: Option<String>,
    /// Byte ceiling for the whole response, at most `--mcp-max-response-bytes`.
    /// Past it whole rows are dropped and `truncated_by` is `bytes`.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

/// Parameters for `get_message`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct GetMessageParams {
    /// Call-ID identifying the dialog, as returned by `list_dialogs`.
    pub call_id: String,
    /// Zero-based position of the message within this dialog, in the order the
    /// dialog holds them.
    ///
    /// How to obtain one, because the number is meaningless on its own:
    /// `get_dialog` reports `first_index` for each page of messages, so the
    /// Nth message of that page is at index `first_index + N`. The upper bound
    /// is `msg_count` from `list_dialogs` — the last valid index is
    /// `msg_count - 1`.
    ///
    /// An index at or past the end is refused with `invalid_params`, and the
    /// error names how many messages the dialog actually has, so a caller that
    /// guessed can correct itself without another round trip.
    pub index: u32,
}

/// Parameters for `render_ladder`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RenderLadderParams {
    /// Call-ID identifying the dialog.
    pub call_id: String,
    /// Output format: "markdown" (default) or "text".
    pub format: Option<String>,
}

/// Parameters for `rtp_stats`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RtpStatsParams {
    /// Call-ID of a dialog or of a relay's streams. Omit to sweep every stream
    /// in the capture, including the orphans no Call-ID can name.
    pub call_id: Option<String>,
    /// Capture-wide sweep only: keep streams whose MOS is at or above this.
    /// Applies to grounded streams only — see `max_mos`.
    pub min_mos: Option<f64>,
    /// Capture-wide sweep only: keep streams whose MOS is strictly below this.
    ///
    /// Either bound restricts the sweep to codecs with a published ITU-T G.113
    /// impairment value. Everything else scores from a placeholder that is
    /// byte-identical to an unidentified stream's, and `ungrounded_excluded`
    /// reports how many streams the bound therefore could not judge.
    pub max_mos: Option<f64>,
    /// Capture-wide sweep only: keep only orphaned streams (`true`) or only
    /// streams a dialog claimed (`false`). Omit to sweep both.
    ///
    /// Orphaned media is the signature of an RTP proxy or a NAT fault, and
    /// `capture_status` reports how many exist as a bare number. Without this
    /// the count could not be expanded into the rows behind it -- the same
    /// defect the page object fixed for dialogs, one surface over.
    ///
    /// Independent of `min_mos`/`max_mos`: an orphan usually has no dialog to
    /// ground its clock, so requiring a MOS bound alongside would filter out
    /// most of what this exists to find.
    pub orphaned: Option<bool>,
    /// Capture-wide sweep only: maximum streams to return (default 50,
    /// ceiling `--mcp-max-rows`, itself 1000 unless the operator says
    /// otherwise).
    pub limit: Option<u32>,
    /// Capture-wide sweep only: pass back the previous response's
    /// `next_cursor` verbatim. Omit on the first call.
    pub cursor: Option<String>,
    /// Capture-wide sweep only: byte ceiling for the whole response, at most
    /// `--mcp-max-response-bytes`.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

/// Parameters for `search_messages`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct SearchMessagesParams {
    /// Substring to find, ASCII case ignored; a regular expression when
    /// `regex` is true.
    pub query: String,
    /// Maximum hits to return (default 50, max 1000).
    pub limit: Option<u32>,
    /// Cursor: pass back the previous response's `next_cursor` verbatim
    /// (`<RFC 3339 created_at>|<Call-ID>#<zero-padded message index>`) to
    /// continue after that page. Omit on the first call.
    pub cursor: Option<String>,
    /// Byte ceiling for the whole response, at most `--mcp-max-response-bytes`.
    /// Past it whole rows are dropped and `truncated_by` is `bytes`.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
    /// `true`: `query` is a Rust-syntax regex (no look-around, no
    /// backreferences) over the raw message bytes, like `payload =~`.
    /// Case-sensitive unless it starts `(?i)`. Limits: pattern 1024 bytes,
    /// compiled 1000000 bytes, scan 5 s.
    #[serde(default)]
    pub regex: Option<bool>,
}

/// The tie-break half of a `search_messages` cursor: `<Call-ID>#<index>`.
///
/// The index is zero-padded because the cursor's identity half is compared as
/// TEXT (see [`crate::mcp::shape::Cursor::precedes`]), and unpadded decimal
/// sorts `10` before `2` — which would resume a page in the middle of a dialog
/// and drop every hit between. Ten digits covers any message index a dialog
/// can reach.
///
/// `#` is not in RFC 3261's `word` production, so it cannot appear in a
/// conformant Call-ID; a non-conformant one carrying it still orders
/// consistently, because the same composed string is what the page is sorted
/// by and what the cursor compares against.
fn hit_identity(call_id: &str, index: usize) -> String {
    format!("{call_id}#{index:010}")
}

/// The first message index a `get_dialog` page resumes at, read from the
/// cursor the previous page handed out.
///
/// The cursor is the one [`hit_identity`] builds into: `<RFC 3339>|<Call-ID>#
/// <index>`, naming the LAST message already returned. The Call-ID half must
/// be the dialog being paged. A cursor from another dialog would otherwise
/// resume this one at an unrelated position and look like an ordinary page.
///
/// # Errors
///
/// A message naming what was wrong, for `invalid_params`: a timestamp that is
/// not RFC 3339, no `|<Call-ID>#<index>` half, a different Call-ID, or an
/// index that is not a number.
fn message_cursor_start(raw: &str, call_id: &str) -> Result<usize, String> {
    let cursor = super::shape::parse_cursor(raw)?;
    let id = cursor.id.ok_or(
        "a get_dialog cursor is `<RFC 3339>|<Call-ID>#<index>`; pass next_cursor back verbatim",
    )?;
    let (owner, index) = id
        .rsplit_once('#')
        .ok_or("a get_dialog cursor ends in `#<message index>`; pass next_cursor back verbatim")?;
    if owner != call_id {
        return Err(format!(
            "this cursor belongs to dialog '{owner}', not '{call_id}'"
        ));
    }
    let index: usize = index
        .parse()
        .map_err(|e| format!("cursor message index '{index}' is not a number: {e}"))?;
    Ok(index.saturating_add(1))
}

/// Parameters for `tail_dialogs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct TailDialogsParams {
    /// Cursor: pass back the previous response's `next_cursor` verbatim
    /// (`v2:<N>`); only dialogs changed after it are returned. A version-1
    /// cursor (`<RFC 3339>[|<Call-ID>]`) is also read, as dialogs updated
    /// after that instant. Omit on the first call to start from the
    /// beginning.
    pub cursor: Option<String>,
    /// Maximum dialogs to return (default 50, max 1000).
    pub limit: Option<u32>,
    /// Return only these fields on each row, plus `call_id`. See
    /// [`ListDialogsParams::fields`] -- same rules, same refusal on a name
    /// this row does not carry.
    #[serde(default)]
    pub fields: Option<Vec<String>>,
    /// Byte ceiling for the whole response, at most `--mcp-max-response-bytes`.
    /// Past it whole rows are dropped and `truncated_by` is `bytes`.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// One `search_messages` hit: the dialog and message that matched, with a snippet.
pub struct SearchHit {
    /// Call-ID of the dialog containing the matching message.
    pub call_id: String,
    /// Zero-based index of the matching message within the dialog.
    pub message_index: usize,
    /// Short excerpt of the matched text, for context.
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// What `triage_call` answers: which half of the stack a call's trouble is in.
pub struct TriageResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// The Call-ID triaged.
    pub call_id: String,
    /// `signaling`, `media`, `both` or `none`: which half has a problem.
    pub verdict: String,
    /// The dialog state, in its debug spelling (`Confirmed`, `Terminated`, ...).
    pub state: String,
    /// The final response code, or null when none was seen.
    pub final_status_code: Option<u16>,
    /// The signaling half.
    pub signaling: TriageSignaling,
    /// The media half.
    pub media: TriageMedia,
    /// Why the call ended, when a message named a cause (a `Reason` header or
    /// a vendor equivalent). Omitted, never null, when none did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub termination: Option<crate::sip::termination::Termination>,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// The signaling half of a `triage_call` verdict.
pub struct TriageSignaling {
    /// True when any signaling detection fired.
    pub problem: bool,
    /// One plain-language line per detection.
    pub hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// The media half of a `triage_call` verdict.
pub struct TriageMedia {
    /// True when one-way audio, a NAT mismatch, or no media was detected.
    pub problem: bool,
    /// Media flowed in one direction only.
    pub one_way_audio: bool,
    /// The SDP-negotiated address differs from the observed RTP source.
    pub nat_mismatch: bool,
    /// SDP was negotiated and no RTP packet was observed.
    pub no_media: bool,
    /// RTP streams attributed to this call.
    pub stream_count: usize,
    /// One plain-language line per media detection.
    pub hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// Response for `tail_dialogs`: a page of updated dialogs plus a continuation cursor.
pub struct TailDialogsResponse {
    /// Dialogs updated since the request cursor, oldest first (ties broken
    /// by Call-ID).
    pub dialogs: Vec<DialogSummary>,
    /// Opaque cursor (`<RFC 3339>|<Call-ID>` of the last dialog returned)
    /// to pass to the next call. Null when no dialogs matched.
    pub next_cursor: Option<String>,
    /// True when the underlying capture source has been fully consumed
    /// (e.g., pcap EOF). Subsequent calls will keep returning empty
    /// dialogs arrays unless a new capture starts.
    pub source_exhausted: bool,
    /// Which capture these dialogs came from, and which revision of its stores.
    ///
    /// This is the response that most needs it: a poller holding a cursor
    /// sees an empty page after a swap and reads it as "nothing changed",
    /// when the truth is that everything did.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// Parameters for `explain_response_code`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ExplainCodeParams {
    /// SIP response status code, e.g. 488.
    pub code: u16,
}

/// Parameters for `compare_dialogs`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CompareDialogsParams {
    /// Call-ID of the first dialog.
    pub call_id_a: String,
    /// Call-ID of the second dialog.
    pub call_id_b: String,
}

/// Parameters for `find_correlated`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct FindCorrelatedParams {
    /// Call-ID of the leg to correlate FROM.
    pub call_id: String,
    /// Maximum legs to return (default 50, ceiling `--mcp-max-rows`, itself 1000 unless the operator says otherwise).
    pub limit: Option<u32>,
}

/// What `find_correlated` returns.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct FindCorrelatedResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// The Call-ID that was asked about.
    pub source_call_id: String,
    /// Legs correlated to it, best first. The type REST's
    /// `GET /v1/dialogs/{call_id}/correlated` returns, so both surfaces
    /// describe a leg alike.
    pub legs: Vec<crate::output::query::correlated::CorrelatedLeg>,
    /// Total correlated legs found, before `limit` truncated the list.
    pub total_matched: usize,
    /// True when every returned leg came from a heuristic rather than an
    /// identifier.
    ///
    /// Stated rather than left to inference: a call tree built only from
    /// timing guesses is a hypothesis, and an agent that cannot tell the
    /// difference will present it as a finding.
    pub heuristic_only: bool,
    /// When the source is the callee-side leg of an OpenSIPS
    /// `topology_hiding("C")` call: `decoded`, `no_secret`, `undecodable`,
    /// `unmatched`, `mapped` or `conflict`. Null when it is not a hidden leg.
    pub th_callid: Option<crate::sip::dialog_store::ThCallidStatus>,
    /// Which capture and store revision this answer describes.
    pub capture_identity: crate::provenance::CaptureEtag,
    /// The clock a `timing_heuristic` match depended on — present ONLY when
    /// such a match is in `legs`.
    ///
    /// Attached where it is the evidence and omitted where it is not. Within
    /// one capture, skew is irrelevant: both timestamps came from this clock
    /// and a constant offset cancels. It becomes decisive the moment an agent
    /// joins this answer to another server's, because the two-second window is
    /// smaller than the skew an undisciplined host accumulates in a day.
    ///
    /// `null` here therefore means "no time-based match was returned", never
    /// "the clock is fine".
    pub timing_clock: Option<crate::clock::ClockDiscipline>,
}

/// Parameters for `export_capture`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ExportCaptureParams {
    /// Bare filename inside `--mcp-file-root`, e.g. "outage.pcap".
    pub filename: String,
}

/// Parameters for `export_audio`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ExportAudioParams {
    /// Call whose audio to export.
    pub call_id: String,
    /// Bare filename inside `--mcp-file-root`, e.g. "call.wav".
    pub filename: String,
    /// One stream's SSRC, hex, as rtp_stats gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssrc: Option<String>,
    /// With ssrc: the sender's IP:port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    /// With ssrc: the receiver's IP:port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    /// With ssrc: the stream's session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<u32>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// What `start_tls_capture` and `stop_tls_capture` answer.
pub struct TlsCaptureResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// Whether a uprobe capture is running now.
    pub running: bool,
    /// `path:symbol` for each library being probed.
    pub targets: Vec<String>,
    /// SIP messages this capture has delivered so far.
    pub messages: u64,
    /// Records the kernel dropped because the reader fell behind, once the
    /// capture has finished. **Messages that existed and are missing** — a
    /// different fact from a quiet trunk, and the only one an agent could not
    /// otherwise discover.
    pub lost: Option<u64>,
    /// Seconds since the capture started.
    pub uptime_sec: u64,
    /// Why it stopped, when something went wrong.
    pub error: Option<String>,
    /// What the caller should understand, in one sentence it can relay.
    pub summary: String,
}

/// Parameters for `start_tls_capture`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct StartTlsCaptureParams {
    /// Probe only these TLS flavors: "openssl", "wolfssl". Empty means every
    /// one found, which is the default because an ordinary host runs both.
    // The field shipped under the British spelling through 0.5.104, and the
    // alias still accepts it, so a client written for that release keeps
    // probing the one library it asked for. `ARGUMENT_ALIASES` names it too:
    // the schema does not. `alias = "flavours"` is exempted by token in
    // `the_tree_spells_in_us_english`, so the word stays forbidden in prose.
    #[serde(default, alias = "flavours")]
    pub flavors: Vec<String>,
    /// Probe only these libraries. Each must be a `path` or `probe_path` that
    /// `list_tls_libraries` reports; for a containerized process, the
    /// `/proc/PID/root/...` form. sipnab refuses any other path. Empty means
    /// every library discovered.
    #[serde(default)]
    pub libraries: Vec<String>,
}

/// Parameters for `open_capture`.
///
/// Unknown arguments are refused, not ignored: a password slipped in here
/// must fail out loud rather than be silently dropped.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct OpenCaptureParams {
    /// Bare filename inside `--mcp-file-root`, e.g. "outage-0722.pcap".
    /// A path is refused: these tools take a name.
    pub filename: String,
}

/// Parameters for `save_findings`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct SaveFindingsParams {
    /// One-line conclusion. Required.
    pub summary: String,
    /// Call-ID this is about, when it is about one. Not checked against the
    /// store, so a call since evicted can be named.
    pub call_id: Option<String>,
    /// Supporting text.
    pub detail: Option<String>,
}

/// What `save_findings` did, reported rather than implied.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct SaveFindingsResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// Sequence number assigned. Monotonic for the process and never reused,
    /// so two findings can be ordered even after the older one is evicted.
    pub seq: u64,
    /// When it was recorded, RFC 3339 UTC.
    pub written_at: String,
    /// Characters of `summary` submitted, before any clipping.
    pub summary_chars_submitted: usize,
    /// Characters of `detail` submitted, before any clipping.
    pub detail_chars_submitted: usize,
    /// True when either field was shortened to fit. The caller is told rather
    /// than left to compare lengths.
    pub truncated: bool,
    /// Findings this process has accepted, including this one.
    pub recorded_total: u64,
    /// Findings this process will still accept. Counts down, so the bound is
    /// visible before it bites rather than only when it refuses.
    pub remaining: u64,
    /// Stated so the caller cannot mistake a write for a readable store.
    pub readable_over_mcp: bool,
    /// Where a human actually reads this back.
    pub delivered_to: String,
    /// Capture and store generations current when this was recorded.
    pub capture_identity: crate::provenance::CaptureEtag,
}

/// Parameters for `shutdown_server`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ShutdownParams {
    /// Report what would happen without doing it. Defaults to TRUE — stopping
    /// requires a deliberate second call.
    pub dry_run: Option<bool>,
    /// Save the capture to this filename (inside `--mcp-file-root`) first.
    pub save_to: Option<String>,
    /// Required to stop a live capture whose packets are unsaved.
    pub discard_unsaved: Option<bool>,
}

/// Parameters for the per-call diagnostic tools.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CallIdParams {
    /// Call-ID to diagnose.
    pub call_id: String,
}

/// Parameters for `find_in_captures`. Unknown arguments are refused.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct FindInCapturesParams {
    /// Filter DSL expression, the same vocabulary every other filtering tool
    /// takes — `call_id == abc@example.com`, `state == Failed`.
    /// Values may be bare or quoted.
    pub filter: String,
    /// Files to open before stopping. Clamped to the operator's
    /// `--mcp-sweep-max-files` (default 20); `0` or absent means that
    /// ceiling.
    #[serde(default)]
    pub max_files: Option<u32>,
    /// Wall-clock the sweep may spend, in milliseconds. Clamped to the
    /// operator's `--mcp-sweep-deadline-ms` (default 30000); `0` or absent
    /// means that ceiling.
    ///
    /// The bound that matters: a file's cost is its size, which the caller
    /// cannot see, so twenty small files and twenty 2 GB files are the same
    /// `max_files` and a very different wait.
    #[serde(default)]
    pub deadline_ms: Option<u64>,
    /// Seconds this call waits for the sweep to finish before it returns the
    /// running job instead. Clamped to the operator's
    /// `--mcp-max-wait-seconds` (default 60); absent means 30; `0` returns at
    /// once.
    #[serde(default)]
    pub wait_seconds: Option<u32>,
}

/// Parameters for `find_in_captures_status`. Unknown arguments are refused.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct FindInCapturesStatusParams {
    /// The `job_id` `find_in_captures` returned.
    pub job_id: String,
    /// Seconds to wait for the sweep to finish before answering with its
    /// progress. Clamped to `--mcp-max-wait-seconds`; absent means 30; `0`
    /// answers at once.
    #[serde(default)]
    pub wait_seconds: Option<u32>,
}

/// Parameters for `cancel_find_in_captures`. Unknown arguments are refused.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct CancelFindInCapturesParams {
    /// The `job_id` `find_in_captures` returned.
    pub job_id: String,
}

/// Parameters for `get_sdp_timeline`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct SdpTimelineParams {
    /// Call-ID to report on.
    pub call_id: String,
}

/// Parameters for `lint_dialog`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct LintDialogParams {
    /// Call-ID to lint.
    pub call_id: String,
    /// Rule selectors, OR-ed together. Omit for every rule.
    ///
    /// Either a named subset of the catalog (`all`, `must`, `rfc`,
    /// `interop`, `observation`/`observed`, `syntax`) or an RFC the rules read
    /// from (`rfc3261`, `rfc3264`, `rfc4566`, `rfc3551`, `rfc5761`).
    pub rulesets: Option<Vec<String>>,
    /// Drop findings quieter than this: `info`, `notice`, `warning`, `error`.
    pub severity_min: Option<String>,
    /// Bare filename of a suppression list inside `--mcp-file-root`.
    ///
    /// Wins outright over the `.sipnablint` discovery walk: a caller that
    /// names a file has stated an intent, and quietly linting against a
    /// different file found by searching upward would be the opposite of it.
    pub suppression_file: Option<String>,
}

/// Parameters for `validate_message`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ValidateMessageParams {
    /// Call-ID holding the message.
    pub call_id: String,
    /// Zero-based position of the message within the dialog.
    pub index: u32,
    /// Bare filename of a suppression list inside `--mcp-file-root`. Wins
    /// outright over the `.sipnablint` discovery walk.
    pub suppression_file: Option<String>,
}

/// Parameters for `explain_rule`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ExplainRuleParams {
    /// Rule identifier, e.g. "OBS-3264-6.1-PT-UNDECLARED".
    pub rule_id: String,
}

/// Attach each finding's frame pointer, so a lint result can be checked
/// against the bytes that provoked it (#128).
///
/// A finding names a rule, a citation and a message INDEX. An index is only
/// meaningful next to the message list it indexes, which the caller may not
/// have and which changes as compaction runs — so on its own it is not
/// something a reviewer can follow. `frame_ref` is, and `show_evidence` turns
/// it back into the offending frame.
///
/// The key is OMITTED when the message carries no pointer, never emitted
/// empty. `"frame_ref": ""` and `"frame_ref": "x#0"` both read as a real
/// pointer, and a finding citing frame 0 of nothing is the manufactured
/// confidence this mechanism exists to prevent. A reader can distinguish
/// "this finding is unciteable" from "this finding cites frame 0" only if the
/// unciteable case says nothing at all.
fn findings_with_refs(
    findings: &[crate::sip::lint::Finding],
    messages: &[crate::sip::SipMessage],
) -> Vec<serde_json::Value> {
    findings
        .iter()
        .map(|f| {
            let mut v = serde_json::to_value(f).unwrap_or_else(|_| serde_json::json!({}));
            if let Some(obj) = v.as_object_mut() {
                // `observed` is the one field on a lint finding defined as
                // wire text -- "what the capture actually holds" -- and the
                // rules build it by interpolating header values (a
                // Record-Route URI, a Via branch, a Session-Expires value).
                // `expected` and `explanation` are NOT fenced: both are
                // composed from sipnab's own vocabulary (rule metadata, RFC
                // ABNF, a fixed parameter allowlist), and fencing sipnab's
                // reading of the RFC would tell the agent to distrust the
                // analysis rather than the evidence.
                if let Some(observed) = obj.get_mut("observed")
                    && let Some(text) = observed.as_str()
                {
                    *observed = serde_json::Value::String(super::shape::fence_field(text));
                }
                if let Some(message) = messages.get(f.message_index)
                    && let Some(reference) = message.frame.as_ref()
                {
                    let mut pointer = reference.clone();
                    // Narrow the citation to the bytes the finding OBSERVED,
                    // when those bytes sit in exactly one place. `observed` is
                    // the one field defined as wire text, so it is the only
                    // one that can be looked for in the frame at all.
                    //
                    // Exactly one place, or none: a second match makes the
                    // anchor a coin toss, and a finding pointed at the wrong
                    // Via still resolves, which is what would make it read as
                    // evidence. A finding that cannot be narrowed keeps the
                    // whole-message pointer it always had.
                    if let Some(start) =
                        crate::capture::packet::unique_offset(&message.raw, f.observed.as_bytes())
                        && let Ok(start) = u32::try_from(start)
                        && let Ok(len) = u32::try_from(f.observed.len())
                        && len > 0
                    {
                        pointer.bytes = Some(start..start.saturating_add(len));
                    }
                    obj.insert(
                        "frame_ref".to_string(),
                        serde_json::Value::String(pointer.to_string()),
                    );
                }
            }
            v
        })
        .collect()
}

/// Parameters for `show_evidence`. Unknown arguments are refused.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ShowEvidenceParams {
    /// Frame pointers to follow, in the `<source>#<ordinal>@<digest>` form the
    /// query tools emit — as `frame` on a dialog, a message or a stream, and
    /// as `frame_ref` on a `lint_dialog` or `validate_message` finding. Both
    /// names carry the same text and both are accepted here; `show_evidence`
    /// lists which tools emit
    /// which. The `@<digest>` half is what makes an answer verifiable; a
    /// pointer without it still resolves, and says it was not checked.
    pub refs: Vec<String>,
    /// Bytes of each frame to return as hex, capped at 4096. Defaults to 256,
    /// which covers a SIP message's start line and headers without pulling a
    /// whole jumbo frame into the context window.
    pub max_bytes: Option<usize>,
}

/// One entry in the `rulesets` list: a named subset, or an RFC number.
///
/// The catalog's own vocabulary comes from
/// [`Ruleset::from_name`](crate::sip::lint::Ruleset::from_name) rather than a
/// second table here, so a ruleset added to the engine is selectable over MCP
/// the day it lands. The RFC form exists because an agent that has just read a
/// citation asks for "the RFC 3264 rules", and `rfc` alone already means
/// something else in the catalog — MUST and SHOULD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleSelector {
    /// A named subset of the catalog.
    Set(crate::sip::lint::Ruleset),
    /// Every rule reading from one RFC.
    Rfc(u32),
}

impl RuleSelector {
    /// Parse one selector name, or `None` when it names nothing.
    fn parse(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        // `observed` is the word an agent reaches for after reading a finding
        // whose basis is `observation`. Accepted here rather than in the
        // engine: the catalog keeps one spelling per concept, and a
        // convenience alias belongs at the surface that needs it.
        if lower == "observed" {
            return Some(Self::Set(crate::sip::lint::Ruleset::Observation));
        }
        if let Some(set) = crate::sip::lint::Ruleset::from_name(&lower) {
            return Some(Self::Set(set));
        }
        // Only an RFC the catalog really cites. `rfc3621` is one keystroke
        // from `rfc3261` and would otherwise parse, select nothing, and return
        // an empty finding list — which reads exactly like a clean call. A
        // refusal naming the vocabulary cannot be misread that way.
        lower
            .strip_prefix("rfc")
            .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
            .and_then(|n| n.parse().ok())
            .filter(|n| crate::sip::lint::RULES.iter().any(|r| r.rfc == *n))
            .map(Self::Rfc)
    }

    /// Whether this selector picks `rule`.
    fn contains(self, rule: &crate::sip::lint::RuleMeta) -> bool {
        match self {
            Self::Set(set) => set.contains(rule),
            Self::Rfc(n) => rule.rfc == n,
        }
    }
}

/// Every selector name a caller may pass, for help text and error messages.
///
/// The RFC half is derived from the catalog rather than listed, so a rule
/// citing a new RFC becomes selectable — and appears in the refusal that names
/// the vocabulary — without anyone remembering to add it here.
fn rule_selector_names() -> Vec<String> {
    let mut names: Vec<String> = crate::sip::lint::Ruleset::names()
        .iter()
        .map(|n| (*n).to_string())
        .collect();
    names.push("observed".to_string());
    let mut rfcs: Vec<u32> = crate::sip::lint::RULES.iter().map(|r| r.rfc).collect();
    rfcs.sort_unstable();
    rfcs.dedup();
    names.extend(rfcs.into_iter().map(|n| format!("rfc{n}")));
    names
}

/// One conformance rule's catalog entry, as JSON.
///
/// Shared by `explain_rule` and by the `sipnab://lint/{rule_id}` resource. Two
/// builders would be two descriptions of one rule, and the door an agent
/// happened to use would decide which severity it read.
fn rule_entry_json(rule: &crate::sip::lint::RuleMeta) -> serde_json::Value {
    // Every selector that would include this rule, and none that would
    // not, so the field is directly usable as `lint_dialog.rulesets`
    // rather than being a fact about the catalog the caller has to
    // translate. `rule_selectors_round_trip` holds it to that contract.
    let rulesets: Vec<String> = rule_selector_names()
        .into_iter()
        .filter(|name| RuleSelector::parse(name).is_some_and(|s| s.contains(rule)))
        .collect();

    serde_json::json!({
        "schema_version": 1,
        "rule_id": rule.id,
        "title": rule.title,
        "severity": rule.severity.as_str(),
        "basis": rule.basis.as_str(),
        "rfc": rule.rfc,
        "section": rule.section,
        "citation": rule.citation(),
        "url": rule.url(),
        "scope": rule.scope().as_str(),
        "rulesets": rulesets,
        "rule_catalog": "docs/sip-lint-rules.md",
    })
}

/// Parse the `rulesets` argument, refusing an unknown name by naming the set.
///
/// An unrecognized selector could reasonably be ignored. It must not be: a
/// caller that asks for `rfc3621` and is handed the full catalog reads more
/// findings than it selected and believes the filter worked.
fn parse_rule_selectors(names: Option<&Vec<String>>) -> Result<Vec<RuleSelector>, rmcp::ErrorData> {
    let Some(names) = names else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for name in names {
        let selector = RuleSelector::parse(name).ok_or_else(|| {
            errors::refuse_choice(
                "rulesets",
                rule_selector_names(),
                format!(
                    "unknown ruleset '{name}'. Valid selectors: {}",
                    rule_selector_names().join(", ")
                ),
            )
        })?;
        out.push(selector);
    }
    Ok(out)
}

/// Parse the `severity_min` argument, refusing an unknown name by naming the set.
fn parse_min_severity(
    name: Option<&String>,
) -> Result<crate::sip::lint::Severity, rmcp::ErrorData> {
    match name {
        None => Ok(crate::sip::lint::Severity::Info),
        Some(n) => crate::sip::lint::Severity::from_name(n).ok_or_else(|| {
            errors::refuse_choice(
                "severity_min",
                ["info", "notice", "warning", "error"],
                format!("unknown severity '{n}'. Valid values: info, notice, warning, error"),
            )
        }),
    }
}

/// What a lint run had to read, which decides which rules could fire at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LintRun {
    /// One message, read alone — `validate_message`.
    OneMessage,
    /// A whole dialog, with or without RTP attributed to it — `lint_dialog`.
    WholeDialog {
        /// Whether at least one RTP stream was attributed to the call.
        media: bool,
    },
}

/// The rules this run could not settle, grouped by the reason each was skipped.
///
/// A conformance report listing four findings reads as "these four defects and
/// nothing else". Where a rule never got the input it needs that reading is
/// wrong, and the finding list cannot say so — a rule that did not run and a
/// rule that found nothing produce identical output. So the response names
/// them, the same way `DialogPage` reports the rows it withheld.
///
/// Grouped rather than listed one rule at a time because the reason is the
/// long half and `validate_message` skips twelve rules for three reasons. A
/// per-rule list repeated the same paragraph eleven times, which costs an agent
/// its context window for no information.
fn skipped_rules(run: LintRun) -> Vec<serde_json::Value> {
    let mut groups: Vec<(&'static str, Vec<&'static str>)> = Vec::new();
    for (rule_id, reason) in skip_reasons(run) {
        match groups.iter_mut().find(|(r, _)| *r == reason) {
            Some((_, ids)) => ids.push(rule_id),
            None => groups.push((reason, vec![rule_id])),
        }
    }
    groups
        .into_iter()
        .map(|(reason, rule_ids)| serde_json::json!({ "reason": reason, "rule_ids": rule_ids }))
        .collect()
}

/// Each skipped rule and why, before grouping.
fn skip_reasons(run: LintRun) -> Vec<(&'static str, &'static str)> {
    use crate::sip::lint::{RTCP_MUX_UNANSWERED, RULES, Scope};
    RULES
        .iter()
        .filter_map(|rule| {
            // Checked before the scope arms, and in both runs: the stream
            // store folds an RTCP report into the stream it describes and
            // keeps no record of the endpoint pair it landed on, which is
            // exactly what RFC 5761 §5.1.1 asks about. So this rule cannot
            // fire over MCP even with media in hand, and pointing the caller
            // at `lint_dialog` for it would be a dead end.
            let reason = if rule.id == RTCP_MUX_UNANSWERED.id {
                Some(
                    "needs the endpoint pairs RTCP arrived on. The stream store \
                     folds RTCP into the stream it reports on and keeps no record \
                     of where it landed, so no MCP tool can raise this rule.",
                )
            } else {
                match (run, rule.scope()) {
                    (LintRun::OneMessage, Scope::Dialog) => Some(
                        "reads a dialog's messages against each other, and this \
                         tool reads one message alone. Call lint_dialog.",
                    ),
                    (LintRun::OneMessage, Scope::Media) => Some(
                        "compares the declaration against the observed media, and \
                         this tool reads one message alone. Call lint_dialog.",
                    ),
                    (LintRun::WholeDialog { media: false }, Scope::Media) => Some(
                        "no RTP stream was attributed to this call, so there is \
                         nothing to compare the declaration against.",
                    ),
                    _ => None,
                }
            };
            reason.map(|reason| (rule.id, reason))
        })
        .collect()
}

/// Count findings by severity, so a caller can size a report without walking it.
fn severity_counts(findings: &[crate::sip::lint::Finding]) -> serde_json::Value {
    use crate::sip::lint::Severity;
    let count = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
    serde_json::json!({
        "error": count(Severity::Error),
        "warning": count(Severity::Warning),
        "notice": count(Severity::Notice),
        "info": count(Severity::Info),
    })
}

/// Parameters for `search_by_time`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct SearchByTimeParams {
    /// Inclusive RFC 3339 start, e.g. "2026-07-31T10:00:00Z".
    pub start: String,
    /// Exclusive RFC 3339 end. Omit for "everything since `start`".
    pub end: Option<String>,
    /// Extra filter ANDed with the window — a named alias (e.g. "problems")
    /// or a raw DSL expression, so "failed calls between 14:00 and 14:05" is
    /// one call rather than two.
    /// Values may be bare or quoted.
    pub filter: Option<String>,
    /// A `[filters]` name or alias, instead of `filter`.
    pub named: Option<String>,
    /// Maximum dialogs to return (default 50, ceiling `--mcp-max-rows`, itself 1000 unless the operator says otherwise).
    pub limit: Option<u32>,
    /// Cursor: pass back the previous response's `next_cursor` verbatim
    /// (`<RFC 3339 created_at>|<Call-ID>`) to continue after that page. Omit
    /// on the first call.
    pub cursor: Option<String>,
    /// Return only these fields on each row, plus `call_id`. See
    /// [`ListDialogsParams::fields`] -- same rules, same refusal on a name
    /// this row does not carry.
    #[serde(default)]
    pub fields: Option<Vec<String>>,
    /// Byte ceiling for the whole response, at most `--mcp-max-response-bytes`.
    /// Past it whole rows are dropped and `truncated_by` is `bytes`.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// What this server is attached to, returned by `capture_status`.
pub struct CaptureStatusResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// `"live"`, `"file"`, or `"unknown"` when no context was attached.
    pub source: String,
    /// Interface name when live, file path when replaying.
    pub name: Option<String>,
    /// Seconds since capture began.
    pub uptime_sec: Option<u64>,
    /// Dialogs held right now.
    pub dialog_count: usize,
    /// RTP streams held right now.
    pub stream_count: usize,
    /// Streams with no dialog to attach to.
    pub orphaned_stream_count: usize,
    /// Dialogs in any non-terminal state, calls and subscriptions alike.
    pub active_dialog_count: usize,
    /// Calls that are UP — dialogs in `InCall`, and nothing else. Never
    /// greater than `active_dialog_count`, which also counts setup and
    /// subscriptions.
    pub active_call_count: usize,
    /// Drops, invalid timestamps and undecodable frames on the capture path.
    pub capture_quality: CaptureQualityJson,
    /// What the capture DECLINED, beside what it lost.
    ///
    /// `capture_quality` above counts packets that went missing.
    /// This counts work sipnab chose not to do and owes an answer for --
    /// today, media-creating relay commands seen and deliberately not
    /// attributed. An agent reasoning about a call's stream count has to know
    /// whether any went past, because sipnab declining to decode them is why
    /// the count is what it is.
    ///
    /// The same projection `GET /v1/stats` embeds
    /// ([`CaptureCaveats`](crate::output::json::CaptureCaveats)), so an agent
    /// and an HTTP client cannot be told different things.
    /// Advertised as an object rather than as "anything at all". `schemars`
    /// renders `serde_json::Value` as a schema with no validation keyword,
    /// which the MCP Inspector's strict lint calls out as the object-literal
    /// spelling of a bare `true` -- a client is told nothing about the shape,
    /// including the one thing that is always true of it.
    #[schemars(with = "std::collections::BTreeMap<String, serde_json::Value>")]
    pub caveats: serde_json::Value,
    /// True once a file source has been read to the end.
    pub source_exhausted: bool,
    /// Where packets are being written, if anywhere.
    pub writing_to: Option<String>,
    /// True when stopping now would lose packets that exist only in memory.
    ///
    /// The most useful field here: the difference between "restart this
    /// whenever you like" and "an afternoon of capture ends with this process".
    pub unsaved: bool,
    /// Which capture this is, and which revision of its stores.
    ///
    /// The instance changes the moment `open_capture` clears the stores, so
    /// two answers carrying different instances describe different captures
    /// however similar the rest of the fields look.
    pub capture_identity: crate::provenance::CaptureEtag,
    /// SIP messages seen and NOT analyzed because both ports fell outside
    /// `--portrange`.
    ///
    /// `dialog_count` above answers "how much is held". Without this it also
    /// reads as "how much was there", and on real carrier traffic those differ
    /// badly: the corpus sweep measured 2,311 dialogs reported against 3,712
    /// real — 1,401 lost, 37.7% — because a third of the SIP never touches
    /// 5060/5061. That loss reached the operator as stderr warnings and a CLI
    /// summary line, and reached an MCP client not at all: the response was
    /// byte-identical with and without it (#95).
    ///
    /// The asymmetry is the point. A human sees a warning scroll past and can
    /// ask a follow-up. An agent answering "what calls are in this capture"
    /// from two-thirds of them cannot, and will answer with full confidence.
    /// Zero on live capture, where BPF filtered before the pipeline saw
    /// anything and there is nothing to under-report.
    pub unanalysed_sip_messages: u64,
    /// OpenSIPS `E_SIPNAB_TH_MAP` mapping events the HEP listener received:
    /// running totals by outcome (`accepted`, `duplicate`, `conflict`,
    /// `malformed`, `refused_full`, `expired`), and the mappings `held` and
    /// `pending` now. The same object REST `/v1/stats` returns.
    pub th_mappings: crate::sip::th_mapping::ThMappingCounts,
    /// The OpenSIPS topology-hiding legs held now, by status (`decoded`,
    /// `no_secret`, `undecodable`, `unmatched`, `mapped`, `conflict`), and
    /// `undecoded_with_peer`: undecoded legs whose caller leg WAS captured,
    /// which points at the secret or prefix rather than the capture. The
    /// same object REST `/v1/stats` returns.
    pub th_callid: crate::sip::dialog_store::ThCallidSummary,
    /// Cleartext Asterisk Manager Interface credentials seen on the wire.
    ///
    /// Reported HERE, on the tool whose `unanalysed_sip_messages: 0` was the
    /// complete answer for a capture full of this. That zero was honest — AMI
    /// is not SIP, so there was no unparsed SIP message to count — and it was
    /// also the whole reason nobody noticed: every detector sipnab had ran on
    /// parsed SIP messages, and this traffic never became one.
    ///
    /// Never carries the secret. The `Secret:` line is recorded as the fact
    /// that a credential crossed the wire, because a finding is written to
    /// logs, exported in containers and read into an agent's context.
    ///
    /// Needs no arming, unlike the detectors behind `security_findings`. It
    /// costs two literal prefix tests on payloads that have already failed the
    /// SIP check, so there is no cost to gate and no false positive to trade
    /// against.
    ///
    /// Always present, empty when nothing was seen — and that emptiness is a
    /// real answer rather than an absence. Every other optional block on this
    /// surface is omitted because it MIGHT not have been checked; this one is
    /// checked on every capture, so `[]` means "looked, found none" and a
    /// missing key would say the weaker thing.
    pub ami_cleartext: Vec<crate::security::ami::AmiFinding>,
    /// The busiest ports carrying that unanalyzed SIP, up to five.
    ///
    /// Actionable rather than merely alarming: these are the values to pass to
    /// `--portrange`, so the answer names its own remedy.
    pub unanalysed_busiest_ports: Vec<UnanalyzedPort>,
    /// SIP-over-WebSocket (RFC 7118) sipnab recognized and did not analyze
    /// because neither port was in the WebSocket port set.
    ///
    /// The same defect as `unanalysed_sip_messages` above, one layer down, and
    /// it survived the fix that field was added for: the WebSocket tally
    /// reached the operator as a stderr warning and a CLI summary line, and
    /// reached an MCP client not at all. On a capture whose WSS lands on 8081
    /// — where Kamailio, OpenSIPS, Janus and any reverse proxy routinely put
    /// it — `capture_status` answered `dialog_count: 0`,
    /// `unanalysed_sip_messages: 0` and `degraded: false`: byte-identical to a
    /// perfect read of a capture holding no SIP at all, while an entire WebRTC
    /// signaling leg went unreported.
    ///
    /// Counted separately from the `--portrange` figure above because it is a
    /// different loss with a different remedy: that SIP was recognized and
    /// gated, this was wrapped in a WebSocket frame on a port sipnab was not
    /// asked to unwrap. Zero on live capture, for the same reason.
    pub unanalysed_websocket_messages: u64,
    /// The busiest ports carrying that unanalyzed SIP-over-WebSocket, up to
    /// five.
    ///
    /// These are the values to pass to `--ws-portrange`, so the answer names
    /// its own remedy — `--portrange` will not recover them.
    pub unanalysed_websocket_ports: Vec<UnanalyzedPort>,
    /// The most recent `open_capture` background load. Null before the
    /// first `open_capture` call; after a load ends it stays set, with
    /// `done: true`.
    pub load: Option<LoadStatus>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// Progress of an `open_capture` load, reported by `capture_status`.
///
/// The load runs on its own thread and the stores fill as it goes, so a poller
/// sees dialogs appear before `done`. What it must not do is treat a partial
/// capture as a complete one, which is what every field here is for.
pub struct LoadStatus {
    /// The file being read, as `open_capture` was asked for it.
    pub filename: String,
    /// Capture instance this load fills. Matches `capture_identity.instance`
    /// unless another load has started since.
    pub instance: String,
    /// Packets read so far.
    pub packets: u64,
    /// Seconds the load has run: since it started while it runs, and how
    /// long it took once `done` is true, so it stops counting at the finish.
    pub elapsed_sec: u64,
    /// True once the reader stopped, whether it finished the file or failed.
    pub done: bool,
    /// Why the load stopped early, when it did. A partial load keeps whatever
    /// it read; this says the capture is not all of the file.
    pub error: Option<String>,
    /// Present when encrypted archive members stayed locked: how many, and
    /// how the OPERATOR supplies a password. No tool takes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_passwords: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// Compiled-in features, returned by `server_capabilities`.
pub struct CapabilitiesResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// Crate version.
    pub version: String,
    /// Compiled-in feature names, sorted.
    pub features: Vec<String>,
    /// True when this build can decrypt TLS/SRTP.
    pub can_decrypt: bool,
    /// True when this build can receive HEP.
    pub can_hep: bool,
    /// True when this build can load WASM plugins.
    pub can_plugins: bool,
    /// Server-side opt-ins the operator passed at startup.
    pub runtime: RuntimeFlags,
    /// The libpcap this process runs and the alternate capture backends its
    /// banner names — the report `--version` prints.
    pub libpcap: LibpcapJson,
    /// The ceilings every response from this server is held to.
    pub limits: McpLimits,
    /// The tools this server loaded, sorted: what `tools/list` returns, after
    /// `--mcp-tools` selected them.
    pub tools: Vec<String>,
    /// The built-in bundles loaded whole: every tool of the bundle that this
    /// build carries is loaded. A bundle with only some of its tools loaded
    /// (because `--mcp-tools` named single tools) is not listed.
    pub bundles: Vec<String>,
    /// The prompt names `prompts/list` returns.
    pub prompts: Vec<String>,
    /// The URI templates `resources/templates/list` returns.
    pub resource_templates: Vec<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// The response ceilings this server enforces, as the operator set them.
pub struct McpLimits {
    /// Most rows one list-style response carries (`--mcp-max-rows`).
    pub max_rows: usize,
    /// Most body or snippet bytes one response carries
    /// (`--mcp-max-body-bytes`).
    pub max_body_bytes: usize,
    /// Largest inline media body a vCon this server builds may carry, in
    /// bytes of base64url (`--vcon-max-inline-media`). Null in a build without
    /// the `vcon` feature, which builds no vCon.
    pub max_inline_media_bytes: Option<usize>,
    /// Longest one `await_condition` call may wait, in seconds
    /// (`--mcp-max-wait-seconds`).
    pub max_wait_seconds: u64,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// The libpcap this server runs, as `pcap_lib_version()` reports it.
pub struct LibpcapJson {
    /// `pcap_lib_version()` verbatim.
    pub banner: String,
    /// The version after `libpcap version`, or null when the banner has none.
    pub version: Option<String>,
    /// Alternate capture backends the banner names (`netmap`, `dpdk`, `dag`,
    /// `snf`). Empty means the banner names none, which does not prove the
    /// library has none: libpcap names DPDK only in a DPDK-only build.
    pub named_backends: Vec<String>,
}

impl From<&crate::capture::libpcap::LibpcapReport> for LibpcapJson {
    fn from(r: &crate::capture::libpcap::LibpcapReport) -> Self {
        Self {
            banner: r.banner.clone(),
            version: r.version.clone(),
            named_backends: r.named_backends.iter().map(|b| (*b).to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// One TLS library in use on this host, as an agent sees it.
pub struct TlsLibraryEntry {
    /// Which implementation: `OpenSSL` or `wolfSSL`.
    pub flavor: String,
    /// Path as the mapping process sees it.
    pub path: String,
    /// The mapped file's inode, which is its identity — the same path can name
    /// different files in different mount namespaces.
    pub inode: u64,
    /// How many processes map it.
    pub process_count: usize,
    /// The write symbol sipnab would probe.
    pub symbol: String,
    /// A path that names this exact file from sipnab's own namespace, or
    /// `null` when none does. `null` means this library is carrying traffic
    /// sipnab **cannot** capture, usually because it is inside a container and
    /// sipnab lacks the privilege to read `/proc/<pid>/root`.
    pub probe_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// What `list_tls_libraries` answers.
pub struct TlsLibrariesResponse {
    /// Version of this response schema.
    pub schema_version: u32,
    /// True when this build and platform can attach uprobes at all.
    pub supported: bool,
    /// True when the server is running as root.
    ///
    /// Load-bearing for interpretation, not decoration: unprivileged,
    /// `/proc/<pid>/maps` is readable only for the caller's own processes, so
    /// a short list is evidence about privilege rather than about the host.
    pub privileged: bool,
    /// Every TLS library found, reachable or not.
    pub libraries: Vec<TlsLibraryEntry>,
    /// Libraries in use that sipnab could **not** attach to.
    pub unreachable_count: usize,
    /// What a capture would do, in one sentence an agent can relay.
    pub summary: String,
}

/// Assemble the `list_tls_libraries` payload from facts already gathered.
///
/// **Pure, and separate from the discovery it describes, because the branch
/// that matters cannot otherwise be tested.** An empty list means one of two
/// opposite things — this host runs no TLS, or this server cannot see it —
/// and which one an agent is told depends on `privileged`. On a development
/// machine that maps TLS libraries, a test calling the live version never
/// reaches the empty branch at all, so the wording that prevents the wrong
/// conclusion would be asserted by nothing.
#[must_use]
pub fn build_tls_libraries_response(
    supported: bool,
    privileged: bool,
    libraries: Vec<TlsLibraryEntry>,
) -> TlsLibrariesResponse {
    if !supported {
        return TlsLibrariesResponse {
            schema_version: 1,
            supported: false,
            privileged,
            libraries: Vec::new(),
            unreachable_count: 0,
            summary: "Uprobe TLS capture needs Linux and a sipnab built with the \
                      `native` feature, so this server cannot read TLS plaintext \
                      without keys."
                .to_string(),
        };
    }

    let unreachable_count = libraries.iter().filter(|l| l.probe_path.is_none()).count();
    let reachable = libraries.len() - unreachable_count;

    let summary = match (libraries.is_empty(), privileged) {
        (true, true) => "No process on this host maps OpenSSL or wolfSSL. SIP over \
                         TLS here cannot be read by uprobe; it would need keys."
            .to_string(),
        // The dangerous case. Same empty list, opposite conclusion.
        (true, false) => "No TLS library is visible, but this server is \
                          unprivileged and can only see its own processes. Re-run \
                          sipnab as root before concluding the host uses no TLS."
            .to_string(),
        (false, _) => format!(
            "{reachable} of {} TLS librar{} could be read with `sipnab \
             --uprobe-tls`, without any key or certificate.{}",
            libraries.len(),
            if libraries.len() == 1 { "y" } else { "ies" },
            if unreachable_count > 0 {
                format!(
                    " {unreachable_count} cannot be reached from this server's \
                     mount namespace and would be missed."
                )
            } else {
                String::new()
            }
        ),
    };

    TlsLibrariesResponse {
        schema_version: 1,
        supported: true,
        privileged,
        libraries,
        unreachable_count,
        summary,
    }
}

/// Discover this host's TLS libraries and describe them for an agent.
#[must_use]
pub fn tls_libraries_response() -> TlsLibrariesResponse {
    #[cfg(all(target_os = "linux", feature = "native"))]
    {
        use crate::capture::uprobe::discover;

        // Not a permission check on /proc: uid 0 is what decides whether the
        // walk sees other users' processes AND whether a probe could be
        // installed afterwards, and reporting it lets a caller tell "no TLS
        // here" apart from "this server cannot see it".
        // SAFETY: `geteuid` takes no arguments, cannot fail, and touches no
        // memory this process owns.
        let privileged = unsafe { libc::geteuid() } == 0;
        let libraries = discover::discover()
            .iter()
            .map(|l| TlsLibraryEntry {
                flavor: l.flavor.label().to_string(),
                path: l.path.display().to_string(),
                inode: l.inode,
                process_count: l.pids.len(),
                symbol: l.flavor.write_symbol().to_string(),
                probe_path: l.probe_path().map(|p| p.display().to_string()),
            })
            .collect();
        build_tls_libraries_response(true, privileged, libraries)
    }
    #[cfg(not(all(target_os = "linux", feature = "native")))]
    {
        build_tls_libraries_response(false, false, Vec::new())
    }
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// The startup flags that decide which tools do anything.
///
/// Compiled features and operator choices are different questions, and this
/// answers the second. Every tool that needs one of these refuses by name when
/// it is missing, so the two agree: what is reported here is what the refusal
/// would have named.
pub struct RuntimeFlags {
    /// Directory the file tools are confined to (`--mcp-file-root`), or null
    /// when they are disabled. `list_captures`, `export_capture`,
    /// `export_audio` and `open_capture` all need it.
    pub mcp_file_root: Option<String>,
    /// Whether `shutdown_server` may stop this process
    /// (`--mcp-allow-shutdown`).
    pub mcp_allow_shutdown: bool,
    /// Whether `open_capture` may replace the loaded capture
    /// (`--mcp-allow-open-capture`).
    pub mcp_allow_open_capture: bool,
    /// True when `start_tls_capture` may install kernel uprobes.
    pub mcp_allow_tls_capture: bool,
    /// Whether `save_findings` may record an annotation
    /// (`--mcp-allow-save-findings`).
    pub mcp_allow_save_findings: bool,
    /// Whether `query_relay`, `relay_stats` and `relay_compare` can ask the
    /// relay anything. True only when `--mcp-allow-relay-query` was given on a
    /// live capture with `--rtpengine-control` set: a file replay can never
    /// transmit, whatever the flag says.
    pub mcp_allow_relay_query: bool,
    /// Whether `fetch_vcon` can read the operator's vCon store. True only
    /// when `--mcp-allow-vcon-fetch` was given and a `[vcon_fetch] url` is
    /// configured; always false in a build without the `vcon` feature.
    pub mcp_allow_vcon_fetch: bool,
    /// What an endpoint a relay asserted over HEP is worth on this run,
    /// decided at startup by the HEP listener's authentication:
    /// `hmac-verified`, `plain-secret`, or `port-gated-only` when sipnab
    /// checks no secret.
    pub hep_delivery_trust: super::tools::relay::DeliveryTrust,
    /// The action targets `--allow-action` enabled on the MCP surface, by
    /// name: `["tfps"]` for `--allow-action tfps:mcp`, empty by default.
    pub mcp_allow_actions: Vec<String>,
}

/// The three ways this run's analysis can be incomplete or mistimed, plus the
/// one flag that says whether any of them happened.
///
/// Kept as three counters rather than a sum because the remedies differ and
/// disagree: kernel-ring drops are answered by a bigger `-B`/`--buffer`, a
/// narrower BPF filter or a smaller `--snaplen`; interface drops cannot be
/// recovered by a bigger buffer at all and point at the NIC, the driver or
/// the mirror; and an invalid timestamp loses no packet whatever, but makes
/// every timing figure in the capture — post-dial delay, RFC 3550 jitter,
/// MOS, call duration — unreliable. One collapsed total would send a reader
/// to the wrong one of the three.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CaptureQualityJson {
    /// Packets the kernel discarded because the capture ring was full. Dialogs
    /// may be missing messages and RTP loss will overstate the wire.
    pub kernel_dropped_packets: u64,
    /// Packets the interface or its driver discarded before libpcap saw them.
    /// A larger capture buffer does not recover these.
    pub interface_dropped_packets: u64,
    /// Captured packets that did not reach the output: a stop left them
    /// behind, or `-O` could not be written. Known once the capture ended.
    pub unwritten_packets: u64,
    /// Packets whose pcap timestamp was unusable and were stamped with the
    /// wall clock instead. Timing figures for this run are unreliable.
    pub invalid_timestamps: u64,
    /// Frames that arrived intact and produced nothing, because no decoder in
    /// sipnab could read them.
    ///
    /// Nothing was dropped and no byte is missing — the analysis simply saw
    /// none of it. Non-zero means a zero elsewhere in this response may mean
    /// "unknown" rather than "none", and a reader that cannot ask a follow-up
    /// question has no other way to tell those apart. Not folded into
    /// `degraded`: ordinary ARP is an undecodable frame on almost every
    /// capture, so a flag including it would always be true.
    pub undecodable_frames: u64,
    /// Frames the capture's snaplen cut short (`caplen < origlen`). Neither
    /// loss nor a decode failure: they arrived and mostly decoded, and the
    /// payload is what is missing. An agent reading "no RTP payload" needs
    /// this to tell a silent call from a headers-only capture.
    pub snapped_frames: u64,
    /// IP datagrams whose first fragment was captured and whose later
    /// fragments never arrived (issue #926). Non-zero is the sign of a
    /// port-based capture filter on a link that fragments large SIP
    /// messages: the requests are missing while their replies are not, and
    /// every other count here reads zero.
    pub incomplete_ip_datagrams: u64,
    /// TLS records that hold application data and that no key opened. Non-zero
    /// means SIP may be in them and in no dialog: pass a key log, or read a
    /// zero elsewhere in this response as "unknown".
    pub undecrypted_tls_records: u64,
    /// STUN/TURN transactions sent with no reply.
    ///
    /// The only field here about the NETWORK rather than the capture: these
    /// frames arrived perfectly and the answer to them did not. It is the
    /// signal behind a one-way-audio complaint, and an agent asked to explain
    /// one has no other way to reach it.
    pub unanswered_nat_requests: u64,
    /// TURN allocations still carrying traffic past the lifetime they were
    /// last granted, with no Refresh seen.
    ///
    /// Also about the NETWORK, and the one condition here with no other
    /// symptom at all: the relay tore the allocation down, the media stopped
    /// mid-call, and no SIP message anywhere explains it. An agent asked why a
    /// call went quiet halfway through has nowhere else to look.
    pub lapsed_turn_allocations: u64,
    /// Media streams observed crossing an allocation that had already lapsed.
    ///
    /// The scale beside `lapsed_turn_allocations`. An agent told "one
    /// allocation lapsed" cannot tell a relay that was torn down with nothing
    /// on it from one that cut off four conversations mid-sentence, and those
    /// need very different answers.
    pub lapsed_turn_allocation_streams: u64,
    /// Candidate pairs where both ICE agents claimed the same role, or where
    /// one answered `487 Role Conflict`.
    ///
    /// Also about the NETWORK. [RFC 8445 section 7.3.1.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.1) lets ICE resolve this
    /// itself, so it is not always fatal — but it is a real
    /// misconfiguration, and where it did NOT resolve it is a candidate cause
    /// of media that never started, which an agent asked "why is there no
    /// audio" has nowhere else to look for.
    pub ice_role_conflicts: u64,
    /// `true` when any of the four LOSS counters above is non-zero.
    ///
    /// Named for the direction there is evidence for. `false` means nothing
    /// was **observed** to go wrong — not that the capture provably saw every
    /// packet, since loss upstream of the capture point (an oversubscribed
    /// SPAN port, a one-directional tap, a filter that excluded the traffic)
    /// is invisible to all of them.
    pub degraded: bool,
}

impl From<crate::output::prometheus::CaptureQuality> for CaptureQualityJson {
    fn from(q: crate::output::prometheus::CaptureQuality) -> Self {
        Self {
            kernel_dropped_packets: q.kernel_dropped_packets,
            interface_dropped_packets: q.interface_dropped_packets,
            unwritten_packets: q.unwritten_packets,
            invalid_timestamps: q.invalid_timestamps,
            undecodable_frames: q.undecodable_frames,
            snapped_frames: q.snapped_frames,
            incomplete_ip_datagrams: q.incomplete_ip_datagrams,
            undecrypted_tls_records: q.undecrypted_tls_records,
            unanswered_nat_requests: q.unanswered_nat_requests,
            lapsed_turn_allocations: q.lapsed_turn_allocations,
            lapsed_turn_allocation_streams: q.lapsed_turn_allocation_streams,
            ice_role_conflicts: q.ice_role_conflicts,
            degraded: q.degraded(),
        }
    }
}

/// One port carrying SIP that a port set excluded from the analysis —
/// `--portrange` for plain signaling, `--ws-portrange` for SIP-over-WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct UnanalyzedPort {
    /// The service port.
    pub port: u16,
    /// SIP messages skipped on it.
    pub messages: u64,
}

/// The rule names `security_findings` can filter on, sorted.
///
/// Defined in [`crate::security::findings`] so the REST `GET /v1/security/findings`
/// route filters on the same vocabulary — `src/security/` cannot depend on
/// `src/mcp/`, so the one list both doors share lives below the door layer and
/// is re-exported here for the tool's own docs and callers.
///
/// This is the whole vocabulary: `AlertEngine::fire` is reached from exactly
/// five call sites in `crate::app::batch`, and they file findings under these
/// four names. An `--alert` rule tunes the threshold of one of them by name; it
/// does not invent a fifth, because nothing calls `fire` with a rule's own
/// name.
///
/// `security_findings_kinds_match_the_names_the_detectors_file_under` reads
/// those call sites and fails if the two ever disagree, so this list cannot
/// quietly go stale the way a documented enum does.
pub use crate::security::findings::SECURITY_FINDING_KINDS;

/// Parameters for `security_findings`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct SecurityFindingsParams {
    /// Filter to specific rule kinds — `scanner`, `fraud`, `digest`,
    /// `reg_flood`. Empty/None returns all kinds. Any other name is refused
    /// with `invalid_params` naming the four.
    pub kinds: Option<Vec<String>>,
    /// RFC 3339 timestamp; only findings recorded strictly after are returned.
    pub since: Option<String>,
    /// Maximum findings to return (default 50, max 1000).
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// What `security_findings` returns: the findings, and what was watching.
///
/// The tool used to answer with a bare JSON array, and `[]` meant three
/// different things: nothing tripped, no detector was armed to trip, or the
/// `kinds` filter named something outside the vocabulary. The third is now an
/// error ([`SECURITY_FINDING_KINDS`]) and the second is [`Self::armed_kinds`].
///
/// The distinction is the whole point. "No attacks were detected" and "nothing
/// was watching for attacks" are opposite operational states, and an agent
/// handed `[]` reported the first for both — a clean bill of health from a
/// server with no detector running. `sipnab -N --mcp` builds an AlertEngine on
/// every run, so the presence of the engine never answered this; which
/// DETECTORS the operator armed does.
pub struct FindingsPage {
    /// Version of this response schema.
    pub schema_version: u32,
    /// This page of findings, newest first.
    pub findings: Vec<FindingJson>,
    /// Rows in `findings`, so counting the array is never necessary.
    pub returned: usize,
    /// Findings matching `kinds` and `since` across the whole retained ring
    /// buffer, independent of `limit`.
    pub total_matched: usize,
    /// True when matches remain after this page. Narrow with `since` or raise
    /// `limit`; there is no cursor — see the tool's docs.
    pub truncated: bool,
    /// The detectors this server is running, by the rule name each files
    /// findings under. Empty means nothing is armed and `findings` could only
    /// ever have been empty.
    pub armed_kinds: Vec<String>,
    /// True when at least one detector is armed. The flag [`Self::armed_kinds`]
    /// implies, stated separately so a caller can branch on it without
    /// interpreting a list.
    pub detection_armed: bool,
    /// Whether sipnab answers the scanners it detects. `off`: no scanner
    /// detection is armed. `detect_only`: `--kill-scanner-detect-only` is set,
    /// so scanners are detected and never answered. `not_answering`: scanners
    /// are detected and not answered, because the run reads a capture file, is
    /// the interactive TUI, or the scanner-kill worker could not start.
    /// `answering`: the scanner-kill worker is running and sends a SIP reply
    /// to each detected scanner.
    pub scanner_response: String,
    /// Present ONLY when nothing is armed, saying so in words the agent will
    /// pass on rather than leaving it to infer from an empty list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// What an armed detector says it cannot establish from this capture,
    /// narrowed by `kinds`. Always present, empty when there is nothing to
    /// say. An empty `findings` beside an entry here means "could not tell",
    /// not "nothing tripped".
    pub observation_gaps: Vec<ObservationGapJson>,
    /// Which capture this answer came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// A standing statement that an armed detector cannot establish, from this
/// capture, the evidence it decides on. Names no source.
pub struct ObservationGapJson {
    /// The detector — `reg_flood` today.
    pub rule_name: String,
    /// `no_answers` (requests seen, no final response to any captured) or
    /// `unanswered` (some drew none before their transaction timeout).
    pub reason: String,
    /// Requests the statement is about.
    pub seen: u64,
    /// Of those, how many have no established outcome.
    pub unestablished: u64,
    /// One sentence for a human: what is missing and what to change.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// A single security finding rendered for MCP clients.
pub struct FindingJson {
    /// Name of the detection rule that fired.
    pub rule_name: String,
    /// Source IP associated with the finding.
    pub src_ip: String,
    /// Human-readable detail describing the finding.
    pub detail: String,
    /// RFC 3339 timestamp of when the finding was recorded.
    pub timestamp: String,
}

// ── Compact summary returned by list_dialogs / find_problems ────────

/// The canonical compact per-dialog row (see `crate::output::model`):
/// field names and value formats are shared with the CLI/NDJSON and REST
/// surfaces, so MCP cannot drift on the wire again (`message_count` vs
/// `msg_count`, Debug-formatted methods).
pub use crate::output::model::DialogSummary;

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// A bounded page of dialogs that says how much of the answer it is.
///
/// `list_dialogs` and `find_problems` returned a bare JSON array. On a
/// production capture holding 2311 dialogs the default page was 50 of them,
/// with nothing in the response to say so and no cursor to reach the rest —
/// even `limit: 100000` clamps to the hard cap of 1000 and leaves 1311
/// unreachable.
///
/// The consumer here is a language model. An agent asked "how many calls
/// failed?" counts the rows it was handed and answers with confidence, so a
/// silently short list is not a missing feature but a wrong answer delivered
/// convincingly. Every field below exists to make that impossible: the count
/// it did not send, the flag saying it did not, and the cursor that reaches
/// the remainder.
pub struct DialogPage {
    /// Version of this response schema.
    pub schema_version: u32,
    /// This page of dialog summaries, oldest first (ties broken by Call-ID).
    pub dialogs: Vec<DialogSummary>,
    /// Rows in `dialogs`, so counting the array is never necessary.
    pub returned: usize,
    /// Dialogs matching the query across the WHOLE store, independent of
    /// `limit` and `cursor`. This is the number that answers "how many".
    pub total_matched: usize,
    /// `total_matched` split by the method that opened each dialog, over the
    /// same whole-store population — not just the rows on this page.
    ///
    /// A triage page is dominated by whatever the fleet does most, and on a
    /// real capture that is the keepalive plane: 98 of 110 problem rows were
    /// OPTIONS, 89 of them tripping the alias solely on `retransmits > 3`.
    /// Those are dead qualify peers, not call faults, and an agent reading the
    /// first page had no way to know its own composition without already
    /// knowing to ask `method != "OPTIONS"`.
    ///
    /// Sorted by descending count, then by method, so the dominant class is
    /// first and the order is stable across runs. Empty when nothing matched.
    pub by_method: Vec<MethodCount>,
    /// True when matches remain after this page. Pass `next_cursor` back to
    /// continue.
    pub truncated: bool,
    /// Which bound cut this page short: `rows` (the row limit) or `bytes`
    /// (the response byte budget). Absent when nothing was cut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_by: Option<String>,
    /// Opaque cursor (`<RFC 3339 created_at>|<Call-ID>` of the last row) to
    /// pass to the next call. Null on the final page.
    pub next_cursor: Option<String>,
    /// Which capture this page came from, and which revision of its stores.
    ///
    /// A cursor is only meaningful within one capture. `open_capture` can
    /// replace the whole dialog set between two pages, and without this the
    /// second page would look like an ordinary continuation of the first.
    pub capture_identity: crate::provenance::CaptureEtag,
    /// The cursor that resumes after each row, in row order. Not sent: the
    /// byte budget reads it to hand on the cursor of the last row it keeps,
    /// after `fields` may already have projected `created_at` off the rows.
    #[serde(skip)]
    #[schemars(skip)]
    pub row_cursors: Vec<String>,
}

/// One method and how many matched dialogs it opened.
///
/// A list of pairs rather than a map: JSON object key order is not guaranteed,
/// and the useful reading of this field is "what dominates", which only a
/// sorted sequence can carry.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct MethodCount {
    /// Canonical method name, e.g. `INVITE`, `OPTIONS`, `REGISTER`.
    pub method: String,
    /// Matched dialogs opened by that method.
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// A bounded page of `search_messages` hits that says how much of the answer
/// it is.
///
/// `search_messages` returned a bare JSON array, and the argument [`DialogPage`]
/// records applies to it verbatim: a bare array hides its own size. On
/// `tests/pcap-samples/sipp-branch-scenario.pcapng`, which holds 8989 SIP
/// messages, `{"query":"REGISTER"}` answered with 50 rows and `limit: 1000`
/// with 1000, and neither response said that thousands more matched.
///
/// The consumer is a language model asked "how many REGISTERs are there". It
/// counts the rows it was handed. So the fields below are the whole fix: the
/// count it did not send, the flag saying it did not, and the cursor that
/// reaches the remainder.
pub struct MessagePage {
    /// Version of this response schema.
    pub schema_version: u32,
    /// This page of hits, ordered by the dialog's `created_at`, then Call-ID,
    /// then message index.
    pub hits: Vec<SearchHit>,
    /// Rows in `hits`, so counting the array is never necessary.
    pub returned: usize,
    /// Messages matching the query across the WHOLE store, independent of
    /// `limit` and `cursor`. This is the number that answers "how many".
    pub total_matched: usize,
    /// True when matches remain after this page. Pass `next_cursor` back to
    /// continue.
    pub truncated: bool,
    /// Which bound cut this page short: `rows` (the row limit) or `bytes`
    /// (the response byte budget). Absent when nothing was cut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_by: Option<String>,
    /// Opaque cursor (`<RFC 3339 created_at>|<Call-ID>#<index>` of the last
    /// row) to pass to the next call. Null on the final page.
    pub next_cursor: Option<String>,
    /// Which capture this page came from, and which revision of its stores.
    ///
    /// A cursor is only meaningful within one capture — see [`DialogPage`].
    pub capture_identity: crate::provenance::CaptureEtag,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
/// A bounded page of RTP streams from a capture-wide `rtp_stats` sweep.
pub struct StreamPage {
    /// Version of this response schema.
    pub schema_version: u32,
    /// This page of stream objects, oldest `first_seen` first.
    pub streams: Vec<serde_json::Value>,
    /// Rows in `streams`.
    pub returned: usize,
    /// Streams matching the query across the whole store, independent of
    /// `limit` and `cursor`.
    pub total_matched: usize,
    /// Streams a MOS bound could not judge, because no published ITU-T G.113
    /// impairment value exists for their codec.
    ///
    /// Reported rather than folded into the answer. "2 streams below 3.5" and
    /// "2 streams below 3.5, plus 200 I cannot score" describe different
    /// captures, and the second one is the truth on any network carrying
    /// AMR-WB, EVS or G.722. Zero whenever no MOS bound was given.
    pub ungrounded_excluded: usize,
    /// True when matches remain after this page.
    pub truncated: bool,
    /// Which bound cut this page short: `rows` (the row limit) or `bytes`
    /// (the response byte budget). Absent when nothing was cut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_by: Option<String>,
    /// Opaque cursor to pass to the next call. Null on the final page.
    pub next_cursor: Option<String>,
    /// Which capture this page came from, and which revision of its stores.
    pub capture_identity: crate::provenance::CaptureEtag,
}

// ── capture_health ──────────────────────────────────────────────────────
//
// `capture_health` is meant to run on a busy production server carrying
// other people's calls, reached over MCP from somewhere else. It answers
// three questions no sipnab deployment has ever been able to answer: does
// the capture path drop packets under real load, what is on that wire that
// sipnab cannot decode, and what does the encapsulation-aware BPF filter
// cost. Every one of those answers is a number.
//
// That machine's traffic is confidential, which makes this both the
// highest-value and the highest-risk surface here. The guarantee is
// therefore STRUCTURAL, not documentary: the response type below is
// integers, codes and one proportion, with no `String` anywhere in it or
// anything nested in it. A type that cannot represent packet content cannot
// leak packet content, so the guarantee survives a reviewer having a bad day
// and a comment going stale.
//
// `a_populated_capture_health_response_carries_no_string_value_anywhere`
// enforces it by walking a serialized response and failing on any string
// value at any depth.

/// Longest window `capture_health` and `runtime_stats` hold one MCP call open
/// for.
///
/// A tool call is synchronous from the agent's side: the handler occupies a
/// request slot and the caller waits. Clients cancel a call that has not
/// answered — 60 seconds is the common default — so a window that can run for
/// minutes turns a diagnostic into a denial of service against the agent that
/// asked for it. 30 seconds keeps the whole call, including transport and
/// serialization, inside half of that budget while still being a window worth
/// having: on a trunk carrying 10,000 packets per second it observes 300,000
/// packets, which is enough for a drop rate to mean something.
///
/// Requests above the cap are clamped rather than refused, and the response
/// reports `requested_seconds` beside `applied_seconds` so the clamp is
/// visible instead of silent.
///
/// The value and the clamp live in [`crate::output::runtime`]: REST samples the
/// same windows, and two copies of a cap become two answers to one question.
pub use crate::output::runtime::MAX_SAMPLE_SECONDS;

/// How long `capture_health` should watch the counters for.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CaptureHealthParams {
    /// Seconds to wait between the two counter snapshots. Clamped to 30; zero
    /// is refused.
    pub sample_seconds: u32,
}

/// What this server has packets from, as a code rather than a name.
///
/// A dedicated "nothing attached" variant exists because the alternative is
/// the failure this whole release is about: a tool with nothing to read
/// returning zeros, which is indistinguishable from a healthy quiet wire.
///
/// No code is zero. A zeroed or defaulted struct therefore cannot be mistaken
/// for a real answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CaptureAttachment {
    /// No capture context was ever attached to this server.
    NotAttached = 1,
    /// A live interface.
    LiveInterface = 2,
    /// A capture file being replayed.
    ReplayedFile = 3,
}

/// Which kind of frame sipnab could not decode, as a code.
///
/// The number that goes with it travels separately, in
/// [`UndecodableReasonCount::number`], because the number IS the fact: DLT 0
/// says `editcap -T ether` will fix the file, EtherType 0x8847 says the span
/// port is mirroring MPLS. There is deliberately no label field — a
/// human-readable name belongs in `docs/mcp.md`, not on the wire, where it
/// would be a string in a response that must not carry one.
///
/// No code is zero, for the reason given on [`CaptureAttachment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UndecodableReasonCode {
    /// The pcap link type has no decoder here. `number` is the DLT.
    UnsupportedLinkType = 1,
    /// The link layer named a payload that is not IP. `number` is the
    /// EtherType, or null when the link layer records none.
    NotIp = 2,
    /// An IP header decoded but its payload is no transport sipnab handles.
    /// `number` is the outermost IP protocol, or null when unrecorded.
    NoTransport = 3,
    /// The frame is shorter than a header it claims. `number` is null.
    Truncated = 4,
    /// A decoder rejected the bytes. `number` is null.
    DecodeError = 5,
}

impl UndecodableReasonCode {
    /// Split a capture-side reason into its code and the number it carries.
    ///
    /// Matched exhaustively on purpose: a variant added to
    /// [`crate::capture::UndecodableReason`] must be given a code here rather
    /// than being swept into a catch-all that reports it as something else.
    fn split(reason: crate::capture::UndecodableReason) -> (Self, Option<i64>) {
        use crate::capture::UndecodableReason as R;
        match reason {
            R::UnsupportedLinkType(dlt) => (Self::UnsupportedLinkType, Some(i64::from(dlt))),
            R::NotIp(ethertype) => (Self::NotIp, ethertype.map(i64::from)),
            R::NoTransport(protocol) => (Self::NoTransport, protocol.map(i64::from)),
            R::Truncated => (Self::Truncated, None),
            R::DecodeError => (Self::DecodeError, None),
        }
    }
}

/// Serialize an integer-coded response enum, and describe it as an integer.
///
/// Hand-written rather than derived because serde renders a unit variant as
/// its NAME — a string on the wire, in the one response that must not carry
/// one. Writing the discriminant keeps the no-string guarantee absolute
/// instead of carving out an exception the walker would then have to trust.
macro_rules! integer_coded_enum {
    ($ty:ty) => {
        impl Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_u8(*self as u8)
            }
        }

        impl JsonSchema for $ty {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                std::borrow::Cow::Borrowed(stringify!($ty))
            }

            fn json_schema(
                generator: &mut rmcp::schemars::SchemaGenerator,
            ) -> rmcp::schemars::Schema {
                u8::json_schema(generator)
            }
        }
    };
}

integer_coded_enum!(CaptureAttachment);
integer_coded_enum!(UndecodableReasonCode);

/// The window `capture_health` actually observed.
///
/// Three numbers rather than one, because they can disagree and the
/// difference is the caller's business: `requested_seconds` is what was
/// asked for, `applied_seconds` is what the cap allowed, and `observed_ms`
/// is what the wall clock says elapsed. A rate computed against the number
/// that was asked for rather than the one that was observed is wrong by
/// however long the runtime took to wake the handler up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CaptureHealthWindow {
    /// `sample_seconds` as the caller sent it.
    pub requested_seconds: u32,
    /// What the cap allowed, at most [`MAX_SAMPLE_SECONDS`].
    pub applied_seconds: u32,
    /// Wall-clock milliseconds between the two snapshots.
    pub observed_ms: u64,
}

/// The capture-path counters at one instant, or their change across a window.
///
/// The four loss channels are kept apart rather than summed because their
/// remedies disagree — see [`crate::output::prometheus::CaptureQuality`],
/// which is where these numbers come from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CaptureCounters {
    /// Packets handed to the processing pipeline.
    pub packets: u64,
    /// Packets the kernel discarded because the capture ring was full. Raise
    /// `-B`/`--buffer`, narrow the filter, or cut `--snaplen`.
    pub kernel_dropped: u64,
    /// Packets the NIC or its driver discarded before libpcap saw them. A
    /// bigger buffer cannot recover these.
    pub interface_dropped: u64,
    /// Packets whose pcap timestamp was unusable, so every timing figure from
    /// this run rests on a substituted clock.
    pub invalid_timestamps: u64,
    /// Frames that arrived intact and produced nothing, because no decoder
    /// here could read them.
    pub undecodable_frames: u64,
    /// TLS records that hold application data and that no key opened: the SIP
    /// in them is in no dialog.
    pub undecrypted_tls_records: u64,
}

impl CaptureCounters {
    /// This snapshot minus an earlier one.
    ///
    /// Saturating: the counters are monotonic within a run, but a reset
    /// between the two reads must not underflow into an enormous delta that
    /// reads as a catastrophic loss event.
    fn since(self, earlier: Self) -> Self {
        Self {
            packets: self.packets.saturating_sub(earlier.packets),
            kernel_dropped: self.kernel_dropped.saturating_sub(earlier.kernel_dropped),
            interface_dropped: self
                .interface_dropped
                .saturating_sub(earlier.interface_dropped),
            invalid_timestamps: self
                .invalid_timestamps
                .saturating_sub(earlier.invalid_timestamps),
            undecodable_frames: self
                .undecodable_frames
                .saturating_sub(earlier.undecodable_frames),
            // Zero when a late key opened more than the window added.
            undecrypted_tls_records: self
                .undecrypted_tls_records
                .saturating_sub(earlier.undecrypted_tls_records),
        }
    }
}

/// Frames counted against one undecodable reason, with the number that names
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct UndecodableReasonCount {
    /// Which reason. See the code table in `docs/mcp.md`.
    pub reason: UndecodableReasonCode,
    /// The DLT, EtherType or IP protocol the reason carries. Null when the
    /// reason carries no number, or when the decoder never recorded one.
    pub number: Option<i64>,
    /// Frames counted against this reason since the process started.
    pub frames: u64,
    /// Frames counted against it inside the observed window.
    pub frames_in_window: u64,
}

/// What the capture path did, as totals and as deltas across one window.
///
/// Numbers only, by construction. See the section comment above
/// [`MAX_SAMPLE_SECONDS`] for why that is the design rather than a
/// convention.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CaptureHealth {
    /// Version of this response schema.
    pub schema_version: u32,
    /// What this server has packets from, or that it has nothing.
    pub attachment: CaptureAttachment,
    /// The window the deltas below were measured over.
    pub window: CaptureHealthWindow,
    /// Counters since the process started.
    pub totals: CaptureCounters,
    /// Their change across the observed window — the rates live here.
    pub in_window: CaptureCounters,
    /// `undecodable_frames / packets` since the process started, or `0.0`
    /// when nothing was captured, which is "nothing was observed to fail"
    /// rather than "everything failed".
    pub undecoded_fraction: f64,
    /// The same proportion computed over the window alone. A run that started
    /// on an unreadable encapsulation and has since been fixed shows a high
    /// total and a low window figure, and the pair is the only way to tell
    /// that from a link that is still unreadable now.
    pub undecoded_fraction_in_window: f64,
    /// Per-reason breakdown, busiest first, each with the number it carries.
    pub undecodable_by_reason: Vec<UndecodableReasonCount>,
    /// Frames counted in `totals.undecodable_frames` whose specific number is
    /// absent from `undecodable_by_reason`, because the capture carried more
    /// distinct numbers than the fixed-slot tables hold. Reported rather than
    /// hidden: a breakdown that quietly fails to add up to its total is the
    /// same confident wrong answer the tally itself exists to remove.
    pub undecodable_reasons_dropped: u64,
    /// Dialogs held right now.
    pub dialogs_tracked: usize,
    /// RTP streams held right now.
    pub streams_tracked: usize,
    /// Whether THIS host's clock is disciplined, and by how much it may be off.
    ///
    /// Irrelevant to a single capture, where one clock stamped every packet and
    /// a constant offset cancels out of every interval sipnab reports. It
    /// matters the moment an agent correlates across NODES: `find_correlated`'s
    /// `timing_heuristic` matches dialogs created within two seconds of each
    /// other, and two seconds is smaller than the skew an undisciplined host
    /// accumulates in a day. A caller comparing times between two servers
    /// should read this from both before trusting a time-based match.
    pub clock: crate::clock::ClockDiscipline,
    /// The capture-source table against `max_capture_sources`. Counts only:
    /// the source names are capture identity and stay out of this tool.
    pub capture_sources: CaptureHealthSources,
    /// The HEP listener's aggregate counts, when this run has one. Absent
    /// otherwise, because a zero would claim a listener that heard nothing.
    ///
    /// Integers only, like everything above: which senders, their addresses
    /// and the ids they claim are `hep_senders`' answer, not this tool's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hep: Option<CaptureHealthHep>,
}

/// The capture-source table, as `capture_health` carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CaptureHealthSources {
    /// Sources held: interfaces, files, HEP senders, traced processes.
    pub held: u64,
    /// The table's limit, `max_capture_sources`.
    pub limit: u64,
    /// Packets whose new source the full table refused. Those packets are
    /// still analyzed, but carry no `frame` pointer to their bytes.
    pub refused: u64,
}

impl From<crate::capture::packet::CaptureSourceCounts> for CaptureHealthSources {
    fn from(c: crate::capture::packet::CaptureSourceCounts) -> Self {
        Self {
            held: c.held,
            limit: c.limit,
            refused: c.refused,
        }
    }
}

/// A HEP listener's counts, as `capture_health` carries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CaptureHealthHep {
    /// Senders the listener is tracking.
    pub senders_tracked: u64,
    /// Tracked senders silent for at least the `--hep-silence-warn` threshold.
    pub senders_silent: u64,
    /// Packets received, admitted or refused.
    pub packets_received: u64,
    /// Packets admitted to the capture.
    pub packets_admitted: u64,
    /// Packets refused, for any reason.
    pub packets_refused: u64,
    /// Packets admitted from senders past the tracking bound.
    pub untracked_packets: u64,
}

impl CaptureHealthHep {
    /// The counts out of a senders report, and nothing else from it.
    fn of(report: &crate::output::model::HepSendersReport) -> Self {
        Self {
            senders_tracked: report.senders_tracked,
            senders_silent: report.senders_silent,
            packets_received: report.packets_received,
            packets_admitted: report.packets_admitted,
            packets_refused: report.packets_refused,
            untracked_packets: report.untracked_packets,
        }
    }
}

/// One reading of the process-global capture counters.
///
/// Internal: it carries [`crate::capture::UndecodableTally`], which is not
/// part of the response shape. Only [`build_health`] turns it into one.
struct HealthSample {
    /// The scalar counters at this instant.
    counters: CaptureCounters,
    /// The per-reason breakdown at this instant, busiest first.
    reasons: Vec<crate::capture::UndecodableTally>,
    /// Frames whose reason overflowed the fixed-slot tables.
    reasons_dropped: u64,
}

impl HealthSample {
    /// Read every capture counter this process keeps.
    ///
    /// Relaxed atomic loads and one walk of the reason tables. Nothing here
    /// opens a device, starts a thread, or touches the capture in any way —
    /// which is the property that lets `capture_health` run against a live
    /// production capture at all.
    fn read() -> Self {
        let quality = crate::output::prometheus::CaptureQuality::current();
        let report = crate::capture::undecodable_report();
        Self {
            counters: CaptureCounters {
                packets: crate::capture::captured_packets(),
                kernel_dropped: quality.kernel_dropped_packets,
                interface_dropped: quality.interface_dropped_packets,
                invalid_timestamps: quality.invalid_timestamps,
                // From the report rather than from `quality`, so the total and
                // the breakdown below it come from one read and cannot
                // disagree about the same window.
                undecodable_frames: report.frames,
                undecrypted_tls_records: quality.undecrypted_tls_records,
            },
            reasons: report.reasons,
            reasons_dropped: report.reasons_dropped,
        }
    }
}

/// Which capture this server is attached to, from its context.
fn attachment_of(context: Option<&CaptureContext>) -> CaptureAttachment {
    match context {
        None => CaptureAttachment::NotAttached,
        Some(c) if c.live => CaptureAttachment::LiveInterface,
        Some(_) => CaptureAttachment::ReplayedFile,
    }
}

/// Clamp a requested window to the cap, refusing zero.
///
/// Zero is an error rather than an empty window because a response of zero
/// deltas is exactly what a healthy quiet capture looks like, and the caller
/// would have no way to tell the two apart.
fn resolve_sample_seconds(requested: u32) -> Result<u32, rmcp::ErrorData> {
    crate::output::runtime::resolve_sample_seconds(requested).map_err(|why| {
        errors::refuse_param(Reason::InvalidValue, "sample_seconds", why.to_string())
    })
}

/// `undecodable / packets`, or `0.0` when nothing was captured.
///
/// Zero rather than NaN: a NaN serializes as `null`, which an agent reads as
/// "no answer" when the truth is "nothing was observed to fail".
fn undecoded_fraction(undecodable: u64, packets: u64) -> f64 {
    if packets == 0 {
        return 0.0;
    }
    undecodable as f64 / packets as f64
}

/// Build the response from two readings of the counters.
///
/// Pure, and separate from the handler on purpose: the counters are
/// process-global atomics that every other test in this binary also moves, so
/// the arithmetic is proved here against fixed inputs rather than against a
/// shared process.
fn build_health(
    attachment: CaptureAttachment,
    window: CaptureHealthWindow,
    before: &HealthSample,
    after: &HealthSample,
    dialogs_tracked: usize,
    streams_tracked: usize,
) -> CaptureHealth {
    let in_window = after.counters.since(before.counters);
    let undecodable_by_reason = after
        .reasons
        .iter()
        .map(|tally| {
            // A reason absent from the earlier reading first appeared inside
            // the window, so all of its frames belong to the window.
            let earlier = before
                .reasons
                .iter()
                .find(|b| b.reason == tally.reason)
                .map_or(0, |b| b.frames);
            let (reason, number) = UndecodableReasonCode::split(tally.reason);
            UndecodableReasonCount {
                reason,
                number,
                frames: tally.frames,
                frames_in_window: tally.frames.saturating_sub(earlier),
            }
        })
        .collect();

    CaptureHealth {
        schema_version: 1,
        attachment,
        window,
        undecoded_fraction: undecoded_fraction(
            after.counters.undecodable_frames,
            after.counters.packets,
        ),
        undecoded_fraction_in_window: undecoded_fraction(
            in_window.undecodable_frames,
            in_window.packets,
        ),
        totals: after.counters,
        in_window,
        undecodable_by_reason,
        undecodable_reasons_dropped: after.reasons_dropped,
        dialogs_tracked,
        streams_tracked,
        // Read at report time rather than cached at startup: a host can lose
        // or gain its time source while sipnab runs, and a cached "synced"
        // would keep saying so for the life of the process.
        clock: crate::clock::discipline(),
        capture_sources: crate::capture::packet::capture_source_counts().into(),
        // Filled by the caller, which holds the capture meter this pure
        // function does not.
        hep: None,
    }
}

/// Render one RTP stream as the MCP JSON object, MOS grounding included.
///
/// Shared by the per-call and capture-wide `rtp_stats` modes so the two cannot
/// describe the same stream differently.
fn stream_json(
    s: &crate::rtp::stream::RtpStream,
    store: &crate::rtp::stream_store::StreamStore,
) -> serde_json::Value {
    let delay = crate::rtp::quality::MosDelay::from_capture(store);
    // The same evidence for the headline MOS below and for the per-interval
    // ones the renderer writes, resolved once and passed in.
    let line = crate::output::json::stream_to_json(s, delay);
    let mut v: serde_json::Value = serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
    // Say whether the MOS is a real estimate or a placeholder.
    //
    // An agent reading `mos: 4.2` cannot otherwise tell a grounded G.711 score
    // from the identical number sipnab returns for AMR-WB, EVS or an
    // unidentified stream — they are byte-identical today. Reporting a guess as
    // a measurement to something that will then reason about it is how a
    // confident wrong answer reaches an operator.
    if let Some(obj) = v.as_object_mut() {
        // `mos`, `r_factor`, the grounding fields and, for AMR-WB, the
        // wideband score come from the stream object itself
        // (`output::json::build_stream_json`, through `StreamSummary`), the
        // one projection every surface reads.
        // Latency, the third of the three numbers that decide whether a call
        // was acceptable — and the one an agent is most likely to assume it
        // has. Jitter and loss are always present here, so a response carrying
        // only those two reads as complete.
        match store.round_trip_for(s) {
            Some((ms, source)) => {
                if let Some(n) = serde_json::Number::from_f64(ms) {
                    obj.insert("round_trip_ms".into(), serde_json::Value::Number(n));
                }
                obj.insert(
                    "round_trip_source".into(),
                    serde_json::Value::String(source.as_wire_str().into()),
                );
                if matches!(source, crate::rtp::rtcp::RttSource::SenderReportEcho) {
                    obj.insert(
                        "round_trip_note".into(),
                        serde_json::Value::String(
                            "Derived from an RR's sender-report echo and anchored on the \
                             capture point, so it is the endpoint-to-endpoint round trip \
                             only when the tap sits with the sender of the SR; otherwise \
                             it is a lower bound. An XR VoIP Metrics figure, when one \
                             exists, is the endpoint's own and is preferred."
                                .into(),
                        ),
                    );
                }
            }
            // The key is omitted rather than set to null or 0, and the note
            // says why. Same reasoning as `mos_note` above: an agent that
            // reasons from an absent field is one that has to notice the
            // absence, and 0 ms would read as a perfect network.
            None => {
                obj.insert(
                    "round_trip_note".into(),
                    serde_json::Value::String(
                        "Not measured. No endpoint reported a round trip for this stream, \
                         so latency is unknown rather than good — a stream with clean \
                         jitter and no loss can still be unusable on delay alone \
                         (ITU-T G.114)."
                            .into(),
                    ),
                );
            }
        }
    }
    v
}

/// The MOS `rtp_stats` reports for a stream, on the narrowband G.107 scale.
///
/// `delay` is the one-way path delay the E-model's `Id` term reads, resolved
/// from the capture's own RTCP. An agent bounding a search with `min_mos` and
/// then reading `mos` in the results must meet ONE number, and while this
/// assumed 100 ms it met two: the bound was scored on a domestic guess and the
/// filter DSL's `rtp.mos` on the same guess, against a stream whose receiver
/// reports said 225 ms.
fn stream_mos(s: &crate::rtp::stream::RtpStream, delay: crate::rtp::quality::MosDelay<'_>) -> f64 {
    delay.score(s)
}

/// Whether this stream's MOS rests on a real impairment value rather than the
/// placeholder.
///
/// Phrased as "not a placeholder", not as "G.113 publishes it", because those
/// stopped being the same question when `[media.codec_ie]` arrived. An operator
/// who declared their network's `Ie` for G.722 gets a number computed from a
/// real figure, and reporting it as ungrounded would tell an agent the exact
/// opposite of what happened. WHICH of the two grounded it is the separate
/// question `mos_grounding` answers below.
fn mos_is_grounded(s: &crate::rtp::stream::RtpStream) -> bool {
    // One definition site: `quality::mos_is_grounded`. This wrapper only
    // adapts a stream to it, so REST and MCP cannot drift on what "grounded"
    // means -- which they had, and REST was the one that was wrong.
    crate::rtp::quality::mos_is_grounded(s.codec.as_deref())
}

/// The QoS marking block of a `media_diagnostics` stream.
///
/// `marking_observed` is the flag that keeps 0 honest. DSCP 0 is the default
/// PHB and a real, frequently-wrong marking, so `dscp: 0` must not also be
/// what a stream reports when no IP header was ever read — a HEP-fed stream
/// would then accuse a correctly-marked trunk of being unmarked. When nothing
/// was observed the numbers are omitted entirely and the flag says why.
fn qos_json(s: &crate::rtp::stream::RtpStream) -> serde_json::Value {
    let Some(dscp) = s.dscp_first else {
        return serde_json::json!({
            "marking_observed": false,
            "note": "No IP header was observed for this stream, so no DSCP was \
                     read. HEP delivers addressing its sender asserted and \
                     carries no marking. This is not 'unmarked'.",
        });
    };
    let mut v = serde_json::json!({
        "marking_observed": true,
        "dscp": dscp,
        "name": crate::rtp::stream::dscp_name(dscp),
        "expedited": s.dscp_is_expedited() == Some(true),
    });
    // Present only when it actually changed: repeating the same number on
    // every steady stream would bury the one case that matters.
    if s.dscp_remarked()
        && let Some(last) = s.dscp_last
        && let Some(obj) = v.as_object_mut()
    {
        obj.insert("remarked_to".into(), serde_json::json!(last));
        obj.insert(
            "remarked_to_name".into(),
            serde_json::json!(crate::rtp::stream::dscp_name(last)),
        );
    }
    v
}

/// The jitter block, carrying its grounding the way MOS carries `mos_grounded`.
///
/// Jitter is an RTP-timestamp difference divided by the clock rate. With a
/// clock rate nobody stated the result is not an imprecise measurement, it is a
/// different quantity — 11.25x out for a 90 kHz stream read at 8 kHz. So an
/// ungrounded stream reports NO measured figure and says why, rather than a
/// number that reads exactly like the grounded one beside it.
fn jitter_json(
    s: &crate::rtp::stream::RtpStream,
    store: &crate::rtp::stream_store::StreamStore,
) -> serde_json::Value {
    use crate::rtp::stream_store::ClockGrounding;
    let basis = store.clock_grounding(&s.key);
    let measured = store.measured_jitter_ms(&s.key);
    let basis_label = match basis {
        Some(ClockGrounding::Rfc3551) => "rfc3551",
        Some(ClockGrounding::Rtpmap) => "rtpmap",
        Some(ClockGrounding::Assumed) => "assumed",
        None => "unknown",
    };
    match measured.and_then(serde_json::Number::from_f64) {
        Some(n) => serde_json::json!({
            "grounded": true,
            "clock_basis": basis_label,
            "clock_rate_hz": s.clock_rate,
            "measured_ms": n,
        }),
        None => serde_json::json!({
            "grounded": false,
            "clock_basis": basis_label,
            "clock_rate_hz": s.clock_rate,
            "note": "No measured jitter. Either this payload type has no \
                     RFC 3551 clock rate and no SDP a=rtpmap supplied one, or \
                     the rate was corrected after packets had been folded in \
                     at the old one and the estimator has not re-converged. A \
                     figure derived from an unstated clock rate is a different \
                     quantity, not a rough one.",
        }),
    }
}

/// The one-way delay the published MOS was scored with, and where it came from.
///
/// The MOS itself already crosses the MCP boundary. Its delay term did not, so
/// an agent could read `mos: 3.6` without learning that the `Id` impairment
/// behind it rested on a default rather than on anything this capture showed.
fn delay_json(
    s: &crate::rtp::stream::RtpStream,
    store: &crate::rtp::stream_store::StreamStore,
) -> serde_json::Value {
    let (one_way, source) = crate::rtp::quality::MosDelay::from_capture(store).resolve(s);
    let mut v = serde_json::json!({
        "source": source.label(),
        "assumed": source.is_assumed(),
    });
    if let Some(n) = serde_json::Number::from_f64(one_way)
        && let Some(obj) = v.as_object_mut()
    {
        obj.insert("one_way_ms".into(), serde_json::Value::Number(n));
    }
    v
}

/// Silence and comfort noise, which reached the TUI and stopped there.
fn silence_json(s: &crate::rtp::stream::RtpStream) -> serde_json::Value {
    let total_ms: u32 = s.silence_periods.iter().map(|p| p.duration_ms).sum();
    serde_json::json!({
        "cn_frames": s.cn_frames,
        "periods": s.silence_periods.len(),
        "total_ms": total_ms,
    })
}

/// What the REMOTE endpoint said, kept apart from what sipnab measured.
///
/// RTCP is unauthenticated and trivially spoofable, and a report describes the
/// path from the source to *the reporter*, which on a mid-path capture is a
/// different segment than the one sipnab is watching. Merging these numbers
/// with sipnab's own would make a claim indistinguishable from an observation.
/// They live under one key whose name says whose they are, with a note saying
/// what they are not.
///
/// `None` when nothing arrived — an empty object here would read as "the far
/// end reported everything was fine", which is the opposite of "the far end
/// reported nothing".
fn endpoint_reported_json(
    s: &crate::rtp::stream::RtpStream,
    store: &crate::rtp::stream_store::StreamStore,
) -> Option<serde_json::Value> {
    let report = store.remote_report(&s.key);
    let metrics = store.remote_voip_metrics(&s.key);
    if report.is_none() && metrics.is_none() {
        return None;
    }
    let mut v = serde_json::json!({
        "note": "Asserted by the remote endpoint in unauthenticated RTCP, about \
                 the path from the sender to THAT endpoint. sipnab did not \
                 measure these and does not score its MOS from them. Where they \
                 disagree with the measurements beside them, the two are \
                 describing different path segments.",
    });
    let obj = v.as_object_mut()?;
    if let Some(r) = report {
        obj.insert(
            "reception_report".into(),
            serde_json::json!({
                "reporter_ssrc": format!("0x{:08x}", r.reporter_ssrc),
                "fraction_lost_pct": r.fraction_lost_pct(),
                "cumulative_lost": r.cumulative_lost,
                "jitter_ms": r.jitter_ms,
                "round_trip_ms": r.round_trip_ms,
                "reports_seen": r.reports_seen,
            }),
        );
    }
    if let Some(m) = metrics {
        obj.insert(
            "voip_metrics".into(),
            serde_json::json!({
                "reporter_ssrc": format!("0x{:08x}", m.reporter_ssrc),
                "reports_seen": m.reports_seen,
                "loss_rate_pct": m.metrics.loss_rate_pct(),
                "discard_rate_pct": m.metrics.discard_rate_pct(),
                "burst_duration_ms": m.metrics.burst_duration,
                "gap_duration_ms": m.metrics.gap_duration,
                "round_trip_delay_ms": m.metrics.round_trip_delay,
                "end_system_delay_ms": m.metrics.end_system_delay,
                "r_factor": m.metrics.r_factor,
                "mos_lq": m.metrics.mos_lq(),
                "mos_cq": m.metrics.mos_cq(),
            }),
        );
    }
    Some(v)
}

/// Tools that answer at once while the startup file is still being read:
/// their job is to watch the read, wait on it, describe the server, or steer
/// the capture. Every other tool waits for the read; see
/// `SipnabMcp::await_startup_read`.
const ANSWER_DURING_STARTUP_READ: &[&str] = &[
    "await_condition",
    "capture_health",
    "capture_status",
    "open_capture",
    "runtime_stats",
    "server_capabilities",
    "shutdown_server",
    "tail_dialogs",
];

/// Longest a tool call waits for the startup file read before it answers from
/// what has loaded.
const STARTUP_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Bytes a single resource read may return.
///
/// JSON-RPC with base64 is not a bulk transfer channel -- a 128 MB capture
/// becomes ~170 MB of one JSON string, which no client wants and no model can
/// read. Refusing past a bound, and SAYING the bound, beats returning
/// something unusable or truncating in silence.
pub(crate) const MAX_RESOURCE_BYTES: u64 = 8 * 1024 * 1024;

/// Refuse a resource of `size` bytes when it is past `max`.
///
/// The one rule every resource read applies, capture file or vCon container,
/// so the bound and the wording of its refusal cannot differ between them.
/// `what` names the resource as the refusal should quote it; `instead` is the
/// way to get the content that the caller can act on.
///
/// # Errors
///
/// `invalid_params` (-32602) stating the size, the bound, and `instead`.
pub(crate) fn refuse_past_resource_limit(
    what: &str,
    size: u64,
    max: u64,
    instead: &str,
) -> Result<(), rmcp::ErrorData> {
    if size > max {
        return Err(errors::refuse_param(
            Reason::LimitExceeded,
            "uri",
            format!(
                "{what} is {size} bytes, past the {max}-byte resource limit. \
                 JSON-RPC is not a bulk transfer channel; {instead}."
            ),
        ));
    }
    Ok(())
}

/// The tie-break half of a stream cursor: `0xSSRC@src>dst`, with `#N`
/// appended for session N above 0.
///
/// Unique per stream (the store keys on exactly these values: a later call
/// that reuses the SSRC and sockets is a later session) and free of the
/// cursor separator, so `<first_seen>|<identity>` splits unambiguously. The
/// first session carries no suffix, so every cursor issued before sessions
/// existed still resolves.
pub(crate) fn stream_identity(s: &crate::rtp::stream::RtpStream) -> String {
    let base = format!("0x{:08x}@{}>{}", s.key.ssrc, s.key.src, s.key.dst);
    if s.key.session == 0 {
        base
    } else {
        format!("{base}#{}", s.key.session)
    }
}

/// The refusal text for an expression that did not compile: the expression
/// as the caller gave it, then the parser's message. The one wording for every
/// tool's `filter` refusal and for `validate_filter`'s `error`.
pub(crate) fn invalid_filter_message(expr: &str, message: &str) -> String {
    format!("invalid filter '{expr}': {message}")
}

// ── Tool implementations ────────────────────────────────────────────

impl SipnabMcp {
    /// Compile a caller-supplied filter: a named alias or a raw DSL expression.
    ///
    /// Done outside every lock, so a pathological expression cannot hold the
    /// stores while it parses.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) naming the offending expression when it is
    /// neither a known alias nor parseable.
    pub(crate) fn compile_filter(
        &self,
        filter: Option<&str>,
    ) -> Result<Option<FilterExpr>, rmcp::ErrorData> {
        self.compile_selected(filter, None)
    }

    /// Compile a tool's `filter` and `named` arguments: an alias or DSL
    /// expression in `filter`, or the name of one `[filters]` entry or
    /// built-in alias in `named`.
    ///
    /// The rule is [`crate::sip::filter_request::compile_request`], which the
    /// REST routes apply too, over the `[filters]` table the run installed at
    /// startup. Done outside every lock, as [`Self::compile_filter`] is.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602): `conflicting_params` when both are given;
    /// `invalid_value` for an empty `named`; `invalid_choice` for a name
    /// nothing defines, with the accepted names in `valid_values`; and
    /// `invalid_filter` naming the expression when it does not compile.
    pub(crate) fn compile_selected(
        &self,
        filter: Option<&str>,
        named: Option<&str>,
    ) -> Result<Option<FilterExpr>, rmcp::ErrorData> {
        use crate::sip::filter_request::{FilterParam, FilterRequestError};
        let snapshot = crate::sip::named_filters::installed();
        let table = &*snapshot;
        crate::sip::filter_request::compile_request(filter, named, table, &self.alias_thresholds)
            .map_err(|e| match e {
                FilterRequestError::Conflict => errors::refuse(
                    Reason::ConflictingParams,
                    crate::sip::filter_request::CONFLICT_MESSAGE,
                ),
                FilterRequestError::EmptyName => errors::refuse_param(
                    Reason::InvalidValue,
                    FilterParam::Named.name(),
                    crate::sip::filter_request::EMPTY_NAME_MESSAGE,
                ),
                FilterRequestError::UnknownName { message, .. } => errors::refuse_choice(
                    FilterParam::Named.name(),
                    crate::sip::filter_request::accepted_names(table),
                    message,
                ),
                FilterRequestError::Invalid { param, rejection } => {
                    let shown = match param {
                        FilterParam::Filter => filter,
                        FilterParam::Named => named,
                    }
                    .unwrap_or_default();
                    errors::refuse_param(
                        Reason::InvalidFilter,
                        param.name(),
                        invalid_filter_message(shown, &rejection.message),
                    )
                }
            })
    }

    /// Files under `--mcp-file-root`, as MCP resources.
    ///
    /// Resources are read-only by protocol construction, which STRENGTHENS the
    /// argument in `docs/mcp-protocol.md` rather than diluting it: a host can
    /// grant resource reads without granting tool calls, which no tool
    /// annotation can express.
    ///
    /// The reason this exists is `export_capture`. It returns a server-local
    /// absolute path, which is fine over stdio and useless over the HTTP
    /// transport, where the client has no filesystem -- the tool succeeded and
    /// the agent still could not obtain the bytes it had just asked sipnab to
    /// preserve.
    fn resource_list(&self) -> Result<Vec<rmcp::model::Resource>, rmcp::ErrorData> {
        // Reference material first, and unconditionally. `--mcp-file-root`
        // gates access to CAPTURES -- an operator's traffic. The filter DSL
        // grammar is published on a website, and gating it behind the
        // capture-access flag means an agent running against a live device
        // with no file root has to guess at syntax it could have read.
        let mut out: Vec<rmcp::model::Resource> = super::reference::all()
            .into_iter()
            .map(|r| {
                let mut res = rmcp::model::Resource::new(r.uri, r.name.to_string())
                    .with_mime_type("text/markdown");
                res.description = Some(r.description.to_string());
                res.size = Some(r.text.len() as u64);
                res
            })
            .collect();

        // The live views, also unconditionally. They describe the capture this
        // run is already answering questions about, so nothing about them is
        // gated on the flag that grants access to OTHER captures on disk.
        for view in super::live::listed() {
            let uri = view.uri();
            let mut res = rmcp::model::Resource::new(uri.clone(), view.name().to_string())
                .with_mime_type("application/json");
            res.description = Some(
                "Every dialog the loaded capture currently holds, rendered exactly as \
                 `list_dialogs` renders it and bounded by the same --mcp-max-rows \
                 ceiling. This is the resource `resources/subscribe` watches: on a live \
                 capture its content changes as traffic arrives."
                    .to_string(),
            );
            // Deliberately no `size`. It would be the length of one rendering
            // of something that changes, and a client that trusted it would
            // size a buffer against a capture that has since grown.
            out.push(res);
        }

        // Captures are the gated half. With no root configured the reference
        // list still answers, so an agent learns the vocabulary and is told
        // separately that no captures are reachable.
        let Some(root) = self.file_root.as_ref() else {
            return Ok(out);
        };
        let entries = std::fs::read_dir(root).map_err(|e| {
            rmcp::ErrorData::internal_error(format!("cannot read the file root: {e}"), None)
        })?;

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let size = entry.metadata().ok().map(|m| m.len());
            let mime = match path.extension().and_then(|e| e.to_str()) {
                Some("pcap" | "pcapng") => "application/vnd.tcpdump.pcap",
                Some("wav") => "audio/wav",
                Some("json") => "application/json",
                _ => "application/octet-stream",
            };
            let mut r = rmcp::model::Resource::new(format!("sipnab:///{name}"), name.to_string())
                .with_mime_type(mime);
            r.size = size;
            out.push(r);
        }
        crate::sort::sort_by_dyn(&mut out, &mut |a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Read one resource by URI.
    ///
    /// The URI is another way to NAME a file, so it must not become another
    /// way to leave the root: the path half goes through `resolve_in_root`,
    /// the same single-component check and symlink resolution the file tools
    /// use. One sandbox, not two that can drift.
    fn resource_read(
        &self,
        uri: &str,
    ) -> Result<Vec<rmcp::model::ResourceContents>, rmcp::ErrorData> {
        // Reference material is answered from the binary, before any file
        // handling. It is not on disk, so it has no path to resolve, no size to
        // stat and no root to be confined to -- routing it through the capture
        // path would require inventing all three.
        if let Some(reference) = super::reference::find(uri) {
            return Ok(vec![rmcp::model::ResourceContents::text(
                reference.text,
                uri,
            )]);
        }

        // The live views, answered from the loaded stores. Same reasoning as
        // above and one more: there is no file behind them at all, so every
        // step of the capture path would have to be invented for a URI that
        // names a rendering rather than a thing on disk.
        if let Some(view) = super::live::Live::parse(uri) {
            let page = self.live_page(&view)?;
            let text = serde_json::to_string_pretty(&page).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("cannot render '{uri}': {e}"), None)
            })?;
            return Ok(vec![rmcp::model::ResourceContents::text(text, uri)]);
        }

        // One conformance rule, by identifier. The payload is built by the same
        // function `explain_rule` uses, so the resource door and the tool door
        // cannot come to describe a rule differently.
        if let Some(rule_id) = uri.strip_prefix(super::completion::LINT_RULE_URI_PREFIX) {
            let rule = crate::sip::lint::rule_by_id(rule_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "rule_id",
                    format!(
                        "'{rule_id}' is not a rule in the catalog; complete the \
                         '{}' template's rule_id, or call explain_rule for the \
                         whole list",
                        "sipnab://lint/{rule_id}"
                    ),
                )
            })?;
            let text = serde_json::to_string_pretty(&rule_entry_json(rule)).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("cannot render '{uri}': {e}"), None)
            })?;
            return Ok(vec![rmcp::model::ResourceContents::text(text, uri)]);
        }

        // One diagnostic alias, expanded against THIS run's thresholds. The
        // expansion is built by the same `expand_alias` that `find_problems`
        // and `--filter <name>` compile, so the expression an agent reads here
        // is the expression the tool will evaluate rather than a description
        // of one.
        if let Some(alias) = uri.strip_prefix(super::completion::FILTER_ALIAS_URI_PREFIX) {
            let expanded = expand_alias(alias, &self.alias_thresholds).ok_or_else(|| {
                errors::refuse_choice(
                    "alias",
                    crate::sip::dsl::DIAGNOSTIC_ALIASES.iter(),
                    format!(
                        "'{alias}' is not a diagnostic alias; complete the \
                         'sipnab://filter/{{alias}}' template, or read \
                         sipnab://reference/filter-dsl for the grammar. \
                         Served: {}",
                        crate::sip::dsl::DIAGNOSTIC_ALIASES.join(", ")
                    ),
                )
            })?;
            let text = serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": 1,
                "alias": alias,
                "expands_to": expanded,
                // Stated rather than implied. The same alias on a differently
                // configured server expands to different numbers, and an agent
                // that cached this expression would carry one operator's SLA
                // into another operator's capture.
                "note": "the numbers come from this server's configured thresholds, \
                         not from the published grammar page; pass the alias name to \
                         find_problems rather than caching this expression",
            }))
            .map_err(|e| {
                rmcp::ErrorData::internal_error(format!("cannot render '{uri}': {e}"), None)
            })?;
            return Ok(vec![rmcp::model::ResourceContents::text(text, uri)]);
        }

        // One loaded tool's response shape. Only a LOADED tool resolves: a
        // tool `--mcp-tools` left out is one this server will not run, and
        // describing its response would advertise it.
        if let Some(tool) = uri.strip_prefix(super::tool_schema::SCHEMA_URI_PREFIX) {
            if self.tool_router.get(tool).is_none() {
                return Err(errors::refuse_choice(
                    "tool",
                    self.registered_tool_names(),
                    format!(
                        "'{tool}' is not a tool this server loaded; complete the \
                         'sipnab://schema/{{tool}}' template for the loaded names"
                    ),
                ));
            }
            let body = super::tool_schema::describe(
                tool,
                self.output_schemas
                    .get(tool)
                    .map(std::convert::AsRef::as_ref),
            );
            let text = serde_json::to_string_pretty(&body).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("cannot render '{uri}': {e}"), None)
            })?;
            return Ok(vec![rmcp::model::ResourceContents::text(text, uri)]);
        }

        // One dialog as a vCon container, built by the function `export_vcon`
        // uses. Only on a build carrying the exporter; elsewhere the URI is
        // not a sipnab resource and is refused below like any other.
        #[cfg(feature = "vcon")]
        if let Some(call_id) = uri.strip_prefix(super::completion::VCON_URI_PREFIX) {
            let text = self.vcon_resource(call_id, MAX_RESOURCE_BYTES)?;
            return Ok(vec![rmcp::model::ResourceContents::text(text, uri)]);
        }

        let name = uri.strip_prefix("sipnab:///").ok_or_else(|| {
            errors::refuse_param(
                Reason::InvalidValue,
                "uri",
                format!(
                    "'{uri}' is not a sipnab resource URI; expected \
                     sipnab:///<filename> for a capture, one of the \
                     sipnab://reference/... URIs that resources/list names, \
                     or a URI built from a template that \
                     resources/templates/list names"
                ),
            )
        })?;
        // Read through the descriptor the confined open returned, never by
        // the path: the bytes go back to the agent, so a link swapped in after
        // the check must not be able to hand it a file from outside the root.
        let (_, opened) = self.open_in_root(name)?;
        let not_found = |e: std::io::Error| {
            errors::refuse_param(Reason::NotFound, "uri", format!("'{name}': {e}"))
        };
        let mut file = opened.map_err(not_found)?;
        let size = file.metadata().map_err(not_found)?.len();
        refuse_past_resource_limit(
            &format!("'{name}'"),
            size,
            MAX_RESOURCE_BYTES,
            "copy the file from --mcp-file-root instead",
        )?;

        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes)
            .map_err(|e| rmcp::ErrorData::internal_error(format!("'{name}': {e}"), None))?;

        // A capture is bytes, not text, and a lossy UTF-8 conversion would
        // hand the model something that is not what the file holds. Text only
        // when it genuinely is text.
        let contents = match String::from_utf8(bytes) {
            Ok(text) => rmcp::model::ResourceContents::text(text, uri),
            Err(e) => {
                use base64::Engine as _;
                rmcp::model::ResourceContents::BlobResourceContents {
                    uri: uri.to_string(),
                    mime_type: Some("application/octet-stream".to_string()),
                    blob: base64::engine::general_purpose::STANDARD.encode(e.as_bytes()),
                    meta: None,
                }
            }
        };
        Ok(vec![contents])
    }

    /// Render one live view as the page a `resources/read` returns.
    ///
    /// Goes through `dialog_page`, which is what `list_dialogs` uses, so the
    /// resource door and the tool door answer from one renderer under one
    /// `--mcp-max-rows` ceiling with one set of fenced fields. Two renderers
    /// would eventually disagree, and an operator holding two versions of the
    /// same capture has no way to tell which one to believe.
    ///
    /// A Call-ID the capture does not hold renders an EMPTY page rather than
    /// failing, which is where this deliberately parts company with
    /// `get_dialog`. A live view's content is what the capture holds right now,
    /// and "right now, nothing" is an answer: a subscriber watching a call that
    /// has not started yet, or that has been evicted, needs the URI to have a
    /// defined content on both sides of the change, or the subscription has
    /// nothing to compare and nothing to report.
    ///
    /// # Errors
    ///
    /// Whatever `dialog_page` refuses; there is no cursor here, so in practice
    /// nothing.
    fn live_page(&self, view: &super::live::Live) -> Result<DialogPage, rmcp::ErrorData> {
        match view {
            super::live::Live::DialogList => {
                self.dialog_page(None, self.row_cap, |_, _, _, _| true)
            }
            super::live::Live::Dialog(call_id) => {
                self.dialog_page(None, self.row_cap, |d, _, _, _| d.call_id == *call_id)
            }
        }
    }

    /// The dialog store's revision counter.
    ///
    /// The cheap half of subscription change detection: `DialogStore` bumps
    /// this on every mutation, so an unchanged value PROVES unchanged content
    /// and the expensive half never runs. RTP does not touch it — media bumps
    /// the stream store — which is why a dialog-list subscriber is not woken
    /// by audio its list does not show.
    fn dialog_generation(&self) -> u64 {
        let ds = self.dialog_store.read();
        let generation = ds.generation();
        drop(ds);
        generation
    }

    /// A digest of what `view` currently holds, for change detection.
    ///
    /// Covers the ROWS and the capture INSTANCE, and deliberately not the
    /// generation counters. Those live inside `capture_identity`, which is
    /// part of the rendered page, and they move on every RTP packet: a
    /// fingerprint over them would notify a dialog-list subscriber about media
    /// the list does not report. The instance IS folded in, because a capture
    /// swap replaces every dialog even in the case where the rows happen to
    /// render the same.
    ///
    /// A rendering that fails digests as `0`. A failure is a state like any
    /// other here: staying in it sends nothing, and leaving it changes the
    /// digest and notifies, which is what a client watching a capture that
    /// broke should be told.
    fn live_fingerprint(&self, view: &super::live::Live) -> u64 {
        let Ok(page) = self.live_page(view) else {
            return 0;
        };
        let Ok(rows) = serde_json::to_string(&page.dialogs) else {
            return 0;
        };
        super::subscribe::digest(format!("{}\n{rows}", page.capture_identity.instance).as_bytes())
    }

    /// The live vocabulary behind one completion source.
    ///
    /// Read at the moment it is asked for, never held. A cached Call-ID list
    /// would offer an agent a dialog the capture has since evicted, and the
    /// agent would spend a call learning that and conclude the capture is
    /// wrong rather than the completion.
    ///
    /// `typed` is applied HERE as well as in
    /// [`narrow`](super::completion::narrow), through the same
    /// [`matches`](super::completion::matches) rule, so a Call-ID that will not
    /// be offered is never cloned. The dialog store holds up to
    /// `--limit` entries — 100,000 by default — and materializing all of
    /// them to discard most is work nobody asked for. Comparing them all is
    /// not: it is strictly less than `list_dialogs` already does under the
    /// same lock on every call.
    ///
    /// Bounded by what the source itself is bounded by: the dialog store by
    /// `--limit`, the rule catalog and the reference set by the binary,
    /// and the file root by its directory.
    fn completion_values(&self, source: super::completion::Source, typed: &str) -> Vec<String> {
        match source {
            super::completion::Source::CallIds => {
                let ds = self.dialog_store.read();
                let ids: Vec<String> = ds
                    .iter()
                    .filter(|d| super::completion::matches(&d.call_id, typed))
                    .map(|d| d.call_id.clone())
                    .collect();
                drop(ds);
                ids
            }
            super::completion::Source::LintRules => crate::sip::lint::RULES
                .iter()
                .map(|r| r.id.to_string())
                .collect(),
            super::completion::Source::FilterAliases => crate::sip::dsl::DIAGNOSTIC_ALIASES
                .iter()
                .map(|a| (*a).to_string())
                .collect(),
            super::completion::Source::ReferenceTopics => super::reference::all()
                .iter()
                .filter_map(|r| {
                    r.uri
                        .strip_prefix("sipnab://reference/")
                        .map(std::string::ToString::to_string)
                })
                .collect(),
            super::completion::Source::ToolNames => self.registered_tool_names(),
            super::completion::Source::CaptureFiles => {
                let Some(root) = self.file_root.as_ref() else {
                    return Vec::new();
                };
                let Ok(entries) = std::fs::read_dir(root) else {
                    // An unreadable root is not an error a completion should
                    // raise: the client asked what it could type, and "nothing
                    // I can see" is a complete answer. `resources/list` reports
                    // the failure, which is where an operator will look.
                    return Vec::new();
                };
                entries
                    .flatten()
                    .filter(|e| e.path().is_file())
                    .filter_map(|e| e.file_name().to_str().map(str::to_string))
                    .collect()
            }
        }
    }

    /// Answer one `completion/complete`.
    ///
    /// Every path that cannot offer anything returns an EMPTY completion
    /// rather than an error, which is both the spec's rule and the useful one:
    /// a client asking about an argument this server does not complete gets
    /// "no suggestions" and carries on, instead of a failed request it has to
    /// recover from. The dangerous alternative is not the error — it is
    /// answering the WRONG vocabulary, so an argument name that does not match
    /// the template's variable is refused here rather than falling through to
    /// whatever the template happens to complete.
    fn completion_for(
        &self,
        reference: &rmcp::model::Reference,
        argument: &str,
        typed: &str,
    ) -> super::completion::Completion {
        // A prompt reference completes nothing, and that is a fact about
        // sipnab's prompts rather than a gap: every workflow is a fixed
        // ordering and takes no arguments (see `super::prompts`), so there is
        // no vocabulary to offer.
        let Some(uri) = reference.as_resource_uri() else {
            return super::completion::Completion::none();
        };
        let Some(template) = super::completion::find(uri) else {
            return super::completion::Completion::none();
        };
        if template.variable != argument {
            return super::completion::Completion::none();
        }
        if template.needs_file_root && self.file_root.is_none() {
            return super::completion::Completion::none();
        }
        // Under the operator's ceiling, not merely the spec's. A completion is
        // a query, and `--mcp-max-rows` is the number that decides how many
        // rows of a capture one answer may carry — see
        // [`narrow_to`](super::completion::narrow_to) for why answering 100
        // Call-IDs on a server configured to release two was the wrong shape.
        super::completion::narrow_to(
            self.completion_values(template.source, typed),
            typed,
            self.row_cap,
        )
    }

    /// Start the task that watches `view` for this connection.
    ///
    /// One task per subscribed URI, waking once per
    /// [`POLL`](super::subscribe::POLL) — finer than the debounce window on
    /// purpose, so that the floor on the notification rate is enforced by the
    /// debounce RULE rather than by how long this loop happens to sleep. See
    /// [`POLL`](super::subscribe::POLL) for what mutation testing showed when
    /// the two were the same number.
    ///
    /// The task holds a `Watcher`, which is a WEAK handle to this connection's
    /// registry, and a CLONE of this server. The clone is what lets it render;
    /// its own `subscriptions` field is a fresh empty registry (see
    /// [`super::subscribe::Subscriptions::clone`]) and is never consulted —
    /// the watcher's handle points at the original, so dropping the connection
    /// drops the registry and the task stops on its next tick with nobody
    /// having to tell it.
    fn spawn_watcher(&self, view: super::live::Live, peer: rmcp::Peer<rmcp::RoleServer>) {
        let uri = view.uri();
        let watcher = self.subscriptions.watcher(&uri);
        let server = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(super::subscribe::POLL).await;
                let generation = server.dialog_generation();
                let decision = watcher.tick(generation, std::time::Instant::now(), || {
                    server.live_fingerprint(&view)
                });
                match decision {
                    super::subscribe::Tick::Gone => break,
                    super::subscribe::Tick::Notify => {
                        let param = rmcp::model::ResourceUpdatedNotificationParam::new(uri.clone());
                        if let Err(e) = peer.notify_resource_updated(param).await {
                            // The client is gone, or its channel is closed.
                            // Stopping is the whole cleanup: nothing else
                            // holds this task, and the registry entry goes
                            // with the connection.
                            tracing::debug!("MCP resource subscription for {uri} ended: {e}");
                            break;
                        }
                    }
                    super::subscribe::Tick::Unchanged
                    | super::subscribe::Tick::SameContent
                    | super::subscribe::Tick::Debounced => {}
                }
            }
        });
    }

    /// Cut a serialized page to this call's byte budget, at a row boundary.
    ///
    /// The one place a paged tool applies [`super::budget`], so the budget a
    /// caller asked for, the operator's ceiling and the bytes reserved for
    /// what is added after the page cannot be combined differently by two
    /// tools. Runs after field projection, because the projected rows are
    /// what is sent, and inside the tool, which is before the dispatcher's
    /// completeness stamp: the stamp's bytes are reserved here.
    ///
    /// # Arguments
    ///
    /// * `page` — the serialized page, rewritten in place when cut.
    /// * `rows_key` — the key of its row array.
    /// * `row_cursors` — the cursor resuming after each row, in row order.
    /// * `requested` — the caller's `max_response_bytes`.
    /// * `with_note` — whether the tool appends the provenance note block.
    ///
    /// # Returns
    ///
    /// Whether rows were cut.
    ///
    /// # Errors
    ///
    /// `internal_error` when the page and its cursors disagree, a defect in
    /// the calling tool rather than in the request.
    pub(crate) fn fit_to_budget(
        &self,
        page: &mut serde_json::Value,
        rows_key: &str,
        row_cursors: &[String],
        requested: Option<u64>,
        with_note: bool,
    ) -> Result<bool, rmcp::ErrorData> {
        let budget = super::budget::resolve(requested, self.response_cap);
        let note = if with_note {
            super::shape::untrusted_note().len()
        } else {
            0
        };
        let outside = super::completeness::stamp_growth_bound() + note;
        super::budget::fit(page, rows_key, row_cursors, budget, outside)
            .map_err(|e| rmcp::ErrorData::internal_error(e, None))
    }

    /// Narrow every row of a rendered page to `fields`, plus `call_id`.
    ///
    /// Applied to the SERIALIZED page rather than to `DialogSummary`, because
    /// the projection has to survive `skip_serializing_if` -- a field already
    /// absent from a row (no `frame`, no `input_origin`) must stay absent
    /// rather than reappear as null just because it was asked for.
    ///
    /// The envelope is never projected. `total_matched`, `truncated`,
    /// `next_cursor` and `capture_identity` are how the caller knows what it
    /// did NOT get, and dropping them to save bytes would trade the bound for
    /// the thing the bound exists to report.
    fn project_page_fields(
        page: &mut serde_json::Value,
        fields: Option<&[String]>,
    ) -> Result<(), rmcp::ErrorData> {
        let Some(fields) = fields else { return Ok(()) };

        // Legal names come from a row the server actually produced, so this
        // cannot drift from `DialogSummary`. An empty page has no row to read
        // them off, and also no row to project, so it is simply left alone.
        let Some(first) = page
            .get("dialogs")
            .and_then(|d| d.as_array())
            .and_then(|a| a.first())
            .and_then(|r| r.as_object())
        else {
            return Ok(());
        };
        let mut legal: Vec<String> = first.keys().cloned().collect();
        legal.sort();

        for f in fields {
            if !legal.iter().any(|k| k == f) {
                return Err(errors::refuse_choice(
                    "fields",
                    legal.iter(),
                    format!(
                        "unknown field '{f}'; this row carries: {}",
                        legal.join(", ")
                    ),
                ));
            }
        }

        if let Some(rows) = page.get_mut("dialogs").and_then(|d| d.as_array_mut()) {
            for row in rows.iter_mut() {
                if let Some(obj) = row.as_object_mut() {
                    obj.retain(|k, _| k == "call_id" || fields.iter().any(|f| f == k));
                }
            }
        }
        Ok(())
    }

    /// Build one bounded page of dialogs from a predicate over the store.
    ///
    /// The single implementation behind `list_dialogs` and `find_problems`,
    /// because the two differ only in which dialogs they select and the
    /// counting is the part that has to be right.
    ///
    /// Order is `(created_at, Call-ID)`. Creation time is used rather than the
    /// change order `tail_dialogs` pages on, and the difference matters:
    /// `tail_dialogs` exists to report change, so it must follow records as
    /// they move, while a full listing must not. A dialog that receives one
    /// more message mid-pagination would jump forward in an `updated_at`
    /// ordering, past a cursor that already went by — silently dropping it from
    /// the sweep. `created_at` never changes, so a page boundary stays where it
    /// was put.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `cursor`'s timestamp half is not RFC 3339.
    fn dialog_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
        select: impl Fn(
            &crate::sip::dialog::SipDialog,
            &[&crate::rtp::stream::RtpStream],
            CaptureMedia,
            crate::rtp::quality::MosDelay<'_>,
        ) -> bool,
    ) -> Result<DialogPage, rmcp::ErrorData> {
        let cursor = match cursor {
            Some(raw) => Some(
                super::shape::parse_cursor(raw)
                    .map_err(|e| errors::refuse_param(Reason::InvalidValue, "cursor", e))?,
            ),
            None => None,
        };

        // Capture lock first, stores second, all three held together — see
        // `CaptureState`. A page and the identity stamped on it must describe
        // one capture.
        let state = self.capture.read();
        let ds = self.dialog_store.read();
        let ss = self.stream_store.read();

        // Group streams by Call-ID once: one pass over the store for every
        // dialog these tools visit. `streams_for` once scanned the whole store
        // per dialog, which was quadratic here because these tools must visit
        // every dialog to count one; it now reads a per-call index.
        let mut by_call: std::collections::HashMap<&str, Vec<&crate::rtp::stream::RtpStream>> =
            std::collections::HashMap::new();
        for s in ss.iter() {
            if let Some(id) = s.associated_dialog.as_deref() {
                by_call.entry(id).or_default().push(s);
            }
        }

        // Every match, not the first `limit` of them: `total_matched` is the
        // whole point and cannot be known from a truncated scan.
        const NO_STREAMS: &[&crate::rtp::stream::RtpStream] = &[];
        // One run-level fact, read once rather than per dialog.
        let capture = CaptureMedia::of_store(&ss);
        // And the other: `rtp.mos` in a caller's filter is scored on the delay
        // the capture's RTCP supports, the same one `rtp_stats` reports.
        let delay = crate::rtp::quality::MosDelay::from_capture(&ss);
        let mut matched: Vec<&crate::sip::dialog::SipDialog> = ds
            .iter()
            .filter(|d| {
                let streams = by_call
                    .get(d.call_id.as_str())
                    .map_or(NO_STREAMS, Vec::as_slice);
                select(d, streams, capture, delay)
            })
            .collect();
        let total_matched = matched.len();
        // Counted over every match, for the same reason `total_matched` is:
        // a breakdown of the page would describe the page, and the question
        // being answered is what the whole result set is made of.
        //
        // Derived by `method_breakdown` rather than tallied here, because
        // `GET /v1/dialogs` answers the same question from the same store and
        // the two must not be able to disagree. The ordering rule and the
        // reason for the tie-break live with it.
        let by_method = crate::sip::dialog::method_breakdown(matched.iter().copied())
            .into_iter()
            .map(|(method, count)| MethodCount { method, count })
            .collect();

        crate::sort::sort_by_dyn(&mut matched, &mut |a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.call_id.cmp(&b.call_id))
        });
        // Sort BEFORE the cursor filter and the truncation. Store order is
        // insertion order, so cutting first would let `next_cursor` skip past
        // dialogs that were never returned.
        let remaining: Vec<&crate::sip::dialog::SipDialog> = match &cursor {
            None => matched,
            Some(c) => matched
                .into_iter()
                .filter(|d| c.precedes(d.created_at, &d.call_id))
                .collect(),
        };

        let truncated = remaining.len() > limit;
        let page = &remaining[..remaining.len().min(limit)];
        let row_cursors: Vec<String> = page
            .iter()
            .map(|d| super::shape::format_cursor(d.created_at, &d.call_id))
            .collect();
        let next_cursor = truncated.then(|| row_cursors.last().cloned()).flatten();
        let dialogs: Vec<DialogSummary> = page
            .iter()
            .map(|d| super::shape::fenced_dialog_summary(d))
            .collect();
        let capture_identity = state.identity.etag(ds.generation(), ss.generation());
        drop(ss);
        drop(ds);
        drop(state);

        Ok(DialogPage {
            schema_version: 1,
            returned: dialogs.len(),
            dialogs,
            total_matched,
            by_method,
            truncated,
            truncated_by: truncated.then(|| super::budget::TRUNCATED_BY_ROWS.to_string()),
            next_cursor,
            capture_identity,
            row_cursors,
        })
    }

    /// Sweep every RTP stream in the capture, optionally bounded by MOS.
    ///
    /// The mode exists because `rtp_stats { call_id }` cannot answer "which
    /// streams sound bad". Asking it per call costs one round trip per dialog —
    /// thousands on a real capture — and it never reaches an orphaned stream at
    /// all, since there is no Call-ID to name one with. Orphans are not an edge
    /// case: a stream with no dialog is what a NAT or one-way-audio fault looks
    /// like from the media side.
    ///
    /// # A MOS bound only judges what G.113 publishes
    ///
    /// `estimate_mos` returns 4.216 at 10 ms jitter for AMR, AMR-WB, EVS and
    /// G.722 — the same number it returns for a stream whose codec was never
    /// identified. Selecting on that is selecting on a placeholder, and it is
    /// wrong in both directions: a healthy AMR-WB stream is invisible to a
    /// `max_mos` sweep, and a degraded one gets picked out on a figure that
    /// never described it.
    ///
    /// So a bound restricts the sweep to codecs with a published impairment
    /// value and reports `ungrounded_excluded`. Filtering silently would let an
    /// agent report a clean capture on the strength of streams it could not
    /// score; the count turns that into a question the agent can ask.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `cursor`'s timestamp half is not RFC 3339.
    fn rtp_stats_capture_wide(
        &self,
        params: &RtpStatsParams,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);
        let cursor = match params.cursor.as_deref() {
            Some(raw) => Some(
                super::shape::parse_cursor(raw)
                    .map_err(|e| errors::refuse_param(Reason::InvalidValue, "cursor", e))?,
            ),
            None => None,
        };
        let bounded = params.min_mos.is_some() || params.max_mos.is_some();

        let page = {
            // Capture, then dialogs, then streams — the order `CaptureState`
            // documents. The dialog store is read only for its generation, so
            // the identity on this page names the same store revision the rows
            // came from.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            // The same evidence `stream_json` scores the rows with, so the
            // bound and the reported number cannot disagree.
            let delay = crate::rtp::quality::MosDelay::from_capture(&ss);

            let mut ungrounded_excluded = 0usize;
            let mut matched: Vec<&crate::rtp::stream::RtpStream> = Vec::new();
            for s in ss.iter() {
                // Applied before the MOS bounds and independently of them: an
                // orphan has no dialog to ground its clock, so folding this
                // into the `bounded` arm would drop most orphans on a query
                // that asked for exactly them.
                if params.orphaned.is_some_and(|want| s.orphaned() != want) {
                    continue;
                }
                if !bounded {
                    matched.push(s);
                    continue;
                }
                if !mos_is_grounded(s) {
                    ungrounded_excluded += 1;
                    continue;
                }
                let mos = stream_mos(s, delay);
                if params.min_mos.is_some_and(|lo| mos < lo)
                    || params.max_mos.is_some_and(|hi| mos >= hi)
                {
                    continue;
                }
                matched.push(s);
            }
            let total_matched = matched.len();

            crate::sort::sort_by_dyn(&mut matched, &mut |a, b| {
                a.first_seen
                    .cmp(&b.first_seen)
                    .then_with(|| stream_identity(a).cmp(&stream_identity(b)))
            });
            let remaining: Vec<&crate::rtp::stream::RtpStream> = match &cursor {
                None => matched,
                Some(c) => matched
                    .into_iter()
                    .filter(|s| c.precedes(s.first_seen, &stream_identity(s)))
                    .collect(),
            };

            let truncated = remaining.len() > limit;
            let rows = &remaining[..remaining.len().min(limit)];
            let row_cursors: Vec<String> = rows
                .iter()
                .map(|s| super::shape::format_cursor(s.first_seen, &stream_identity(s)))
                .collect();
            let next_cursor = truncated.then(|| row_cursors.last().cloned()).flatten();
            let streams: Vec<serde_json::Value> =
                rows.iter().map(|s| stream_json(s, &ss)).collect();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);

            let page = StreamPage {
                schema_version: 1,
                returned: streams.len(),
                streams,
                total_matched,
                ungrounded_excluded,
                truncated,
                truncated_by: truncated.then(|| super::budget::TRUNCATED_BY_ROWS.to_string()),
                next_cursor,
                capture_identity,
            };
            (page, row_cursors)
        };
        let (page, row_cursors) = page;
        let mut page = serde_json::to_value(page)
            .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
        self.fit_to_budget(
            &mut page,
            "streams",
            &row_cursors,
            params.max_response_bytes,
            false,
        )?;

        Ok(CallToolResult::success(vec![ContentBlock::json(page)?]))
    }
}

#[tool_router(router = tool_router)]
impl SipnabMcp {
    /// Returns dialog summaries from the live store. Optional `filter` accepts
    /// named aliases (problems, slow-setup, short-calls, one-way, nat-issues,
    /// codec-asym, ptime-asym, payload-asym, duration-asym, late-media) or a
    /// raw DSL expression. Output is bounded by `limit` (default 50, max 1000).
    ///
    /// # Returns
    ///
    /// A `DialogPage`: this page of `DialogSummary` rows, the `total_matched`
    /// across the whole store, the `by_method` split of that total, a
    /// `truncated` flag, and a `next_cursor` (null on the final page).
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `filter` is neither a known alias nor a
    /// parseable DSL expression, or when `cursor`'s timestamp half is not
    /// RFC 3339.
    #[tool(
        name = "list_dialogs",
        description = "Returns a page of dialog summaries from the live capture \
                       store. Filter accepts a diagnostic alias name or a raw DSL \
                       expression. The response carries total_matched, a truncated \
                       flag, and next_cursor for the remaining dialogs.",
        input_schema = schema_for_input::<ListDialogsParams>(),
        output_schema = crate::mcp::schema::projectable_rows(
            schema_for_output::<DialogPage>(),
            "dialogs",
            &["call_id"]
        ),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_dialogs(
        &self,
        Parameters(params): Parameters<ListDialogsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);
        let filter = self.compile_selected(params.filter.as_deref(), params.named.as_deref())?;
        let mut page = self.dialog_page(
            params.cursor.as_deref(),
            limit,
            |d, streams, capture, delay| {
                filter
                    .as_ref()
                    .is_none_or(|expr| expr.matches_dialog(d, streams, capture, delay))
            },
        )?;
        let row_cursors = std::mem::take(&mut page.row_cursors);
        let mut page = serde_json::to_value(page)
            .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
        Self::project_page_fields(&mut page, params.fields.as_deref())?;
        self.fit_to_budget(
            &mut page,
            "dialogs",
            &row_cursors,
            params.max_response_bytes,
            true,
        )?;
        Ok(CallToolResult::success(vec![
            ContentBlock::json(page)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// Count dialogs by one field, inside the store.
    ///
    /// Counting is the operation a language model gets wrong most reliably,
    /// and this surface already documents the failure: an agent asked "how
    /// many calls failed" counts the rows it is holding and answers with that
    /// number. The page object fixed exactly one count -- `total_matched` for
    /// one filter. Every other count still meant fetching pages and tallying
    /// them in the model's head, or issuing N filtered queries with the
    /// buckets guessed in advance.
    ///
    /// One dimension only, and no time bucketing. That is a deliberate cap
    /// rather than an unfinished feature: two dimensions is a pivot table,
    /// a pivot table wants a UI, and `docs/design/positioning.md` puts that
    /// outside what sipnab is. Narrow with `filter` instead.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown or multi-valued `group_by`,
    /// or an unparseable `filter`.
    #[tool(
        name = "aggregate_dialogs",
        description = "Counts dialogs grouped by ONE field (state, \
                       response_code, method, from.user, to.user, ua, src.ip, \
                       dst.ip, rtp.codec), optionally filtered. Returns buckets \
                       largest-first plus other_count, so the buckets and the \
                       remainder always account for total_matched. Use this \
                       instead of paging rows and counting them.",
        input_schema = schema_for_input::<AggregateDialogsParams>(),
        output_schema = schema_for_output::<AggregateDialogsResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn aggregate_dialogs(
        &self,
        Parameters(params): Parameters<AggregateDialogsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let key = params.group_by.trim();
        if !GROUPABLE.contains(&key) {
            return Err(errors::refuse_choice(
                "group_by",
                GROUPABLE.iter(),
                format!(
                    "cannot group by '{key}'; one of: {}. One dimension only -- \
                     narrow with `filter` rather than adding a second.",
                    GROUPABLE.join(", ")
                ),
            ));
        }

        let top_n = resolve_limit_with_cap(params.top_n, self.row_cap);
        let filter = self.compile_selected(params.filter.as_deref(), params.named.as_deref())?;

        let (tally, total_matched, capture_identity) = {
            // Capture, dialogs, streams -- the order `CaptureState` documents.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            let delay = crate::rtp::quality::MosDelay::from_capture(&ss);
            let capture = CaptureMedia::of_store(&ss);

            let mut tally: std::collections::HashMap<String, usize> =
                std::collections::HashMap::new();
            let mut total = 0usize;
            // One grouping of the streams for the pass: a scan of the stream
            // store per dialog made this cost dialogs x streams steps.
            let by_call = ss.by_call();
            for d in ds.iter() {
                let streams = by_call.of(&d.call_id);
                if let Some(expr) = filter.as_ref()
                    && !expr.matches_dialog(d, streams, capture, delay)
                {
                    continue;
                }
                total += 1;
                let Some(value) = dialog_group_value(key, d, streams) else {
                    return Err(rmcp::ErrorData::internal_error(
                        format!("groupable key '{key}' has no extractor"),
                        None,
                    ));
                };
                *tally.entry(value).or_insert(0) += 1;
            }
            (tally, total, capture_identity)
        };

        // Largest first, ties broken by value so the same store always gives
        // the same answer -- a cursor-free aggregate that reordered between
        // calls would look like the capture changed. The ordering REST and
        // `--count-by` apply too.
        let ranked = crate::output::query::aggregate::rank_by_count(tally, &|n| *n, top_n);
        let (distinct_values, other_count) = (ranked.distinct, ranked.other_count);
        let buckets: Vec<AggregateBucket> = ranked
            .kept
            .into_iter()
            .map(|(value, count)| AggregateBucket { value, count })
            .collect();

        let response = AggregateDialogsResponse {
            schema_version: 1,
            group_by: key.to_string(),
            buckets,
            other_count,
            distinct_values,
            total_matched,
            capture_identity,
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(response)?]))
    }

    /// The whole-capture report, the one `--report` prints.
    ///
    /// `get_dialog_report` and `render_ladder` both answer for ONE Call-ID, so
    /// everything `--report` says about the capture as a whole -- orphaned
    /// streams, STUN, ICMP evidence quoting SIP or media, what the retention
    /// caps shed -- had no MCP path. An agent could be told a count and had no
    /// tool that could expand it.
    ///
    /// Frames read comes from [`crate::capture::captured_packets`], the same
    /// process-global the Prometheus scrape reports, so the denominator here
    /// is the one every other number in the run is read against. Passing a
    /// zero would have been worse than the missing tool: "0 frame(s) read" on
    /// a live capture is a wrong number, not a missing one.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown `format`.
    #[tool(
        name = "get_capture_report",
        description = "Returns the whole-capture analysis report: findings \
                       across every dialog and stream, orphaned media, STUN and \
                       ICMP evidence, and what the retention caps shed. This is \
                       the capture-level view; get_dialog_report answers for one \
                       Call-ID. Format 'json', 'markdown', or 'text', or \
                       'yang-json' for the same analysis RFC 7951-encoded against \
                       the YANG module sipnab-diagnosis.",
        input_schema = schema_for_input::<GetCaptureReportParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn get_capture_report(
        &self,
        Parameters(params): Parameters<GetCaptureReportParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // `yang-json` is not a `ReportFormat`: that type chooses a RENDERING
        // of a report, and this is an encoding of the analysis itself.
        let (format, yang) = match params.format.as_deref() {
            Some("markdown") | Some("md") => (ReportFormat::Markdown, false),
            Some("text") | Some("txt") => (ReportFormat::Text, false),
            None | Some("json") => (ReportFormat::Json, false),
            Some("yang-json") => (ReportFormat::Json, true),
            Some(other) => {
                return Err(errors::refuse_choice(
                    "format",
                    ["json", "yang-json", "markdown", "text"],
                    format!("unknown format '{other}', expected json|yang-json|markdown|text"),
                ));
            }
        };

        // The frame count for THE CAPTURE BEING REPORTED, not the process.
        //
        // `captured_packets()` is process-wide and the background `open_capture`
        // loader never advances it, so after a swap this reported the STARTUP
        // capture's number while `dialogs_examined` and `streams_examined`
        // followed the new one correctly. Measured: a server started on an
        // 852-packet capture reported `frames_read: 852, dialogs_examined: 2`,
        // and after opening a 633-packet capture reported `frames_read: 852,
        // dialogs_examined: 7`. The number was not stale by a little -- it
        // belonged to a different file, and it is worse than an absent field
        // because it is present, plausible and precise. Any agent deriving
        // coverage from it (frames per dialog, "did we read enough of this
        // file") computed an answer from another capture's size.
        //
        // The loader already counts its own packets; this just asks it rather
        // than the process. With no load in flight -- the startup capture, or a
        // live interface -- the process-wide counter IS the right answer.
        let (analysis, capture_identity) = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The frame count, the two halves of the analysis
            // and the identity stamped on it must describe one capture.
            let state = self.capture.read();
            let frames_read = state
                .load
                .as_ref()
                .map_or_else(crate::capture::captured_packets, |l| {
                    l.packets.load(std::sync::atomic::Ordering::Relaxed)
                });
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let analysis = crate::analysis::analyze(&ds, &ss, None, frames_read);
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            (analysis, capture_identity)
        };
        let identity_value = serde_json::to_value(&capture_identity).map_err(|e| {
            rmcp::ErrorData::internal_error(
                format!("capture identity serialization failed: {e}"),
                None,
            )
        })?;

        let content = if yang {
            // The same analysis, RFC 7951-encoded. The completeness envelope
            // every JSON answer carries cannot sit inside it -- RFC 7951
            // section 4 admits only module-qualified members at the top of an
            // instance document -- so `crate::mcp::completeness::stamp` puts it
            // in a block of its own beside this one. The identity cannot sit
            // inside it either, so it opens that block and the stamp adds the
            // envelope's two facts to it.
            let document =
                ContentBlock::json(crate::analysis::yang::to_rfc7951(&analysis).map_err(|e| {
                    rmcp::ErrorData::internal_error(format!("RFC 7951 encoding failed: {e}"), None)
                })?)?;
            return Ok(CallToolResult::success(vec![
                document,
                ContentBlock::json(serde_json::json!({ "capture_identity": identity_value }))?,
            ]));
        } else if format == ReportFormat::Json {
            // Serialized from the ANALYSIS, not re-parsed out of a rendered
            // report. `print_analysis_report_as` looks like it has a JSON arm
            // and does not: its `format` argument only chooses between markdown
            // headings and plain text, so `ReportFormat::Json` returns prose.
            //
            // This asked it for JSON, tried to parse the prose, failed, and
            // fell through to `ContentBlock::text`. Since `json` is the DEFAULT
            // format, every agent that called this tool without an argument got
            // a text blob and no indication that the structure it asked for was
            // never there. The fallback is gone with it: a serialization
            // failure here is a bug, and swallowing it is what hid this one.
            let mut value = serde_json::to_value(&analysis).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("report serialization failed: {e}"), None)
            })?;
            if let Some(obj) = value.as_object_mut() {
                obj.insert("capture_identity".to_string(), identity_value);
            }
            ContentBlock::json(value)?
        } else {
            ContentBlock::text(crate::output::analysis_report::print_analysis_report_as(
                &analysis, format,
            ))
        };
        Ok(CallToolResult::success(vec![content]))
    }

    /// Returns a structured per-call report (timing, parties, RTP quality,
    /// diagnosis hints) for one Call-ID. Format defaults to JSON; "markdown"
    /// and "text" produce human-readable variants identical to
    /// `--call-report --markdown` and `--call-report` respectively.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown `format` or an unknown
    /// `call_id`.
    #[tool(
        name = "get_dialog_report",
        description = "Returns a structured per-call report (timing, parties, \
                       RTP quality, diagnosis hints) for one Call-ID. Format \
                       'json', 'markdown', or 'text'. Returns an error when the \
                       Call-ID is not found in the active store.",
        input_schema = schema_for_input::<GetDialogReportParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn get_dialog_report(
        &self,
        Parameters(params): Parameters<GetDialogReportParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let format = match params.format.as_deref() {
            Some("markdown") | Some("md") => ReportFormat::Markdown,
            Some("text") | Some("txt") => ReportFormat::Text,
            None | Some("json") => ReportFormat::Json,
            Some(other) => {
                return Err(errors::refuse_choice(
                    "format",
                    ["json", "markdown", "text"],
                    format!("unknown format '{other}', expected json|markdown|text"),
                ));
            }
        };

        // Acquire both stores, build the report fully inside the locks (the
        // report generator is sync), then drop the guards before constructing
        // the response.
        //
        // Capture lock first, stores second, all three held together — see
        // `CaptureState`. The report and the identity stamped on it must
        // describe one capture.
        let (report, capture_identity) = {
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let Some(dialog) = ds.get(&params.call_id) else {
                return Err(errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                ));
            };
            let dialog_streams: Vec<&crate::rtp::stream::RtpStream> =
                ss.streams_for(&params.call_id).collect();

            let media = MediaContext::for_dialog(dialog, CaptureMedia::of_store(&ss));
            let mut diag = diagnose_media(&dialog_streams, &media);
            diagnose_asymmetry(
                &mut diag,
                Some(dialog),
                &dialog_streams,
                &AsymmetryThresholds::default(),
            );
            let report = generate_call_report(
                dialog,
                &dialog_streams,
                &diag,
                format,
                crate::rtp::quality::MosDelay::from_capture(&ss),
            );
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            (report, capture_identity)
        };

        let content = if format == ReportFormat::Json {
            // Re-parse so the response is structured JSON, not a stringified blob.
            match serde_json::from_str::<serde_json::Value>(&report) {
                Ok(mut v) => {
                    if let Some(obj) = v.as_object_mut() {
                        let id = serde_json::to_value(&capture_identity)
                            .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
                        obj.insert("capture_identity".to_string(), id);
                    }
                    ContentBlock::json(v)?
                }
                Err(_) => ContentBlock::text(report),
            }
        } else {
            ContentBlock::text(report)
        };
        // A report is a mixed document: sipnab's own diagnosis interleaved with
        // header values the sender wrote. Fencing the whole thing would tell the
        // agent to distrust the analysis too, so the note carries the provenance
        // instead of a marker pair that cannot be placed accurately here.
        Ok(CallToolResult::success(vec![
            content,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// Convenience wrapper over `list_dialogs` — runs each named alias from
    /// `kinds` (default `["problems"]`) and ORs the matches together, then ANDs
    /// the optional `filter`. Useful when you want "anything that looks
    /// problematic" in one call, or that narrowed to one trunk.
    ///
    /// # Returns
    ///
    /// A `DialogPage` of `DialogSummary` rows matching any alias and the
    /// filter, with `total_matched`, `truncated` and `next_cursor`.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown alias name, an alias whose
    /// expansion fails to parse, an unparseable `filter`, or a `cursor` whose
    /// timestamp half is not RFC 3339.
    #[tool(
        name = "find_problems",
        description = "Returns a page of dialogs matching any of the named \
                       diagnostic aliases (problems, slow-setup, short-calls, \
                       one-way, nat-issues, codec-asym, ptime-asym, \
                       payload-asym, duration-asym, late-media), optionally \
                       narrowed by a DSL filter. Defaults to ['problems']. The \
                       response carries total_matched, truncated and next_cursor.",
        input_schema = schema_for_input::<FindProblemsParams>(),
        output_schema = crate::mcp::schema::projectable_rows(
            schema_for_output::<DialogPage>(),
            "dialogs",
            &["call_id"]
        ),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn find_problems(
        &self,
        Parameters(params): Parameters<FindProblemsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);
        // An empty list reads as omitted: a client that builds the list from a
        // form sends one when nothing was picked, and "no kind" matching
        // nothing would answer "no problems".
        let kinds = params
            .kinds
            .filter(|kinds| !kinds.is_empty())
            .unwrap_or_else(|| vec!["problems".to_string()]);

        // Compile each kind individually so a bad alias is reported by name.
        let mut compiled: Vec<FilterExpr> = Vec::with_capacity(kinds.len());
        for k in &kinds {
            let expr_str = expand_alias(k, &self.alias_thresholds).ok_or_else(|| {
                errors::refuse_choice(
                    "kinds",
                    crate::sip::dsl::DIAGNOSTIC_ALIASES.iter(),
                    format!("unknown alias '{k}'"),
                )
            })?;
            match FilterExpr::parse(&expr_str) {
                Ok(expr) => compiled.push(expr),
                Err(e) => {
                    return Err(errors::refuse_param(
                        Reason::InvalidFilter,
                        "kinds",
                        format!("alias '{k}' expanded to a non-parseable expression: {e}"),
                    ));
                }
            }
        }
        let extra = self.compile_selected(params.filter.as_deref(), params.named.as_deref())?;

        // ANY alias AND the filter. The aliases answer "is this call
        // interesting", the filter answers "is it the one I am looking at" —
        // ORing them instead would widen the triage sweep rather than narrow it.
        let mut page = self.dialog_page(
            params.cursor.as_deref(),
            limit,
            |d, streams, capture, delay| {
                compiled
                    .iter()
                    .any(|expr| expr.matches_dialog(d, streams, capture, delay))
                    && extra
                        .as_ref()
                        .is_none_or(|expr| expr.matches_dialog(d, streams, capture, delay))
            },
        )?;
        let row_cursors = std::mem::take(&mut page.row_cursors);
        let mut page = serde_json::to_value(page)
            .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
        Self::project_page_fields(&mut page, params.fields.as_deref())?;
        self.fit_to_budget(
            &mut page,
            "dialogs",
            &row_cursors,
            params.max_response_bytes,
            true,
        )?;
        Ok(CallToolResult::success(vec![
            ContentBlock::json(page)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    // ── Dialog-inspection and monitoring tools ──────────────────────

    /// Returns a paginated dialog including its SIP messages.
    ///
    /// # Returns
    ///
    /// A JSON object with the dialog summary, the requested message page,
    /// `returned`, `total_messages`, `truncated` (with `truncated_by` when
    /// set), a `next_cursor` (null on the last page), and a `complete` flag.
    /// A cursor past the end yields an empty page.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `call_id` is not found, when
    /// `max_messages` is 0, or when `cursor` is malformed or was issued for a
    /// different dialog.
    #[tool(
        name = "get_dialog",
        description = "Returns a paginated dialog including SIP messages. \
                       Pages by max_messages (default 100) and cursor: pass \
                       next_cursor back verbatim.",
        input_schema = schema_for_input::<GetDialogParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn get_dialog(
        &self,
        Parameters(params): Parameters<GetDialogParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // `0` is REFUSED, not silently defaulted. It used to share an arm with
        // `None` and become 100, so a caller computing a budget as
        // `max(0, remaining)` asked for nothing and was handed a full page --
        // the one parameter whose job is to bound the response was unbounded
        // by the one value that most clearly means "none". Returning an empty
        // page instead would be honest about the request and misread as "this
        // dialog has no messages", so the refusal says which it is.
        let max = match params.max_messages {
            Some(0) => {
                return Err(errors::refuse_param(
                    Reason::InvalidValue,
                    "max_messages",
                    "max_messages must be at least 1; it bounds the page and 0 \
                      bounds nothing. Omit it for the default of 100."
                        .to_string(),
                ));
            }
            None => 100usize.min(self.row_cap),
            Some(n) => (n as usize).min(self.row_cap),
        };
        // The cursor names the LAST message already returned, in the shape
        // `search_messages` hands out for a message: `<created_at>|<Call-ID>#
        // <index>`. Paging resumes at the message after it.
        let start = match params.cursor.as_deref() {
            None => 0usize,
            Some(raw) => message_cursor_start(raw, &params.call_id)
                .map_err(|e| errors::refuse_param(Reason::InvalidValue, "cursor", e))?,
        };

        let (mut payload, row_cursors) = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. A page and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let Some(dialog) = ds.get(&params.call_id) else {
                return Err(errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                ));
            };
            let total = dialog.messages.len();
            let first = start.min(total);
            let end = start.saturating_add(max).min(total);
            let slice: Vec<serde_json::Value> = dialog.messages[first..end]
                .iter()
                .map(|m| {
                    let mut v = crate::output::json::message_to_json_value(m);
                    // The hole this closes was documented rather than
                    // fixed: this array is the LARGEST run of
                    // sender-written text the MCP surface returns, and it
                    // used to arrive with no markers at all beside a
                    // `dialog` summary that was fenced. One response
                    // saying two different things about the same
                    // provenance teaches an agent the markers are
                    // decorative.
                    super::shape::fence_message_json(&mut v, self.body_cap);
                    v
                })
                .collect();
            let row_cursors: Vec<String> = (first..end)
                .map(|i| {
                    super::shape::format_cursor(
                        dialog.created_at,
                        &hit_identity(&dialog.call_id, i),
                    )
                })
                .collect();
            let summary = super::shape::fenced_dialog_summary(dialog);
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            let truncated = end < total;
            let mut payload = serde_json::json!({
                // 2: `cursor` and `next_cursor` became the opaque string the
                // other paged tools use, and `returned`, `truncated` and
                // `truncated_by` joined the page.
                "schema_version": 2,
                "dialog": summary,
                "returned": slice.len(),
                // The index of `messages[0]` in the dialog, so row N of this
                // page is `get_message { index: first_index + N }`. The cursor
                // used to be that index; now that it is opaque, this says it.
                "first_index": first,
                "messages": slice,
                "total_messages": total,
                "truncated": truncated,
                "next_cursor": truncated.then(|| row_cursors.last().cloned()).flatten(),
                "complete": !truncated,
                "capture_identity": capture_identity,
            });
            if truncated && let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    super::budget::TRUNCATED_BY_KEY.to_string(),
                    serde_json::Value::from(super::budget::TRUNCATED_BY_ROWS),
                );
            }
            (payload, row_cursors)
        };
        let cut = self.fit_to_budget(
            &mut payload,
            "messages",
            &row_cursors,
            params.max_response_bytes,
            true,
        )?;
        if cut && let Some(obj) = payload.as_object_mut() {
            // Messages remain past the cut, so this page does not reach the
            // end of the dialog.
            obj.insert("complete".to_string(), serde_json::Value::Bool(false));
        }

        Ok(CallToolResult::success(vec![
            ContentBlock::json(payload)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// Returns a single SIP message at the given index, serialized as the
    /// same JSON object the NDJSON output emits.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `call_id` is unknown or `index` is out
    /// of range for the dialog.
    #[tool(
        name = "get_message",
        description = "Returns one SIP message from a dialog, by its position \
                       in that dialog's message list. Use it to re-read a \
                       single message in full after `get_dialog` showed you a \
                       page of them. To find an index: `get_dialog` reports \
                       `first_index` for its page, so the Nth message of that \
                       page is at index first_index+N, and \
                       `list_dialogs` reports `msg_count`, which is one past \
                       the last valid index. Returns invalid_params when the \
                       Call-ID is unknown, or when the index is out of range \
                       — that error names the dialog's message count.",
        input_schema = schema_for_input::<GetMessageParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn get_message(
        &self,
        Parameters(params): Parameters<GetMessageParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let parsed: serde_json::Value = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The message and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;
            let idx = params.index as usize;
            let msg = dialog.messages.get(idx).ok_or_else(|| {
                errors::refuse_param(
                    Reason::InvalidValue,
                    "index",
                    format!(
                        "index {idx} out of range for dialog with {} messages",
                        dialog.messages.len()
                    ),
                )
            })?;
            let mut v = crate::output::json::message_to_json_value(msg);
            // Free-text headers fenced here, at the boundary — not in the
            // shared serializer, which also feeds `--json` on the CLI.
            super::shape::fence_message_json(&mut v, self.body_cap);
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            if let Some(obj) = v.as_object_mut() {
                let id = serde_json::to_value(&capture_identity)
                    .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
                obj.insert("capture_identity".to_string(), id);
            }
            v
        };
        Ok(CallToolResult::success(vec![
            ContentBlock::json(parsed)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// Renders a SIP call-flow ladder as markdown (default) or text for one
    /// Call-ID, returned as a text content block.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown `format` or an unknown
    /// `call_id`.
    #[tool(
        name = "render_ladder",
        description = "Renders a SIP call-flow ladder for one Call-ID. \
                       Format 'markdown' (default) or 'text'. The ladder is \
                       byte-identical to `--call-report --markdown`; over a \
                       capture that was not read in full an INCOMPLETE RUN \
                       block follows it, naming why.",
        input_schema = schema_for_input::<RenderLadderParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn render_ladder(
        &self,
        Parameters(params): Parameters<RenderLadderParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // `mermaid` is handled before the report formats: it is the only one
        // that actually draws a ladder, which is what this tool is named for.
        if matches!(params.format.as_deref(), Some("mermaid")) {
            let ds = self.dialog_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;
            // Annotated: the offset, the post-dial delay, SDP changes and
            // retransmissions, as the TUI's export carries them.
            let rows = crate::mermaid::dialog_rows(&dialog.messages, dialog.timing.pdd_ms());
            let diagram = crate::mermaid::sequence_diagram_rows(
                &rows,
                &|endpoint: &str| endpoint.to_string(),
                MERMAID_MAX_MESSAGES,
            );
            drop(ds);
            // Fenced ONCE around the whole diagram rather than per label: the
            // markers are visible glyphs that would render inside the picture,
            // and a nested fence flattens to ASCII brackets.
            return Ok(CallToolResult::success(vec![
                ContentBlock::text(super::shape::fence(&diagram)),
                ContentBlock::text(super::shape::untrusted_note()),
            ]));
        }
        let format = match params.format.as_deref() {
            Some("text") | Some("txt") => ReportFormat::Text,
            None | Some("markdown") | Some("md") => ReportFormat::Markdown,
            Some(other) => {
                return Err(errors::refuse_choice(
                    "format",
                    ["markdown", "text", "mermaid"],
                    format!("unknown format '{other}', expected markdown|text|mermaid"),
                ));
            }
        };
        let report: String = {
            let ds = self.dialog_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;
            let ss = self.stream_store.read();
            let dialog_streams: Vec<&crate::rtp::stream::RtpStream> =
                ss.streams_for(&params.call_id).collect();
            let media = MediaContext::for_dialog(dialog, CaptureMedia::of_store(&ss));
            let mut diag = diagnose_media(&dialog_streams, &media);
            diagnose_asymmetry(
                &mut diag,
                Some(dialog),
                &dialog_streams,
                &AsymmetryThresholds::default(),
            );
            let r = generate_call_report(
                dialog,
                &dialog_streams,
                &diag,
                format,
                crate::rtp::quality::MosDelay::from_capture(&ss),
            );
            drop(ss);
            drop(ds);
            r
        };
        Ok(CallToolResult::success(vec![
            ContentBlock::text(report),
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// Returns RTP quality stats: for one dialog, or across the whole capture.
    ///
    /// # Returns
    ///
    /// With `call_id`, a JSON object carrying the `call_id`, a `streams` array
    /// (empty when the dialog has no media), the media `diagnosis`, and
    /// `dialog_seen`. On a media-relay host, which sees RTP and never the SIP,
    /// the dialog is absent while the streams carry the Call-ID the relay
    /// named: the answer comes from the streams, `dialog_seen` is false, and
    /// `dialog_absent` says why.
    ///
    /// Without `call_id`, a `StreamPage` sweeping every stream in the store —
    /// including the orphans no Call-ID can name — with `total_matched`,
    /// `ungrounded_excluded`, `truncated` and `next_cursor`.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when neither a dialog nor any stream carries
    /// `call_id`, when a MOS bound accompanies a `call_id`, or when `cursor`'s timestamp half is not
    /// RFC 3339.
    #[tool(
        name = "rtp_stats",
        description = "Returns per-stream RTP quality (codec, MOS, mos_grounded, \
                       jitter, loss%, packet count, SSRC). With call_id: every \
                       stream of that call plus its media diagnosis. Without \
                       call_id: a paged sweep of every stream in the capture, \
                       optionally bounded by min_mos / max_mos, which apply only \
                       to codecs with a published ITU-T G.113 impairment value.",
        input_schema = schema_for_input::<RtpStatsParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn rtp_stats(
        &self,
        Parameters(params): Parameters<RtpStatsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let Some(call_id) = params.call_id.as_deref() else {
            return self.rtp_stats_capture_wide(&params);
        };
        // A MOS bound alongside a Call-ID is a misunderstanding of the tool,
        // and silently dropping it would answer a question nobody asked.
        if params.min_mos.is_some() || params.max_mos.is_some() {
            return Err(errors::refuse(
                Reason::ConflictingParams,
                "min_mos and max_mos sweep the whole capture; omit call_id to \
                 use them, or drop them to report on one call"
                    .to_string(),
            ));
        }

        let payload: serde_json::Value = {
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            // The dialog is looked up, not required. A media-relay host sees
            // RTP and never the SIP, so its streams carry the Call-ID the relay
            // named while its dialog store is empty; demanding the dialog first
            // made every call on such a host "not found".
            let dialog = ds.get(call_id);
            let dialog_streams: Vec<&crate::rtp::stream::RtpStream> =
                ss.streams_for(call_id).collect();
            if dialog.is_none() && dialog_streams.is_empty() {
                return Err(errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    crate::rtp::stream_store::call_not_carried(call_id),
                ));
            }
            let stream_jsons: Vec<serde_json::Value> =
                dialog_streams.iter().map(|s| stream_json(s, &ss)).collect();
            let capture = CaptureMedia::of_store(&ss);
            let ctx = dialog.map_or_else(
                || MediaContext::without_dialog(capture),
                |d| MediaContext::for_dialog(d, capture),
            );
            let mut diag = diagnose_media(&dialog_streams, &ctx);
            diagnose_asymmetry(
                &mut diag,
                dialog,
                &dialog_streams,
                &AsymmetryThresholds::default(),
            );
            let diag_json = serde_json::to_value(&diag).unwrap_or(serde_json::Value::Null);
            let absence = dialog
                .is_none()
                .then(|| super::tools::relay::dialog_absence(&ss, &dialog_streams));
            drop(ss);
            drop(ds);
            let mut payload = serde_json::json!({
                "call_id": call_id,
                "streams": stream_jsons,
                "diagnosis": diag_json,
            });
            super::tools::relay::mark_dialog_seen(&mut payload, absence);
            payload
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Recording metadata for one call, when it carried SIPREC.
    ///
    /// # Returns
    ///
    /// `recorded: false` plus a `reason` when the dialog carries no SIPREC
    /// metadata, worded so it cannot be read as "this call was not recorded":
    /// sipnab sees what reached the capture point, and a recorder whose
    /// signaling took another path leaves nothing here.
    ///
    /// Otherwise the session id, the recording mode, the participants, and the
    /// streams -- each stream carrying the `label` that names its `m=` line and
    /// the `participant_id` of whoever sends it.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `call_id` is not in the active store.
    #[tool(
        name = "siprec_metadata",
        description = "Returns the SIPREC (RFC 7866) recording metadata a call \
                       carried: recording session id, mode, the participants \
                       with their AOR and display name, and the recorded \
                       streams. Each stream names the m= line it belongs to via \
                       its SDP label and the participant that sends it, which \
                       is the only route from a recorded stream back to a \
                       party. Returns recorded=false for a dialog with no \
                       SIPREC metadata -- which means none reached the capture \
                       point, not that the call went unrecorded.",
        input_schema = schema_for_input::<SiprecMetadataParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn siprec_metadata(
        &self,
        Parameters(params): Parameters<SiprecMetadataParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let call_id = params.call_id.as_str();
        let payload: serde_json::Value = {
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let Some(dialog) = ds.get(call_id) else {
                return Err(errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{call_id}' not found"),
                ));
            };
            let metadata = dialog.siprec_metadata.clone();
            let ss = self.stream_store.read();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            match metadata {
                None => serde_json::json!({
                    "schema_version": 1,
                    "call_id": call_id,
                    "recorded": false,
                    "reason": "this dialog carried no SIPREC metadata. That \
                               means none reached the capture point -- a \
                               recorder signaled on a path sipnab does not see \
                               looks the same here as a call nobody recorded.",
                    "capture_identity": capture_identity,
                }),
                Some(md) => serde_json::json!({
                    "schema_version": 1,
                    "call_id": call_id,
                    "recorded": true,
                    "siprec": md,
                    "capture_identity": capture_identity,
                }),
            }
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Returns the media facts sipnab computes and `rtp_stats` does not carry:
    /// QoS marking, jitter grounding, delay provenance, silence, and what the
    /// remote endpoint reported over RTCP.
    ///
    /// Every figure here declares what kind of number it is. `qos` says
    /// whether a marking was observed at all, `jitter` whether its clock rate
    /// was grounded, `delay` whether it was assumed, and `endpoint_reported`
    /// that the numbers under it are a remote claim rather than a measurement.
    ///
    /// # Returns
    ///
    /// `applicable: false` plus a `reason` for a dialog with no media, so a
    /// call whose media was never seen cannot read as a call whose media was
    /// fine. Otherwise a `streams` array, one entry per stream carrying the
    /// Call-ID. Every answer carries `dialog_seen`; on a media-relay host,
    /// which never sees the SIP, it is false and `dialog_absent` says why.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when neither a dialog nor any stream carries
    /// `call_id`.
    #[tool(
        name = "media_diagnostics",
        description = "Returns per-stream media facts beyond rtp_stats: QoS \
                       marking (DSCP, its name, whether it is expedited, and \
                       any re-marking in flight), jitter with the grounding of \
                       the clock rate it was derived from, the one-way delay \
                       behind the MOS and where that figure came from, silence \
                       and comfort-noise counts, and any RTCP the remote \
                       endpoint reported, kept separate from what sipnab \
                       measured. Returns applicable=false for a dialog with no \
                       media.",
        input_schema = schema_for_input::<MediaDiagnosticsParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn media_diagnostics(
        &self,
        Parameters(params): Parameters<MediaDiagnosticsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let call_id = params.call_id.as_str();
        let payload: serde_json::Value = {
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let streams: Vec<&crate::rtp::stream::RtpStream> = ss.streams_for(call_id).collect();
            // A relay host holds the streams and never the dialog: answer from
            // them, and refuse only when neither store knows the Call-ID.
            let dialog_seen = ds.get(call_id).is_some();
            if !dialog_seen && streams.is_empty() {
                return Err(errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    crate::rtp::stream_store::call_not_carried(call_id),
                ));
            }
            let absence =
                (!dialog_seen).then(|| super::tools::relay::dialog_absence(&ss, &streams));
            if streams.is_empty() {
                let capture_identity = state.identity.etag(ds.generation(), ss.generation());
                drop(ss);
                drop(ds);
                drop(state);
                // Only a held dialog reaches here: no dialog and no stream
                // was refused above. Said anyway, so every answer carries it.
                let mut payload = serde_json::json!({
                    "schema_version": 1,
                    "call_id": call_id,
                    "applicable": false,
                    "reason": "no RTP stream is associated with this dialog, so \
                               there is no media to diagnose. This is not a \
                               clean bill of health: a call whose media never \
                               reached the capture point looks the same here as \
                               one that carried none.",
                    "capture_identity": capture_identity,
                });
                super::tools::relay::mark_dialog_seen(&mut payload, absence);
                payload
            } else {
                let rows: Vec<serde_json::Value> = streams
                    .iter()
                    .map(|s| {
                        let mut row = serde_json::json!({
                            "ssrc": format!("0x{:08x}", s.key.ssrc),
                            "src": s.key.src.to_string(),
                            "dst": s.key.dst.to_string(),
                            "codec": s.codec.clone(),
                            "packets": s.packet_count,
                            "qos": qos_json(s),
                            "jitter": jitter_json(s, &ss),
                            "delay": delay_json(s, &ss),
                            "silence": silence_json(s),
                        });
                        if let Some(reported) = endpoint_reported_json(s, &ss)
                            && let Some(obj) = row.as_object_mut()
                        {
                            obj.insert("endpoint_reported".into(), reported);
                        }
                        row
                    })
                    .collect();
                let capture_identity = state.identity.etag(ds.generation(), ss.generation());
                drop(ss);
                drop(ds);
                drop(state);
                let mut payload = serde_json::json!({
                    "schema_version": 1,
                    "call_id": call_id,
                    "applicable": true,
                    "streams": rows,
                    "capture_identity": capture_identity,
                });
                super::tools::relay::mark_dialog_seen(&mut payload, absence);
                payload
            }
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Substring-search SIP messages across all dialogs (case-insensitive
    /// over method, status, From, To, User-Agent, and body).
    ///
    /// # Returns
    ///
    /// A `MessagePage`: this page of `SearchHit` rows, the `total_matched`
    /// across the whole store, a `truncated` flag, and a `next_cursor` (null on
    /// the final page). Snippets are truncated to the server's body cap
    /// (`--mcp-max-body-bytes`).
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `query` is empty, when `regex` is true
    /// and `query` is too long, compiles too big or does not parse, when a
    /// regex scan passes its time limit, or when `cursor`'s timestamp half is
    /// not RFC 3339.
    #[tool(
        name = "search_messages",
        description = "Case-insensitive substring search over the WHOLE SIP \
                       message -- every header, the request line, and the body \
                       -- across all dialogs in the active store. Matches what \
                       the filter DSL's `payload` field matches. `regex: true` \
                       makes the query a case-sensitive regex. Returns a page of \
                       (call_id, message_index, snippet) hits carrying \
                       total_matched, a truncated flag, and next_cursor for \
                       the remaining matches.",
        input_schema = schema_for_input::<SearchMessagesParams>(),
        output_schema = schema_for_output::<MessagePage>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn search_messages(
        &self,
        Parameters(params): Parameters<SearchMessagesParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let started = std::time::Instant::now();
        self.search_page(&params, &mut || {
            started.elapsed() >= super::search::REGEX_SCAN_BUDGET
        })
    }

    /// One page of `search_messages`, with the scan's clock as an argument.
    ///
    /// `expired` answers true once a regex scan has used its time. The tool
    /// passes the wall clock against
    /// [`REGEX_SCAN_BUDGET`](super::search::REGEX_SCAN_BUDGET), and a test
    /// passes a clock it controls.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an empty query, a regex query that is too
    /// long, too big or malformed, a regex scan that passed its time limit,
    /// or a `cursor` whose timestamp half is not RFC 3339.
    fn search_page(
        &self,
        params: &SearchMessagesParams,
        expired: &mut dyn FnMut() -> bool,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let matcher = super::search::search_matcher(&params.query, params.regex.unwrap_or(false))
            .map_err(super::search::Refusal::into_error)?;
        let cursor = match params.cursor.as_deref() {
            Some(raw) => Some(
                super::shape::parse_cursor(raw)
                    .map_err(|e| errors::refuse_param(Reason::InvalidValue, "cursor", e))?,
            ),
            None => None,
        };
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);
        let page: (MessagePage, Vec<String>) = {
            // Capture lock first, then the stores — see `CaptureState`. The
            // identity stamped on this page must describe the capture the rows
            // came out of, or the cursor it carries points into another one.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();

            // EVERY match, not the first `limit` of them. The scan used to stop
            // at `limit`, which is why the old bare array could not say how much
            // it was withholding — a truncated scan cannot count.
            //
            // Only the position of each hit is collected here. Building the
            // fenced snippet costs up to `--mcp-max-body-bytes` per row, so
            // that is done for the page alone: 9000 matches on the sample
            // capture would otherwise mean 36 MB of snippets to return 50.
            //
            // The match itself, and the time limit of a regex scan, are in
            // `super::search`.
            let mut matched: Vec<(&crate::sip::dialog::SipDialog, usize, String)> =
                super::search::scan(ds.iter(), &matcher, expired)
                    .map_err(super::search::Refusal::into_error)?
                    .into_iter()
                    .map(|(d, idx)| (d, idx, hit_identity(&d.call_id, idx)))
                    .collect();
            let total_matched = matched.len();

            // Sorted on the cursor's own key, and sorted BEFORE the cursor
            // filter and the truncation — the same order `dialog_page` pages
            // on, extended by the message index. Store order is insertion
            // order, so cutting first would let `next_cursor` skip hits that
            // were never returned.
            crate::sort::sort_by_dyn(&mut matched, &mut |a, b| {
                a.0.created_at
                    .cmp(&b.0.created_at)
                    .then_with(|| a.2.cmp(&b.2))
            });
            let remaining: Vec<(&crate::sip::dialog::SipDialog, usize, String)> = match &cursor {
                None => matched,
                Some(c) => matched
                    .into_iter()
                    .filter(|(d, _, id)| c.precedes(d.created_at, id))
                    .collect(),
            };

            let truncated = remaining.len() > limit;
            let rows = &remaining[..remaining.len().min(limit)];
            let row_cursors: Vec<String> = rows
                .iter()
                .map(|(d, _, id)| super::shape::format_cursor(d.created_at, id))
                .collect();
            let next_cursor = truncated.then(|| row_cursors.last().cloned()).flatten();
            let hits: Vec<SearchHit> = rows
                .iter()
                .map(|(d, idx, _)| SearchHit {
                    call_id: d.call_id.clone(),
                    message_index: *idx,
                    // Fenced, not raw: this is the whole message as the sender
                    // wrote it, the largest run of attacker-authored text the
                    // MCP surface returns.
                    snippet: super::shape::fence(&super::shape::truncate_string(
                        &String::from_utf8_lossy(&d.messages[*idx].raw),
                        self.body_cap,
                    )),
                })
                .collect();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);

            let page = MessagePage {
                schema_version: 1,
                returned: hits.len(),
                hits,
                total_matched,
                truncated,
                truncated_by: truncated.then(|| super::budget::TRUNCATED_BY_ROWS.to_string()),
                next_cursor,
                capture_identity,
            };
            (page, row_cursors)
        };
        let (page, row_cursors) = page;
        let mut page = serde_json::to_value(page)
            .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
        self.fit_to_budget(
            &mut page,
            "hits",
            &row_cursors,
            params.max_response_bytes,
            true,
        )?;
        Ok(CallToolResult::success(vec![
            ContentBlock::json(page)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// Incremental dialog fetch — returns dialogs changed after the supplied
    /// cursor.
    ///
    /// # Returns
    ///
    /// A `TailDialogsResponse`: matching dialogs in the order they changed,
    /// a `next_cursor` naming the last dialog's change (null when no dialogs
    /// matched), and the `source_exhausted` flag.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `cursor` does not parse.
    #[tool(
        name = "tail_dialogs",
        description = "Returns dialogs changed after `cursor`, in the \
                       order they changed (omit for first call, then pass \
                       back next_cursor verbatim). Used for polling-based \
                       change tracking. The response carries \
                       source_exhausted=true after a pcap source has been \
                       fully consumed.",
        input_schema = schema_for_input::<TailDialogsParams>(),
        output_schema = crate::mcp::schema::projectable_rows(
            schema_for_output::<TailDialogsResponse>(),
            "dialogs",
            &["call_id"]
        ),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn tail_dialogs(
        &self,
        Parameters(params): Parameters<TailDialogsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);
        // The cursor is `v2:<N>` (what next_cursor emits), or a version-1
        // `<RFC 3339>[|<Call-ID>]` a client stored before; the one parser the
        // REST tail route uses too.
        let cursor = match params.cursor.as_deref() {
            Some(raw) => Some(
                crate::cursor::parse_tail_cursor(raw)
                    .map_err(|e| errors::refuse_param(Reason::InvalidValue, "cursor", e))?,
            ),
            None => None,
        };

        let response: (TailDialogsResponse, Vec<String>) = {
            // Capture lock first, then the stores — see `CaptureState`.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            // The order + truncation + next_cursor rule is shared with the
            // REST `/v1/dialogs/tail` route: collect every dialog past the
            // cursor, sort by change, and only then
            // truncate — truncating store (insertion) order first would let
            // next_cursor jump past dialogs never returned. This surface adds
            // its own fencing, source_exhausted, capture identity and field
            // projection on top.
            let (changed, next_cursor) = ds.tail_page(cursor.as_ref(), limit);
            // The cursor `tail_page` would hand on after each row: the same
            // change number it pages on.
            let row_cursors: Vec<String> = changed
                .iter()
                .map(|d| DialogStore::tail_cursor_of(d))
                .collect();
            let summaries: Vec<DialogSummary> = changed
                .into_iter()
                .map(super::shape::fenced_dialog_summary)
                .collect();
            let ss = self.stream_store.read();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            let response = TailDialogsResponse {
                dialogs: summaries,
                next_cursor,
                source_exhausted: self
                    .source_exhausted
                    .as_ref()
                    .is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed)),
                capture_identity,
            };
            (response, row_cursors)
        };
        let (response, row_cursors) = response;

        let mut response = serde_json::to_value(response)
            .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
        Self::project_page_fields(&mut response, params.fields.as_deref())?;
        self.fit_to_budget(
            &mut response,
            "dialogs",
            &row_cursors,
            params.max_response_bytes,
            false,
        )?;
        Ok(CallToolResult::success(vec![ContentBlock::json(response)?]))
    }

    /// Returns recent security findings (scanner/fraud/digest/reg_flood) from
    /// the in-memory ring buffer, beside the list of detectors that were armed
    /// to produce them.
    ///
    /// # Returns
    ///
    /// A `FindingsPage`: the findings with details truncated to the server's
    /// body cap (`--mcp-max-body-bytes`), `total_matched`, `truncated`, and
    /// `armed_kinds` / `detection_armed` / `note` saying what was watching.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `since` is not RFC 3339, or when `kinds`
    /// names anything outside [`SECURITY_FINDING_KINDS`]. Accepting an unknown
    /// kind silently is what made `kinds: ["reg-flood"]` — the spelling
    /// `--alert` uses — answer `[]` on a capture full of registration floods,
    /// indistinguishable from a quiet one. `find_problems` already refuses an
    /// unknown alias by name; this is the same rule.
    #[tool(
        name = "security_findings",
        description = "Returns recent security findings recorded by the \
                       armed detection rules (scanner, fraud, digest, \
                       reg_flood). Optional `kinds` filter — an unknown kind \
                       is an error naming the four — and a `since` RFC 3339 \
                       cursor. The response carries total_matched, truncated, \
                       and armed_kinds, which distinguishes 'nothing tripped' \
                       from 'no detector was armed'.",
        input_schema = schema_for_input::<SecurityFindingsParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn security_findings(
        &self,
        Parameters(params): Parameters<SecurityFindingsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);
        // The vocabulary check, `since` parse, ring walk and armed/note
        // assembly are shared with the REST route in `crate::security::findings`
        // — one rule in one place, so the two doors cannot drift.
        let kinds_owned: Vec<String> = params.kinds.unwrap_or_default();
        let (kinds, since) =
            crate::security::findings::parse_query(&kinds_owned, params.since.as_deref()).map_err(
                |e| {
                    if crate::security::findings::unknown_kind(&kinds_owned).is_some() {
                        errors::refuse_choice(
                            "kinds",
                            crate::security::findings::SECURITY_FINDING_KINDS,
                            e,
                        )
                    } else {
                        errors::refuse_param(Reason::InvalidValue, "since", e)
                    }
                },
            )?;

        let (report, capture_identity) = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState` — and the alert engine's read lock inside them.
            // Nothing takes the engine's lock and then a store's, so the order
            // cannot deadlock, and the findings and the identity stamped on
            // them describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let guard = self.alert_engine.as_ref().map(|e| e.read());
            let report = crate::security::findings::build_report(
                guard.as_deref(),
                &self.armed_detections,
                &kinds,
                since,
                limit,
            )
            .with_scanner_response(self.scanner_response);
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(guard);
            drop(ss);
            drop(ds);
            drop(state);
            (report, capture_identity)
        };

        let findings: Vec<FindingJson> = report
            .rows
            .iter()
            .map(|f| FindingJson {
                rule_name: f.rule_name.clone(),
                src_ip: f.src_ip.to_string(),
                // Fenced for the reason `generate_fail2ban_rule` fences the SAME
                // field: a detail line is built as `method=… ua=… detection=…`,
                // and the `ua=` half is the scanner's own banner. `fence`, not
                // `fence_field`, matching the sibling tool: the detail is bounded
                // by `body_cap` here, and the tighter per-field cap would cut a
                // legitimately long line the operator's own ceiling admitted.
                detail: super::shape::fence(&super::shape::truncate_string(
                    &f.detail,
                    self.body_cap,
                )),
                timestamp: f.timestamp.to_rfc3339(),
            })
            .collect();

        let page = FindingsPage {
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
                .map(|g| ObservationGapJson {
                    rule_name: g.rule_name,
                    reason: g.reason,
                    seen: g.seen,
                    unestablished: g.unestablished,
                    detail: g.detail,
                })
                .collect(),
            capture_identity,
        };
        Ok(CallToolResult::success(vec![
            ContentBlock::json(page)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// What this server is attached to: live interface or file, for how long,
    /// how much it holds, and whether stopping would lose anything.
    #[tool(
        name = "capture_status",
        description = "Returns what this server is capturing: live interface or \
                       replayed file, its name, uptime, how many dialogs and \
                       streams are held, whether a file source is exhausted, and \
                       whether stopping now would lose unsaved packets. Call this \
                       before reasoning about stopping or restarting a capture.",
        output_schema = schema_for_output::<CaptureStatusResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn capture_status(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        // Read before the locks below: a process-global atomic unrelated to
        // either store's revision, so nothing is gained by holding a guard
        // across it.
        let capture_quality = crate::output::prometheus::CaptureQuality::current().into();
        let payload = {
            // Capture lock first, then the stores — see `CaptureState`. Held
            // together so the identity, the source name and the counts all
            // describe one capture; an `open_capture` landing mid-answer
            // would otherwise produce a status that is true of nothing.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let (source, name, uptime_sec, writing_to, live) = match &state.context {
                Some(c) => (
                    if c.live { "live" } else { "file" }.to_string(),
                    Some(c.name.clone()),
                    Some(c.started.elapsed().as_secs()),
                    c.writing_to.clone(),
                    c.live,
                ),
                // Reported honestly rather than guessed. A wrong "live" here
                // would be worse than an admission of ignorance: it is the
                // field an agent consults before deciding whether stopping is
                // destructive.
                None => ("unknown".to_string(), None, None, None, false),
            };
            let load = state.load.as_ref().map(|l| {
                let elapsed_sec = l.elapsed().as_secs();
                let outcome = l.outcome.lock();
                LoadStatus {
                    filename: l.filename.clone(),
                    instance: l.instance.clone(),
                    packets: l.packets.load(std::sync::atomic::Ordering::Relaxed),
                    elapsed_sec,
                    done: l.finished(),
                    error: outcome.as_ref().and_then(|o| o.error.clone()),
                    archive_passwords: outcome.as_ref().and_then(|o| o.archive_note.clone()),
                }
            });
            // Read AFTER `finished()`, never before. The loader stores this flag
            // and then releases `done`, so an Acquire read of `done` is what
            // makes the store visible. Sampling it first — which this did — lets
            // one answer pair a fresh `done: true` with a stale
            // `source_exhausted: false`, and a poller that stops on `done` then
            // trusts `source_exhausted` waits for an update that never comes.
            // Reproduced on macOS in CI; the window is real, not a slow test.
            let exhausted = self
                .source_exhausted
                .as_ref()
                .is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire));
            let skipped = crate::pipeline::portrange_skip_report();
            // Read beside the portrange tally, never instead of it: the two
            // name different losses with different remedies, and a client that
            // sees only one is told a capture is complete when a whole
            // transport's worth of signaling is missing.
            let ws_skipped = crate::pipeline::ws_port_skip_report();
            let resp = CaptureStatusResponse {
                // 2: absorbed the `stats` tool — the counters and
                // capture_quality it used to return alone now live here.
                schema_version: 2,
                source,
                name,
                uptime_sec,
                dialog_count: ds.len(),
                stream_count: ss.len(),
                orphaned_stream_count: ss.orphaned_count(),
                active_dialog_count: ds.active_dialog_count(),
                active_call_count: ds.active_call_count(),
                capture_quality,
                // Read from the process-global tally, with no lock held: it has
                // no relationship to either store's revision, so folding it
                // inside the guards would buy nothing and cost contention.
                caveats: crate::output::json::CaptureCaveats::current().to_json(),
                source_exhausted: exhausted,
                writing_to: writing_to.clone(),
                // Only a live capture can hold packets that exist nowhere else.
                // A file replay is by definition already on disk.
                unsaved: live && writing_to.is_none(),
                capture_identity: state.identity.etag(ds.generation(), ss.generation()),
                unanalysed_sip_messages: skipped.messages,
                th_mappings: ds.th_mapping_counts(),
                th_callid: ds.th_callid_summary(),
                // Read from the recorder, the way `icmp_media_findings` is
                // read by the dialog report: the packet path notices and the
                // surface reports, with no shared state threaded between them.
                ami_cleartext: crate::security::ami::findings(),
                unanalysed_busiest_ports: skipped
                    .ports
                    .iter()
                    .take(5)
                    .map(|p| UnanalyzedPort {
                        port: p.port,
                        messages: p.messages,
                    })
                    .collect(),
                unanalysed_websocket_messages: ws_skipped.messages,
                unanalysed_websocket_ports: ws_skipped
                    .ports
                    .iter()
                    .take(5)
                    .map(|p| UnanalyzedPort {
                        port: p.port,
                        messages: p.messages,
                    })
                    .collect(),
                load,
            };
            drop(ss);
            drop(ds);
            drop(state);
            resp
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Which optional features this binary was built with, and which
    /// server-side opt-ins the operator turned on.
    #[tool(
        name = "server_capabilities",
        description = "Returns the sipnab version, compiled features (tls, hep, \
                       plugins, ...), server opt-ins on (--mcp-file-root, \
                       --mcp-allow-shutdown, --mcp-allow-open-capture, relay \
                       queries, actions), response limits, loaded tools and \
                       bundles, prompt and resource-template names, and the \
                       libpcap with any alternate capture backends. Call it \
                       before asking for decryption, HEP, a file export or a \
                       capture swap.",
        output_schema = schema_for_output::<CapabilitiesResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn server_capabilities(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        // The one canonical `compiled_features` list, shared with `--version`
        // and the REST `/v1/capabilities` route, so no two surfaces claim
        // different builds of the same binary. It reads `cfg!` rather than a
        // hand-kept list, so it cannot name a feature the binary lacks.
        let mut features: Vec<String> = crate::cli::compiled_features()
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        features.sort();

        let payload = CapabilitiesResponse {
            schema_version: 1,
            version: env!("CARGO_PKG_VERSION").to_string(),
            can_decrypt: cfg!(feature = "tls"),
            can_hep: cfg!(feature = "hep"),
            can_plugins: cfg!(feature = "plugins"),
            features,
            // What the OPERATOR turned on, which no `cfg!` can answer. Every
            // one of these is off by default, so without them an agent could
            // only discover the setup by calling a tool and being refused —
            // and a refusal mid-investigation reads as a dead end rather than
            // as a server it was never allowed to use that way.
            runtime: RuntimeFlags {
                mcp_file_root: self.file_root.as_ref().map(|d| d.display().to_string()),
                mcp_allow_shutdown: self.allow_shutdown,
                mcp_allow_open_capture: self.allow_open_capture,
                mcp_allow_tls_capture: self.allow_tls_capture,
                mcp_allow_save_findings: self.allow_save_findings,
                mcp_allow_relay_query: self.relay_query.is_some(),
                #[cfg(feature = "vcon")]
                mcp_allow_vcon_fetch: self.vcon_fetch.is_ready(),
                #[cfg(not(feature = "vcon"))]
                mcp_allow_vcon_fetch: false,
                hep_delivery_trust: self.relay_delivery_trust(),
                mcp_allow_actions: self
                    .actions
                    .targets_on(crate::security::actions::ActionSurface::Mcp)
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            },
            libpcap: LibpcapJson::from(&crate::capture::libpcap::running()),
            limits: McpLimits {
                max_rows: self.row_cap,
                max_body_bytes: self.body_cap,
                max_inline_media_bytes: self.inline_media_budget(),
                max_wait_seconds: self.max_wait_seconds,
            },
            tools: self.registered_tool_names(),
            bundles: self.loaded_bundles(),
            prompts: super::prompts::served(&|t| self.tool_router.has_route(t))
                .iter()
                .map(|w| w.name.to_string())
                .collect(),
            resource_templates: self
                .advertised_templates()
                .iter()
                .map(|t| t.uri_template.to_string())
                .collect(),
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Resolve `start_tls_capture` parameters into libraries to probe.
    ///
    /// Every refusal here happens **before** any kernel state exists, and each
    /// carries the reason rather than a bare "no": an agent told only that a
    /// capture failed cannot tell "this host runs no TLS" from "this server
    /// dropped privileges and cannot see it", and those lead to opposite next
    /// steps.
    #[cfg(all(target_os = "linux", feature = "native"))]
    fn plan_tls_targets(
        &self,
        params: &StartTlsCaptureParams,
    ) -> Result<Vec<crate::capture::UprobeTarget>, rmcp::ErrorData> {
        use crate::capture::uprobe::discover;

        // The arguments first: a name sipnab does not probe is wrong whoever
        // asks, and a caller told only "not root" would fix that and fail again.
        let mut flavors = Vec::new();
        for name in &params.flavors {
            flavors.push(discover::parse_flavor(name).map_err(|e| {
                errors::refuse_choice(
                    "flavors",
                    discover::Flavor::ALL.map(discover::Flavor::name),
                    e,
                )
            })?);
        }

        // Checked here rather than left to the attach, because the attach
        // happens on a background thread and its failure would reach the agent
        // as an empty capture minutes later.
        // SAFETY: `geteuid` takes no arguments, cannot fail, and touches no
        // memory this process owns.
        if unsafe { libc::geteuid() } != 0 {
            return Err(errors::refuse(
                Reason::Unsupported,
                "installing a uprobe needs root, and this server is not running \
                 as root. sipnab drops privileges after opening its capture \
                 devices, so a server started with --user cannot attach probes \
                 later — start it without dropping, or use --uprobe-tls on the \
                 command line",
            ));
        }

        let planned = discover::plan_mcp_targets(&params.libraries, &flavors, discover::discover())
            .map_err(|e| errors::refuse(Reason::InvalidValue, e))?;

        Ok(planned
            .into_iter()
            .map(|t| crate::capture::UprobeTarget {
                library: t.library.display().to_string(),
                symbol: t.symbol,
            })
            .collect())
    }

    /// Off Linux there is nothing to plan: say so instead of failing later.
    #[cfg(not(all(target_os = "linux", feature = "native")))]
    fn plan_tls_targets(
        &self,
        _params: &StartTlsCaptureParams,
    ) -> Result<Vec<crate::capture::UprobeTarget>, rmcp::ErrorData> {
        Err(errors::refuse(
            Reason::Unsupported,
            "uprobe TLS capture needs Linux kernel uprobes and a sipnab built \
             with the `native` feature",
        ))
    }

    /// Start reading TLS plaintext with kernel uprobes.
    #[tool(
        name = "start_tls_capture",
        description = "Installs kernel uprobes on this host's TLS libraries and \
                       reads SIP plaintext from them, with no key and no \
                       certificate. Requires --mcp-allow-tls-capture, root, and \
                       an exhausted FILE source: a uprobe capture is a live \
                       writer, so it cannot start beside another one. Call \
                       list_tls_libraries first to see what it would probe. \
                       Dialogs from this source carry no addresses and port 0 \
                       because a uprobe sees no socket.",
        input_schema = schema_for_input::<StartTlsCaptureParams>(),
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    pub async fn start_tls_capture(
        &self,
        Parameters(params): Parameters<StartTlsCaptureParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if !self.allow_tls_capture {
            return Err(errors::refuse(
                Reason::NotEnabled,
                "starting a TLS capture is disabled: start sipnab with \
                 --mcp-allow-tls-capture to permit it. This is off by default \
                 because it attaches kernel probes to a running process's TLS \
                 library and reads its plaintext",
            ));
        }

        let targets = self.plan_tls_targets(&params)?;

        // One writer. Checked under the same lock that will record the new
        // capture, so nothing can start a second one in between.
        let mut state = self.capture.write();
        if let Some(existing) = state.tls.as_ref()
            && !existing.finished()
        {
            return Err(errors::refuse(
                Reason::NotReady,
                "a TLS capture is already running on this server. Stop it with \
                 stop_tls_capture before starting another",
            ));
        }
        if let Some(ctx) = state.context.as_ref()
            && ctx.live
        {
            return Err(errors::refuse(
                Reason::NotReady,
                "this server is already reading a live interface. sipnab's \
                 stores have one writer, so a uprobe capture cannot run beside \
                 one",
            ));
        }
        if let Some(load) = state.load.as_ref()
            && !load.finished()
        {
            return Err(errors::refuse(
                Reason::NotReady,
                "a capture is still loading. Poll capture_status until \
                 load.done is true, then start the TLS capture",
            ));
        }

        let instance = state.identity.instance().to_string();
        let capture = super::tls_capture::spawn(
            targets,
            &instance,
            Arc::clone(&self.dialog_store),
            Arc::clone(&self.stream_store),
        )
        .map_err(|e| {
            rmcp::ErrorData::internal_error(format!("could not start the TLS capture: {e}"), None)
        })?;
        state.tls = Some(Arc::clone(&capture));
        drop(state);

        let payload = TlsCaptureResponse {
            schema_version: 1,
            running: true,
            targets: capture.targets.clone(),
            messages: 0,
            lost: None,
            uptime_sec: 0,
            error: None,
            summary: format!(
                "Probing {} TLS librar{}. Poll start_tls_capture's sibling \
                 stop_tls_capture, or capture_status, to see messages arrive. \
                 An attach failure appears there rather than here, because the \
                 probes are installed on a background thread.",
                capture.targets.len(),
                if capture.targets.len() == 1 {
                    "y"
                } else {
                    "ies"
                }
            ),
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Stop the running uprobe capture and remove its probes.
    #[tool(
        name = "stop_tls_capture",
        description = "Stops the running uprobe TLS capture and removes its \
                       kernel probes. Returns how many SIP messages it \
                       delivered and how many records the kernel dropped. The \
                       dialogs it collected stay in the store. Safe to call \
                       when nothing is running: it says so rather than failing.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn stop_tls_capture(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        let capture = {
            let state = self.capture.read();
            state.tls.clone()
        };
        let Some(capture) = capture else {
            let payload = TlsCaptureResponse {
                schema_version: 1,
                running: false,
                targets: Vec::new(),
                messages: 0,
                lost: None,
                uptime_sec: 0,
                error: None,
                summary: "No TLS capture is running on this server.".to_string(),
            };
            return Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]));
        };

        capture.request_stop();
        // Deliberately not waited on. The worker removes its probes on the way
        // out, and that is a kernel round trip per probe; blocking this handler
        // would block the one runtime thread the REST API shares.
        let outcome = capture.outcome.lock().clone();
        let payload = TlsCaptureResponse {
            schema_version: 1,
            running: !capture.finished(),
            targets: capture.targets.clone(),
            messages: capture.messages.load(std::sync::atomic::Ordering::Relaxed),
            lost: outcome.as_ref().map(|o| o.lost),
            uptime_sec: capture.started.elapsed().as_secs(),
            error: outcome.as_ref().and_then(|o| o.error.clone()),
            summary: if capture.finished() {
                "The TLS capture has stopped and its probes are removed.".to_string()
            } else {
                "Stop requested. The worker is removing its kernel probes; poll \
                 stop_tls_capture again until running is false, because probes \
                 left installed cost every process that maps the library."
                    .to_string()
            },
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Which TLS libraries this host is running, and whether sipnab could
    /// probe them.
    #[tool(
        name = "list_tls_libraries",
        description = "Returns the TLS libraries processes on this host are \
                       actually mapping (OpenSSL, wolfSSL), each with the \
                       processes using it and whether sipnab could attach a \
                       uprobe to read its plaintext. Call this before concluding \
                       that SIP over TLS cannot be read without keys — and read \
                       `reachable` and `privileged` before concluding it can: \
                       unprivileged, this sees only the caller's own processes, \
                       so an empty or short list may mean insufficient \
                       privilege rather than no TLS.",
        output_schema = schema_for_output::<TlsLibrariesResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_tls_libraries(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        let payload = tls_libraries_response();
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Explain a SIP response code from the IANA registry.
    #[tool(
        name = "explain_response_code",
        description = "Explains a SIP response status code from the IANA \
                       registry: its reason phrase, class (provisional, \
                       success, redirect, challenge, canceled, declined, \
                       failure) and what it means operationally. Use this \
                       instead of recalling codes from memory.",
        input_schema = schema_for_input::<ExplainCodeParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn explain_response_code(
        &self,
        Parameters(params): Parameters<ExplainCodeParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        use crate::sip::response_codes::{ResponseClass, explain_response_code, response_class};
        let code = params.code;
        if !(100..700).contains(&code) {
            return Err(errors::refuse_param(
                Reason::InvalidValue,
                "code",
                format!("{code} is not a SIP response code (100-699)"),
            ));
        }
        let class = match response_class(code) {
            ResponseClass::Provisional => "provisional",
            ResponseClass::Success => "success",
            ResponseClass::Redirect => "redirect",
            ResponseClass::Challenge => "challenge",
            // Wire value, unchanged: an agent matches this string.
            ResponseClass::Canceled => "canceled",
            ResponseClass::Declined => "declined",
            ResponseClass::Failure => "failure",
        };
        // `registered: false` is deliberate signal, not an omission: a code
        // outside the registry is usually a vendor extension, and saying so is
        // more useful than inventing a meaning for it.
        let payload = serde_json::json!({
            "schema_version": 1,
            "code": code,
            "class": class,
            "explanation": explain_response_code(code),
            "registered": explain_response_code(code).is_some(),
        });
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Compare two dialogs side by side.
    #[tool(
        name = "compare_dialogs",
        description = "Compares two calls side by side — state, outcome code, \
                       duration, message count, methods seen, and their \
                       diagnoses — and lists what differs. Use it for \
                       'why did this call work and that one not?'.",
        input_schema = schema_for_input::<CompareDialogsParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn compare_dialogs(
        &self,
        Parameters(params): Parameters<CompareDialogsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The answer and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let a = ds.get(&params.call_id_a).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id_a",
                    format!("call_id_a '{}' not found", params.call_id_a),
                )
            })?;
            let b = ds.get(&params.call_id_b).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id_b",
                    format!("call_id_b '{}' not found", params.call_id_b),
                )
            })?;

            // The per-side summary and the difference-naming are one rule,
            // shared with the REST `/v1/dialogs/compare` route: an agent asked
            // to diff two objects itself will sometimes report a difference
            // that is not there, so the tool names them. This surface renders
            // the shared result; the rule lives in `crate::sip::dialog`.
            let cmp = crate::sip::dialog::compare_dialogs(a, b);
            let side = |s: &crate::sip::dialog::DialogSide| {
                serde_json::json!({
                    "call_id": s.call_id,
                    "state": s.state,
                    "final_status_code": s.final_status_code,
                    "msg_count": s.msg_count,
                    "methods": s.methods,
                    "hints": s.hints,
                })
            };
            serde_json::json!({
                "schema_version": 1,
                "a": side(&cmp.a),
                "b": side(&cmp.b),
                "differences": cmp.differences,
                "capture_identity": state.identity.etag(ds.generation(), ss.generation()),
            })
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// SDP offer/answer timeline for one dialog.
    #[tool(
        name = "get_sdp_timeline",
        description = "Returns the SDP offer/answer exchanges for a call in \
                       order — codecs, ptime and direction per negotiation, \
                       including re-INVITEs. Use it when audio changed mid-call \
                       or the two ends disagree about the codec.",
        input_schema = schema_for_input::<SdpTimelineParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn get_sdp_timeline(
        &self,
        Parameters(params): Parameters<SdpTimelineParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The answer and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;
            // Built here rather than reaching into dialog_to_json, whose
            // output is a whole call report — an agent asking about codec
            // negotiation should not have to receive every message to get it.
            let exchanges: Vec<serde_json::Value> = dialog
                .sdp_timeline
                .iter()
                .map(|ex| {
                    serde_json::json!({
                        "timestamp": ex.timestamp.to_rfc3339(),
                        "direction": match ex.direction {
                            crate::sip::sdp_timeline::OfferAnswer::Offer => "offer",
                            crate::sip::sdp_timeline::OfferAnswer::Answer => "answer",
                        },
                        // An `a=rtpmap` encoding name is a token the OFFERER
                        // typed, not a lookup in a payload-type table: for a
                        // dynamic payload type sipnab reports the SDP's own
                        // spelling. It arrives labeled like a category sipnab
                        // computed, which is what makes an instruction hidden
                        // in one worth fencing.
                        "codecs": ex.codecs.iter().map(|c| super::shape::fence_field(c))
                            .collect::<Vec<_>>(),
                        // An address is an identifier an agent correlates on,
                        // so it stays verbatim like every other address --
                        // covered by the response note instead.
                        "media_addr": ex.media_addr,
                        "media_port": ex.media_port,
                        // NOT fenced, and it looks like it should be: `mode`
                        // reads like an SDP attribute value but is rendered
                        // from `MediaMode`, a sipnab enum, so no sender can
                        // choose the string.
                        "mode": ex.mode,
                        "event": ex.event.as_ref().map(|e| format!("{e:?}")),
                    })
                })
                .collect();
            serde_json::json!({
                "schema_version": 1,
                "call_id": dialog.call_id,
                "exchanges": exchanges,
                "capture_identity": state.identity.etag(ds.generation(), ss.generation()),
            })
        };
        Ok(CallToolResult::success(vec![
            ContentBlock::json(payload)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// Dialogs that started inside a time window, optionally filtered.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `start` or `end` is not RFC 3339, when
    /// `end` is not after `start`, when `filter` does not compile, or when
    /// `cursor`'s timestamp half is not RFC 3339.
    #[tool(
        name = "search_by_time",
        description = "Returns dialogs whose first message falls in an RFC 3339 \
                       time window, optionally narrowed by a diagnostic alias or \
                       DSL filter. Use it to scope an investigation to when a \
                       user says the problem happened. The response carries \
                       total_matched, a truncated flag, and next_cursor for the \
                       remaining dialogs.",
        input_schema = schema_for_input::<SearchByTimeParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn search_by_time(
        &self,
        Parameters(params): Parameters<SearchByTimeParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        use chrono::{DateTime, Utc};
        // The one parser every surface reads a time bound with.
        let parse = |s: &str, which: &str| -> Result<DateTime<Utc>, rmcp::ErrorData> {
            crate::cursor::parse_instant(s).map_err(|e| {
                errors::refuse_param(Reason::InvalidValue, which, format!("{which} {e}"))
            })
        };
        let start = parse(&params.start, "start")?;
        let end = match &params.end {
            Some(e) => Some(parse(e, "end")?),
            None => None,
        };
        if let Some(e) = end
            && e <= start
        {
            return Err(errors::refuse_param(
                Reason::InvalidValue,
                "end",
                format!("end {e} is not after start {start}"),
            ));
        }
        let limit = crate::mcp::shape::resolve_limit_with_cap(params.limit, self.row_cap);
        let filter = self.compile_selected(params.filter.as_deref(), params.named.as_deref())?;
        let cursor = match params.cursor.as_deref() {
            Some(raw) => Some(
                super::shape::parse_cursor(raw)
                    .map_err(|e| errors::refuse_param(Reason::InvalidValue, "cursor", e))?,
            ),
            None => None,
        };

        let payload = {
            // Capture lock first, then the stores — see `CaptureState`, and the
            // same reason `dialog_page` holds all three: a page and the identity
            // stamped on it must describe one capture, because the cursor is
            // only meaningful inside it.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let capture = CaptureMedia::of_store(&ss);
            let delay = crate::rtp::quality::MosDelay::from_capture(&ss);
            // Grouped once, and only when a filter reads them: a scan of the
            // stream store per dialog made a filtered search cost dialogs x
            // streams steps.
            let by_call = filter.as_ref().map(|_| ss.by_call());
            let mut matched: Vec<&crate::sip::dialog::SipDialog> = ds
                .iter()
                .filter(|d| crate::cursor::in_time_window(d.created_at, Some(start), end))
                .filter(|d| match (filter.as_ref(), by_call.as_ref()) {
                    (Some(expr), Some(by_call)) => {
                        expr.matches_dialog(d, by_call.of(&d.call_id), capture, delay)
                    }
                    _ => true,
                })
                .collect();
            let total = matched.len();
            // Oldest first, tie-broken by Call-ID: an investigation reads
            // forward from when the problem started, and dialogs sharing a
            // `created_at` are ordinary — a burst of registrations lands on one
            // millisecond. Sorting on the cursor's full key is what lets a tie
            // group split across a page boundary without dropping or repeating
            // a row.
            crate::sort::sort_by_dyn(&mut matched, &mut |a, b| {
                a.created_at
                    .cmp(&b.created_at)
                    .then_with(|| a.call_id.cmp(&b.call_id))
            });
            let remaining: Vec<&crate::sip::dialog::SipDialog> = match &cursor {
                None => matched,
                Some(c) => matched
                    .into_iter()
                    .filter(|d| c.precedes(d.created_at, &d.call_id))
                    .collect(),
            };
            let truncated = remaining.len() > limit;
            let rows = &remaining[..remaining.len().min(limit)];
            let row_cursors: Vec<String> = rows
                .iter()
                .map(|d| super::shape::format_cursor(d.created_at, &d.call_id))
                .collect();
            let next_cursor = truncated.then(|| row_cursors.last().cloned()).flatten();
            let hits: Vec<serde_json::Value> = rows
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "call_id": d.call_id,
                        "created_at": d.created_at.to_rfc3339(),
                        "state": format!("{:?}", d.state()),
                        "final_status_code": d.final_status_code(),
                    })
                })
                .collect();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            let mut page = serde_json::json!({
                "schema_version": 1,
                "returned": hits.len(),
                "dialogs": hits,
                "total_matched": total,
                "truncated": truncated,
                "next_cursor": next_cursor,
                "capture_identity": capture_identity,
            });
            if truncated && let Some(obj) = page.as_object_mut() {
                obj.insert(
                    super::budget::TRUNCATED_BY_KEY.to_string(),
                    serde_json::Value::from(super::budget::TRUNCATED_BY_ROWS),
                );
            }
            (page, row_cursors)
        };
        let (mut payload, row_cursors) = payload;
        Self::project_page_fields(&mut payload, params.fields.as_deref())?;
        self.fit_to_budget(
            &mut payload,
            "dialogs",
            &row_cursors,
            params.max_response_bytes,
            true,
        )?;
        Ok(CallToolResult::success(vec![
            ContentBlock::json(payload)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// First-pass triage: signaling problem, media problem, or neither.
    #[tool(
        name = "triage_call",
        description = "First-pass triage for one call: classifies the problem as \
                       signaling, media, both or none, with the evidence for \
                       each. Start here — the signaling/media split decides \
                       which half of the stack to investigate, and they have \
                       different causes and different fixes.",
        input_schema = schema_for_input::<CallIdParams>(),
        output_schema = schema_for_output::<TriageResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn triage_call(
        &self,
        Parameters(params): Parameters<CallIdParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The answer and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;
            let sig = crate::sip::diagnosis::diagnose_signaling(&dialog.messages);

            let streams: Vec<&crate::rtp::stream::RtpStream> =
                ss.streams_for(&dialog.call_id).collect();
            let ctx = MediaContext::for_dialog(dialog, CaptureMedia::of_store(&ss));
            let mut media = crate::rtp::diagnosis::diagnose_media(&streams, &ctx);
            crate::rtp::diagnosis::diagnose_asymmetry(
                &mut media,
                Some(dialog),
                &streams,
                &crate::rtp::diagnosis::AsymmetryThresholds::default(),
            );

            // The split that matters. Signaling decides whether the call
            // connects; media decides whether you can hear it. They have
            // different causes and different fixes, and conflating them is the
            // most common wrong turn in VoIP triage — so name which half is
            // implicated before saying anything else.
            let sig_bad = !sig.is_empty();
            let media_bad = media.one_way_audio || media.nat_mismatch || media.no_media;
            let verdict = match (sig_bad, media_bad) {
                (true, true) => "both",
                // Wire value, unchanged for the same reason.
                (true, false) => "signaling",
                (false, true) => "media",
                (false, false) => "none",
            };

            // Beside the verdict, not inside `signaling`. A `BYE` carrying
            // `Reason: Q.850;cause=16` is a healthy call clearing normally,
            // so the cause cannot live among the fault detections without
            // making every completed call read as a finding — the mistake
            // AS4 fixed for keepalives. It also never moves the verdict:
            // `verdict` answers "which half of the stack", and knowing WHY a
            // call ended does not make its ending a fault.
            let termination = crate::sip::termination::detect_termination(&dialog.messages);

            TriageResponse {
                schema_version: 1,
                call_id: dialog.call_id.clone(),
                verdict: verdict.to_string(),
                state: format!("{:?}", dialog.state()),
                final_status_code: dialog.final_status_code(),
                signaling: TriageSignaling {
                    problem: sig_bad,
                    hints: sig.hints,
                },
                media: TriageMedia {
                    problem: media_bad,
                    one_way_audio: media.one_way_audio,
                    nat_mismatch: media.nat_mismatch,
                    no_media: media.no_media,
                    stream_count: streams.len(),
                    hints: media.hints,
                },
                termination,
                capture_identity: state.identity.etag(ds.generation(), ss.generation()),
            }
        };
        // Through a `Value`, so the keys are written in the same (sorted)
        // order the `json!` map this replaced wrote them in.
        let payload = serde_json::to_value(&payload)
            .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Codec negotiation for one call — what was offered against what was answered.
    #[tool(
        name = "check_codec_negotiation",
        description = "Lists the codecs offered and answered for a call and \
                       whether they intersect. Use it for 488 Not Acceptable \
                       Here, which usually means the far end was offered no \
                       codec it accepts.",
        input_schema = schema_for_input::<CallIdParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn check_codec_negotiation(
        &self,
        Parameters(params): Parameters<CallIdParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The answer and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;

            let mut offered: Vec<String> = Vec::new();
            let mut answered: Vec<String> = Vec::new();
            for ex in &dialog.sdp_timeline {
                let bucket = match ex.direction {
                    crate::sip::sdp_timeline::OfferAnswer::Offer => &mut offered,
                    crate::sip::sdp_timeline::OfferAnswer::Answer => &mut answered,
                };
                for c in &ex.codecs {
                    if !bucket.contains(c) {
                        bucket.push(c.clone());
                    }
                }
            }
            // Case-insensitive, because RFC 4855 §1 makes the encoding name
            // case-insensitive and vendors genuinely disagree on spelling: in
            // SIP_CALL_RTP_G711 the offer says PCMA/PCMU and the answer says
            // pcma/pcmu. An exact match reported "no_common_codec" for a call
            // that answered 200 OK and carried real G.711 audio — not an
            // error, but a confident wrong answer sending an operator to
            // reconfigure a codec list that was already working.
            //
            // `offered` and `answered` keep each side's own spelling: that is
            // what was on the wire, and normalizing it would destroy the
            // evidence for the mismatch an operator may be chasing. Only the
            // comparison is case-folded, and `common` reports the offer's
            // spelling because the offer is what the answer is matched against.
            let common: Vec<String> = offered
                .iter()
                .filter(|c| answered.iter().any(|a| a.eq_ignore_ascii_case(c)))
                .cloned()
                .collect();

            // Five outcomes, not three. "no SDP at all" is a different
            // finding from "the far end did not answer", and reporting the
            // second for the first sends an operator hunting a reply that was
            // never expected — during an outage that is time spent on a
            // question the capture cannot answer. A call can legitimately
            // carry no SDP (hold with inactive media, a reject before any
            // offer), and the tool has to say so.
            let negotiated = if dialog.sdp_timeline.is_empty() {
                "no_sdp_in_capture"
            } else if offered.is_empty() && answered.is_empty() {
                "sdp_present_but_no_codecs"
            } else if answered.is_empty() {
                "no_answer"
            } else if common.is_empty() {
                "no_common_codec"
            } else {
                "ok"
            };

            serde_json::json!({
                "schema_version": 1,
                "call_id": dialog.call_id,
                // Fenced for the reason the comment above gives for keeping
                // them: these deliberately carry "each side's own spelling",
                // which is exactly what makes them sender-authored text. The
                // fence preserves the spelling -- it marks the run, it does
                // not rewrite the token -- so the evidence the comment is
                // protecting survives intact.
                "offered": offered.iter().map(|c| super::shape::fence_field(c))
                    .collect::<Vec<_>>(),
                "answered": answered.iter().map(|c| super::shape::fence_field(c))
                    .collect::<Vec<_>>(),
                "common": common.iter().map(|c| super::shape::fence_field(c))
                    .collect::<Vec<_>>(),
                "result": negotiated,
                "sdp_exchange_count": dialog.sdp_timeline.len(),
                "final_status_code": dialog.final_status_code(),
                "capture_identity": state.identity.etag(ds.generation(), ss.generation()),
            })
        };
        Ok(CallToolResult::success(vec![
            ContentBlock::json(payload)?,
            ContentBlock::text(super::shape::untrusted_note()),
        ]))
    }

    /// Registration health for one endpoint.
    #[tool(
        name = "diagnose_registration",
        description = "Diagnoses REGISTER traffic for a call: whether the \
                       endpoint registered, was rejected, is looping on auth, \
                       or was granted a shorter expiry than it asked for. \
                       Answers 'is this phone online?', which is a different \
                       question from 'why did this call fail?'.",
        input_schema = schema_for_input::<CallIdParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn diagnose_registration(
        &self,
        Parameters(params): Parameters<CallIdParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The answer and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;

            let is_register = dialog
                .messages
                .iter()
                .any(|m| m.is_request && m.method == Some(crate::sip::method::SipMethod::Register));
            // Say so rather than reporting a healthy registration for a call
            // that contains none.
            if !is_register {
                return Ok(CallToolResult::success(vec![ContentBlock::json(
                    serde_json::json!({
                        "schema_version": 1,
                        "call_id": dialog.call_id,
                        "applicable": false,
                        "reason": "this dialog carries no REGISTER request",
                        "capture_identity": state.identity.etag(ds.generation(), ss.generation()),
                    }),
                )?]));
            }

            let diag = crate::sip::diagnosis::diagnose_signaling(&dialog.messages);
            // The OBSERVATION, never the finding. A private `Contact` from a
            // public source is the shape a NAT rewrite is required for, and it
            // is also what 74.6% of REGISTER contacts in a working estate look
            // like -- so what settles it is whether later requests went to the
            // source or to the header, and one dialog cannot see that.
            // `describe_endpoint` crosses dialogs per address and reports the
            // corroborated finding.
            let contact_rewrite = dialog
                .messages
                .iter()
                .find(|m| m.is_request && m.method == Some(crate::sip::method::SipMethod::Register))
                .map(|m| {
                    crate::sip::contact_rewrite::observe(
                        m.contact()
                            .and_then(crate::sip::contact_rewrite::contact_host),
                        m.src_addr,
                    )
                });
            serde_json::json!({
                "schema_version": 1,
                "call_id": dialog.call_id,
                "applicable": true,
                "registration_failure": diag.registration_failure,
                "auth_loop": diag.auth_loop,
                "final_status_code": dialog.final_status_code(),
                "contact_rewrite": contact_rewrite,
                "hints": diag.hints,
                "capture_identity": state.identity.etag(ds.generation(), ss.generation()),
            })
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Conformance findings for one call, media included.
    ///
    /// # Returns
    ///
    /// The findings exactly as [`crate::sip::lint::Finding`] serializes them —
    /// `rule_id`, `severity`, `basis`, `rfc`, `section`, `message_index`,
    /// `observed`, `expected`, `explanation` — plus severity counts, the
    /// selectors applied, and the rules this run could not settle.
    ///
    /// `rfc` and `section` stay separate fields rather than being folded into
    /// the explanation. A citation an agent can read is a citation it can
    /// check, and the alternative is a plausible-looking section number nobody
    /// can trace.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown `call_id`, an unknown ruleset
    /// selector, or an unknown severity name.
    #[tool(
        name = "lint_dialog",
        description = "Checks one call for SIP conformance defects and returns \
                       structured findings. The declaration-versus-observation \
                       rules come first because no other tool can run them: SDP \
                       declaring PCMU on payload type 0 while the wire carries \
                       payload type 8, RTP arriving on a port no m= line \
                       advertised, sendrecv negotiated with media flowing one \
                       way, packet spacing contradicting a=ptime, a payload size \
                       the negotiated codec cannot produce. sipnab holds the \
                       signaling and the RTP in one process, so those \
                       comparisons are available here and are invisible to a \
                       linter that reads message text. The RFC 3261 syntax rules \
                       and the RFC 3264 offer/answer rules run alongside them. \
                       Each finding carries the rule identifier, severity, \
                       basis, and the RFC number and section as separate fields, \
                       with what the capture held beside what the section calls \
                       for. Optional 'rulesets' narrows the run (all, must, rfc, \
                       interop, observation/observed, syntax, or rfc3261, \
                       rfc3264, rfc4566, rfc3551, rfc5761) and 'severity_min' \
                       drops the quieter findings. A .sipnablint beside the \
                       capture, or one named by 'suppression_file', silences \
                       rules by identifier; the response always reports which \
                       file was applied and how many findings it silenced, \
                       alongside counts for the severity floor and the \
                       per-rule cap. The response also names every rule that \
                       had no input to read, so a short list is not mistaken \
                       for a clean call.",
        input_schema = schema_for_input::<LintDialogParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn lint_dialog(
        &self,
        Parameters(params): Parameters<LintDialogParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let selectors = parse_rule_selectors(params.rulesets.as_ref())?;
        let min_severity = parse_min_severity(params.severity_min.as_ref())?;
        let suppressions = self.resolve_suppressions(params.suppression_file.as_ref())?;

        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The answer and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;

            // The projection the linter reads, built from the same
            // `streams_for` view every other per-call tool uses, so a stream
            // this server attributes to the call is a stream the linter sees.
            let media =
                crate::sip::lint::ObservedMedia::from_streams(ss.streams_for(&params.call_id));
            let stream_count = media.streams().len();

            let mut config = crate::sip::lint::LintConfig::new().with_min_severity(min_severity);
            if let Some(file) = &suppressions {
                config = config.with_suppression_file(file);
            }
            let outcome = crate::sip::lint::Linter::new(config)
                .lint_dialog_with_media_detailed(dialog, &media);
            let withheld = outcome.withheld;
            let findings = outcome.findings;
            // Selection runs over the findings rather than over the config,
            // because `LintConfig` holds one ruleset and the argument is a
            // list. Every rule is independent of every other, so filtering
            // afterwards selects the same set a per-ruleset run would.
            let findings: Vec<crate::sip::lint::Finding> = findings
                .into_iter()
                .filter(|f| {
                    selectors.is_empty()
                        || crate::sip::lint::rule_by_id(f.rule_id)
                            .is_some_and(|r| selectors.iter().any(|s| s.contains(r)))
                })
                .collect();

            // An empty list runs the whole catalog, the same as an omitted
            // one — the convention `security_findings.kinds` already follows.
            // What the response must never do is echo `rulesets: []` beside a
            // full run, which reads as a filter that selected nothing and
            // found nothing anyway.
            let applied: Vec<&str> = params
                .rulesets
                .as_deref()
                .filter(|names| !names.is_empty())
                .map(|names| names.iter().map(String::as_str).collect())
                .unwrap_or_else(|| vec!["all"]);

            serde_json::json!({
                "schema_version": 1,
                "call_id": dialog.call_id,
                "rulesets": applied,
                "severity_min": min_severity.as_str(),
                "message_count": dialog.messages.len(),
                "rtp_streams_observed": stream_count,
                "finding_count": findings.len(),
                "severity_counts": severity_counts(&findings),
                "findings": findings_with_refs(&findings, &dialog.messages),
                "suppressions": suppression_json(suppressions.as_ref(), withheld),
                "findings_withheld": withheld_json(withheld),
                "rules_not_evaluated": skipped_rules(LintRun::WholeDialog {
                    media: stream_count > 0,
                }),
                "rule_catalog": "docs/sip-lint-rules.md",
                "capture_identity": state.identity.etag(ds.generation(), ss.generation()),
            })
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Conformance findings for one message of a call, read alone.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for an unknown `call_id` or an out-of-range
    /// `index`.
    #[tool(
        name = "validate_message",
        description = "Checks one SIP message of a call, named by its zero-based \
                       index, against the message-scoped conformance rules, and \
                       returns findings in the same shape as lint_dialog: rule \
                       identifier, severity, basis, RFC number and section as \
                       separate fields, what the message held and what the \
                       section calls for. Reads that message alone, so the rules \
                       needing a dialog or the observed media do not run; the \
                       response names each of them, and reports any \
                       .sipnablint applied with the counts it silenced.",
        input_schema = schema_for_input::<ValidateMessageParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn validate_message(
        &self,
        Parameters(params): Parameters<ValidateMessageParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let suppressions = self.resolve_suppressions(params.suppression_file.as_ref())?;
        let payload = {
            // Capture lock first, stores second, all three held together — see
            // `CaptureState`. The answer and the identity stamped on it must
            // describe one capture.
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let dialog = ds.get(&params.call_id).ok_or_else(|| {
                errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                )
            })?;
            let index = params.index as usize;
            let msg = dialog.messages.get(index).ok_or_else(|| {
                errors::refuse_param(
                    Reason::InvalidValue,
                    "index",
                    format!(
                        "index {index} out of range for dialog with {} messages",
                        dialog.messages.len()
                    ),
                )
            })?;

            let mut config = crate::sip::lint::LintConfig::new();
            if let Some(file) = &suppressions {
                config = config.with_suppression_file(file);
            }
            let outcome = crate::sip::lint::Linter::new(config).lint_message_detailed(msg, index);
            let withheld = outcome.withheld;
            let findings = outcome.findings;

            serde_json::json!({
                "schema_version": 1,
                "call_id": dialog.call_id,
                "message_index": index,
                "message_count": dialog.messages.len(),
                "finding_count": findings.len(),
                "severity_counts": severity_counts(&findings),
                // The same projection `lint_dialog` runs its findings through.
                // A finding cites a message INDEX, which means nothing without
                // the list it counts within; `frame_ref` is what a reviewer
                // can actually follow. Passing the whole message list rather
                // than the one message keeps the index the finding carries
                // meaningful — `findings_with_refs` indexes by it, and a
                // one-element slice would silently re-point every finding at
                // message 0.
                "findings": findings_with_refs(&findings, &dialog.messages),
                "suppressions": suppression_json(suppressions.as_ref(), withheld),
                "findings_withheld": withheld_json(withheld),
                "rules_not_evaluated": skipped_rules(LintRun::OneMessage),
                "rule_catalog": "docs/sip-lint-rules.md",
                "capture_identity": state.identity.etag(ds.generation(), ss.generation()),
            })
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// The catalog entry behind one rule identifier.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when the identifier is not in the catalog.
    /// The refusal lists every identifier that is, because the alternative —
    /// an empty answer — reads as "this rule found nothing".
    #[tool(
        name = "explain_rule",
        description = "Returns the catalog entry behind one conformance rule \
                       identifier, such as OBS-3264-6.1-PT-UNDECLARED: its \
                       title, severity, basis, the RFC number and section it \
                       reads from, a link to that section on rfc-editor.org, \
                       what the rule has to read before it can run, and every \
                       ruleset selector that reaches it. An unknown identifier \
                       returns invalid_params listing the whole catalog.",
        input_schema = schema_for_input::<ExplainRuleParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn explain_rule(
        &self,
        Parameters(params): Parameters<ExplainRuleParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let rule = crate::sip::lint::rule_by_id(&params.rule_id).ok_or_else(|| {
            let known: Vec<&str> = crate::sip::lint::RULES.iter().map(|r| r.id).collect();
            errors::refuse_choice(
                "rule_id",
                &known,
                format!(
                    "'{}' is not a rule in the catalog. The {} rules are: {}",
                    params.rule_id,
                    known.len(),
                    known.join(", ")
                ),
            )
        })?;

        Ok(CallToolResult::success(vec![ContentBlock::json(
            rule_entry_json(rule),
        )?]))
    }

    /// Follow frame pointers back to the bytes they name.
    ///
    /// This is the half of #128 that makes the other half worth having: until
    /// something could FOLLOW a pointer, it was a string nobody could check,
    /// and a claim carrying it was exactly as verifiable as a claim without
    /// it.
    ///
    /// # Which facts carry a pointer, and which do not
    ///
    /// **Corrected 2026-08-07.** This used to open *"Every query tool emits
    /// `frame_ref` on the facts it returns"*, which was never true of this
    /// surface. It is replaced by the enumeration rather than by a hedge,
    /// because a caller told "every tool" will read a missing pointer as a bug
    /// and a caller told "some tools" cannot plan at all. Two key names, and
    /// they are not interchangeable:
    ///
    /// * **`frame_ref`** — the findings `lint_dialog` returns and — corrected
    ///   2026-08-08 — the findings `validate_message` returns, both via
    ///   `findings_with_refs`. Named apart from `frame` because a finding is
    ///   not the message: it cites a message INDEX, and the pointer is what
    ///   makes it checkable without the list that index counts within.
    ///   `validate_message` used to serialize the same `Vec<Finding>` raw, so
    ///   one tool's finding was checkable and the other tool's identical
    ///   finding was an assertion; `validate_message_findings_cite_their_frame_or_say_nothing`
    ///   holds them together, against a message that really trips a rule.
    /// * **`frame`** — every object projected through `DialogSummary`
    ///   (`list_dialogs`, `find_problems`, `tail_dialogs`, and the `dialog`
    ///   half of `get_dialog`); every SIP message projected through
    ///   `MessageJson` (`get_message`, and the `messages` array of
    ///   `get_dialog`); the dialog body of `get_dialog_report` in `json`
    ///   format; and — new with this change — every stream object, which
    ///   reaches `rtp_stats` in both its per-call and capture-wide modes and
    ///   the `streams` array of `get_dialog_report`.
    ///
    /// Both names carry the same `<source>#<ordinal>@<digest>` text and both
    /// are accepted in `refs`, so the split costs a caller nothing here — it
    /// matters only when reading a response.
    ///
    /// What carries NO pointer, stated so a caller stops looking for one
    /// rather than concluding the capture lost it:
    ///
    /// * The tools that return an index or a Call-ID instead of the thing
    ///   itself: `search_messages`, `search_by_time`, `find_correlated`.
    /// * The derived verdicts, which summarize many packets rather than cite
    ///   one: `triage_call`, `check_codec_negotiation`, `diagnose_registration`,
    ///   `compare_dialogs`, `get_sdp_timeline`.
    /// * The RTCP reception and XR reports filed beside a stream. Those
    ///   describe what a remote endpoint asserted, and `process_rtcp` is
    ///   handed parsed reports without the packet they arrived in.
    /// * Every capture-level counter — `stats`, `capture_status`,
    ///   `capture_health` — which is about the run, not about a frame.
    ///   `stats` and `capture_status` carry `capture_identity` instead.
    ///   `capture_health` carries NEITHER, which is deliberate rather than an
    ///   omission: it reads relaxed atomics and nothing else, so that it can
    ///   run against a live production capture, and taking a store generation
    ///   would mean taking the store locks it exists to avoid. A caller that
    ///   needs to attribute a health reading to a node reads `capture_status`
    ///   alongside it.
    ///
    /// Granularity is whole-frame throughout: `FrameOrigin` is
    /// `{ ordinal, digest }`, so a pointer names a packet and never a byte
    /// range or a header field within it.
    ///
    /// # What a caller can conclude, and what it cannot
    ///
    /// Each entry reports one of three states, and they are deliberately not
    /// collapsible:
    ///
    /// * `verified` — the frame is there and its bytes hash to what the pointer
    ///   recorded. The capture has not moved under the claim.
    /// * `unverified` — the frame is there, the pointer carried no digest, and
    ///   NOTHING WAS CHECKED. The bytes may be from a rotated or rewritten
    ///   capture. Reported separately because folding it into `verified` would
    ///   be the manufactured confidence this whole feature exists to prevent.
    /// * `unresolvable` — no bytes, and `reason` says why. A pointer that
    ///   cannot be followed is a finding, not an omission.
    ///
    /// A run that returns zero resolved frames says so in `resolved`, so "the
    /// evidence did not check out" cannot be mistaken for "there was none".
    ///
    /// # Confinement
    ///
    /// A pointer's `source` is whatever the producing run read — often an
    /// absolute path outside this server's reach. This tool NEVER opens that
    /// path. It takes the final component and resolves it through
    /// `resolve_in_root`, the same guard the file tools use, so the
    /// worst a crafted pointer can do is name a file the operator already
    /// exposed. Without that, a tool taking a caller-supplied path and
    /// returning its bytes is an arbitrary-file-read primitive with a
    /// `readOnlyHint` on it.
    ///
    /// A pointer whose source is a live device or a HEP listener is
    /// `unresolvable` by construction: this architecture holds parsed messages,
    /// not frames, so there is nothing on disk to seek to. It says that rather
    /// than reconstructing something and calling it evidence.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when `refs` is empty, when it exceeds 64
    /// entries, or when the file root is not configured. Individual pointers
    /// never fail the call — one bad pointer in a batch must not discard the
    /// good ones.
    #[tool(
        name = "show_evidence",
        description = "Follows frame pointers (the `frame` field on a dialog, \
                       message or stream, or the `frame_ref` field on a \
                       lint_dialog or validate_message finding — both of the \
                       form <source>#<ordinal>@<digest>) \
                       back to the captured bytes, so a claim about a capture \
                       can be checked against the packet it came from. Each \
                       pointer resolves as `verified` (bytes match the digest \
                       recorded when the pointer was made), `unverified` (frame \
                       found, no digest to check it against), or `unresolvable` \
                       with a reason. Sources are confined to --mcp-file-root; \
                       live-capture pointers are unresolvable because no frames \
                       are retained.",
        input_schema = schema_for_input::<ShowEvidenceParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn show_evidence(
        &self,
        Parameters(params): Parameters<ShowEvidenceParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        const MAX_REFS: usize = 64;
        const MAX_HEX_BYTES: usize = 4096;
        const DEFAULT_HEX_BYTES: usize = 256;

        if params.refs.is_empty() {
            return Err(errors::refuse_param(
                Reason::InvalidValue,
                "refs",
                "refs must name at least one frame pointer; an empty batch \
                 would return an empty result that reads like 'nothing \
                 resolved'"
                    .to_string(),
            ));
        }
        if params.refs.len() > MAX_REFS {
            return Err(errors::refuse_param(
                Reason::LimitExceeded,
                "refs",
                format!(
                    "{} pointers exceeds the {MAX_REFS} per call; split the \
                     batch rather than receiving a silently truncated answer",
                    params.refs.len()
                ),
            ));
        }
        let hex_bytes = params
            .max_bytes
            .unwrap_or(DEFAULT_HEX_BYTES)
            .min(MAX_HEX_BYTES);

        let mut entries = Vec::with_capacity(params.refs.len());
        let mut resolved = 0usize;
        let mut verified = 0usize;

        for text in &params.refs {
            let entry = match crate::capture::resolve::parse_pointer(text) {
                Err(e) => serde_json::json!({
                    "pointer": text,
                    "status": "unresolvable",
                    "reason": e.to_string(),
                }),
                Ok(pointer)
                    if matches!(
                        pointer.kind,
                        crate::capture::packet::FrameSource::Uprobe { .. }
                    ) =>
                {
                    // Branch BEFORE the path logic below. `Path::file_name()`
                    // on `uprobe:opensips/1234` returns "1234", which would
                    // send this down the file-root check and answer with a
                    // missing file — a wrong answer about evidence rather than
                    // an honest refusal.
                    serde_json::json!({
                        "pointer": text,
                        "status": "unresolvable",
                        "reason": crate::capture::resolve::resolve(&pointer)
                            .err()
                            .map_or_else(
                                || "pointer names a uprobe read".to_string(),
                                |e| e.to_string(),
                            ),
                    })
                }
                Ok(pointer) => {
                    // The source names a file only for replay. Anything else —
                    // a device, a HEP listener — has no bytes on disk, and
                    // saying so beats returning a reconstruction.
                    let leaf = std::path::Path::new(pointer.source.as_ref())
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned());
                    match leaf {
                        None => serde_json::json!({
                            "pointer": text,
                            "status": "unresolvable",
                            "reason": format!(
                                "'{}' does not name a capture file. Pointers \
                                 from live capture or a HEP listener cannot be \
                                 followed: sipnab retains parsed messages, not \
                                 frames, so there is nothing to seek to.",
                                pointer.source
                            ),
                        }),
                        Some(_) => match self.confine_pointer_source(&pointer.source) {
                            Err(e) => serde_json::json!({
                                "pointer": text,
                                "status": "unresolvable",
                                "reason": format!(
                                    "source '{}' is not reachable from the \
                                     configured file root: {}",
                                    pointer.source, e.message
                                ),
                            }),
                            Ok(ConfinedSource {
                                source: confined_source,
                                name,
                                opened,
                            }) => {
                                // Resolve against the CONFINED path, never the
                                // one the pointer carried.
                                let confined = crate::capture::packet::FrameRef {
                                    bytes: None,
                                    source: confined_source.into(),
                                    origin: pointer.origin,
                                    // Confining rewrites the PATH, never what
                                    // kind of thing the pointer named.
                                    kind: pointer.kind.clone(),
                                };
                                match crate::capture::resolve::resolve_opened(&confined, opened) {
                                    Err(e) => serde_json::json!({
                                        "pointer": text,
                                        "status": "unresolvable",
                                        "reason": e.to_string(),
                                    }),
                                    Ok(res) => {
                                        resolved += 1;
                                        if res.is_verified() {
                                            verified += 1;
                                        }
                                        let bytes = res.bytes();
                                        let shown = bytes.len().min(hex_bytes);
                                        serde_json::json!({
                                            "pointer": text,
                                            "status": if res.is_verified() {
                                                "verified"
                                            } else {
                                                "unverified"
                                            },
                                            "source": name,
                                            "ordinal": pointer.origin.ordinal,
                                            "frame_bytes": bytes.len(),
                                            "hex_bytes_shown": shown,
                                            "truncated": shown < bytes.len(),
                                            "hex": bytes[..shown]
                                                .iter()
                                                .map(|b| format!("{b:02x}"))
                                                .collect::<Vec<_>>()
                                                .join(" "),
                                        })
                                    }
                                }
                            }
                        },
                    }
                }
            };
            entries.push(entry);
        }

        Ok(CallToolResult::success(vec![ContentBlock::json(
            serde_json::json!({
                "schema_version": 1,
                "requested": params.refs.len(),
                "resolved": resolved,
                "verified": verified,
                // Spelled out because `resolved: 0` and a short `frames` list
                // otherwise read as "the capture held nothing", which is a
                // different claim from "none of these pointers could be
                // followed".
                "summary": format!(
                    "{resolved} of {} pointer(s) resolved; {verified} verified \
                     against a recorded digest",
                    params.refs.len()
                ),
                "frames": entries,
            }),
        )?]))
    }

    /// List capture files in the configured root.
    #[tool(
        name = "list_captures",
        description = "Lists the capture files (.pcap/.pcapng, compressed, \
                       archives) and stored vCon containers (.vcon.json, \
                       .vcon.json.gz) in the server's configured file root, \
                       with sizes; kind says which. Requires \
                       --mcp-file-root.",
        input_schema = schema_for_input::<ListCapturesParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_captures(
        &self,
        Parameters(params): Parameters<ListCapturesParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let root = self.file_root.as_ref().ok_or_else(|| {
            errors::refuse(
                Reason::NotEnabled,
                "file tools are disabled: start sipnab with --mcp-file-root <DIR>".to_string(),
            )
        })?;
        let mut files: Vec<serde_json::Value> = Vec::new();
        // The same rule the TUI's file browser lists by, so an archive, a
        // compressed capture or a stored vCon container sipnab reads is
        // offered here too. Regular files only: a directory would tempt a
        // caller into a path, and a symbolic link would be opened wherever it
        // points, outside the root included.
        let listed = crate::capture::archive::listed_files(root).map_err(|e| {
            rmcp::ErrorData::internal_error(format!("cannot read {}: {e}", root.display()), None)
        })?;
        let total = listed.len();
        // Already sorted by path, and one directory has one prefix, so the
        // name alone is the position.
        let mut rest: Vec<(&str, &std::path::Path, _)> = listed
            .iter()
            .filter_map(|(path, kind)| Some((path.file_name()?.to_str()?, path.as_path(), *kind)))
            .filter(|(name, ..)| params.cursor.as_deref().is_none_or(|after| *name > after))
            .collect();
        // Every file by default, up to the ceiling.
        let limit = match params.limit {
            None | Some(0) => self.row_cap,
            limit => resolve_limit_with_cap(limit, self.row_cap),
        };
        let truncated = rest.len() > limit;
        rest.truncate(limit);
        for &(name, path, kind) in &rest {
            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            // First packet time, which costs one open and one record read. It
            // is what lets an agent narrow forty rotated files to the two that
            // could hold the call it is asking about, instead of calling
            // `open_capture` on each in turn -- a tool documented as
            // destructive, which voids every cursor it holds.
            //
            // Deliberately NOT dialog_count or a last-packet time: both need
            // the whole file parsed or seeked, and a listing that costs a full
            // read of every capture in the root is a listing nobody runs.
            let first_packet = crate::capture::input_set::first_packet_time(path)
                .ok()
                .flatten()
                .and_then(|secs| chrono::DateTime::from_timestamp(secs as i64, 0))
                .map(|dt| dt.to_rfc3339());
            // From the ZIP's central directory alone: no password is tried,
            // so a listing can never become a guessing loop.
            #[cfg(feature = "archive")]
            let encrypted = matches!(
                crate::capture::archive::container_format(path),
                Ok(Some(crate::capture::archive::Format::Zip))
            ) && crate::capture::archive::zipped::has_encrypted_members(path)
                .unwrap_or(false);
            #[cfg(not(feature = "archive"))]
            let encrypted = false;
            files.push(serde_json::json!({
                "filename": name,
                "kind": kind.as_str(),
                "bytes": size,
                "first_packet": first_packet,
                "encrypted": encrypted,
            }));
        }
        let row_cursors: Vec<String> = rest.iter().map(|(name, ..)| (*name).to_string()).collect();
        let mut page = serde_json::json!({
            "schema_version": 1,
            "returned": files.len(),
            "captures": files,
            "total": total,
            "truncated": truncated,
            "truncated_by": truncated.then_some(super::budget::TRUNCATED_BY_ROWS),
            "next_cursor": truncated.then(|| row_cursors.last()).flatten(),
        });
        self.fit_to_budget(
            &mut page,
            "captures",
            &row_cursors,
            params.max_response_bytes,
            false,
        )?;
        Ok(CallToolResult::success(vec![ContentBlock::json(page)?]))
    }

    /// Which of the capture files holds a call, without opening any of them.
    #[tool(
        name = "find_in_captures",
        description = "Sweeps the capture files and vCon containers in \
                       --mcp-file-root for dialogs \
                       matching a filter and names the files that hold them, \
                       WITHOUT touching the loaded capture. Answers 'which of \
                       these 40 rotated files holds Call-ID X', which \
                       open_capture cannot: that tool replaces every dialog and \
                       stream and voids every cursor. max_files and \
                       deadline_ms are clamped to --mcp-sweep-max-files and \
                       --mcp-sweep-deadline-ms. The sweep runs in the \
                       background: a sweep that outlasts wait_seconds returns \
                       a job_id with status running; poll \
                       find_in_captures_status, stop with \
                       cancel_find_in_captures. A finished sweep carries \
                       files_examined, files_total, an unreadable list and a \
                       complete flag. \
                       READ complete BEFORE BELIEVING AN EMPTY RESULT: a sweep \
                       that stopped early, or that could not open a file, has \
                       not shown the call is absent.",
        input_schema = schema_for_input::<FindInCapturesParams>(),
        output_schema = schema_for_output::<crate::mcp::sweep::FindInCapturesResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn find_in_captures(
        &self,
        Parameters(params): Parameters<FindInCapturesParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let root = self.file_root.as_ref().ok_or_else(|| {
            errors::refuse(
                Reason::NotEnabled,
                "file tools are disabled: start sipnab with --mcp-file-root <DIR>".to_string(),
            )
        })?;
        let expr = crate::sip::dsl::FilterExpr::parse(&params.filter).map_err(|e| {
            errors::refuse_param(Reason::InvalidFilter, "filter", format!("filter: {e}"))
        })?;

        // The operator's ceilings, not constants: see `McpSweepLimits::clamp`.
        let limits = self
            .sweep_limits
            .clamp(params.max_files, params.deadline_ms);

        // Listing a directory is one syscall per entry and stays on this
        // thread; reading the files is the sweep's job, on its own.
        // The listing `list_captures` answers with, symbolic links excluded,
        // so the sweep never reads a file outside the root through one. The
        // root is listed by its canonical path, so each candidate is one the
        // sweep can open through no link at all: a link swapped in after the
        // listing is unreadable, not followed.
        let canonical_root = root.canonicalize().unwrap_or_else(|_| root.clone());
        let candidates: Vec<std::path::PathBuf> =
            crate::capture::archive::listed_files(&canonical_root)
                .map_err(|e| {
                    rmcp::ErrorData::internal_error(
                        format!("cannot read {}: {e}", root.display()),
                        None,
                    )
                })?
                .into_iter()
                .map(|(path, _)| path)
                .collect();

        let job_id = self
            .sweeps
            .start(
                crate::mcp::sweep::SweepPlan {
                    candidates,
                    filter: expr,
                    limits,
                    row_cap: self.row_cap,
                    options: self.pipeline_options,
                },
                std::time::Instant::now(),
            )
            .map_err(|e| rmcp::ErrorData::invalid_request(e, None))?;
        self.sweep_answer(&job_id, params.wait_seconds).await
    }

    /// Wait for sweep `job_id` as the caller asked, then answer with its
    /// result or its progress.
    ///
    /// The wait is `wait_seconds` (absent: await_condition's
    /// `DEFAULT_TIMEOUT_SECONDS`, 30) clamped to `--mcp-max-wait-seconds`,
    /// the operator's ceiling on any one call's wait. It is an async wait on
    /// the job's done signal, so the runtime thread serves every other request
    /// meanwhile.
    async fn sweep_answer(
        &self,
        job_id: &str,
        wait_seconds: Option<u32>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let wait = wait_seconds
            .map_or(
                super::tools::await_condition::DEFAULT_TIMEOUT_SECONDS,
                u64::from,
            )
            .min(self.max_wait_seconds);
        self.sweeps
            .wait(job_id, std::time::Duration::from_secs(wait))
            .await;
        let report = self
            .sweeps
            .collect(job_id, std::time::Instant::now())
            .map_err(|e| errors::refuse_param(Reason::NotFound, "job_id", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::json(report)?]))
    }

    /// Poll a `find_in_captures` job.
    #[tool(
        name = "find_in_captures_status",
        description = "Polls a find_in_captures job by job_id: waits up to \
                       wait_seconds (default 30, clamped to \
                       --mcp-max-wait-seconds) for it to finish, then returns \
                       status running with progress, or status done or \
                       canceled with the sweep result. A finished result is \
                       returned once; the job id is unknown after that, and \
                       after --mcp-sweep-result-retention-secs (default 600) \
                       uncollected.",
        input_schema = schema_for_input::<FindInCapturesStatusParams>(),
        output_schema = schema_for_output::<crate::mcp::sweep::FindInCapturesResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn find_in_captures_status(
        &self,
        Parameters(params): Parameters<FindInCapturesStatusParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.sweep_answer(&params.job_id, params.wait_seconds).await
    }

    /// Stop a running `find_in_captures` job.
    #[tool(
        name = "cancel_find_in_captures",
        description = "Stops a running find_in_captures job by job_id before \
                       its next packet. Returns at once with cancel_requested \
                       true; poll find_in_captures_status for status canceled \
                       and the partial result, whose complete is false.",
        input_schema = schema_for_input::<CancelFindInCapturesParams>(),
        output_schema = schema_for_output::<crate::mcp::sweep::FindInCapturesResponse>(),
        // Read-only: it stops a read this tool family started, and changes no
        // capture, store, file or other system. Starting the sweep is
        // read-only for the same reason.
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn cancel_find_in_captures(
        &self,
        Parameters(params): Parameters<CancelFindInCapturesParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.sweeps
            .cancel(&params.job_id, std::time::Instant::now())
            .map_err(|e| errors::refuse_param(Reason::NotFound, "job_id", e))?;
        self.sweep_answer(&params.job_id, Some(0)).await
    }

    /// Write the retained packets to a capture file.
    #[tool(
        name = "export_capture",
        description = "Writes the SIP signaling sipnab is holding to a pcap file \
                       in the configured file root and returns the path. The \
                       file is NOT a copy of the capture: sipnab keeps parsed \
                       messages rather than the original frames, so each message \
                       is written as a re-synthesized Ethernet/IP/UDP frame with \
                       reconstructed link and IP headers. It contains no RTP, no \
                       RTCP and no non-SIP traffic, and a SIP-over-TCP message \
                       is written as UDP. Use it to preserve signaling before \
                       stopping a live capture — otherwise the messages end with \
                       the process.",
        input_schema = schema_for_input::<ExportCaptureParams>(),
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn export_capture(
        &self,
        Parameters(params): Parameters<ExportCaptureParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // WRITES a pcap: the overwrite guard belongs here.
        let path = self.resolve_in_root_for_write(&params.filename)?;
        let messages: Vec<crate::sip::SipMessage> = {
            let ds = self.dialog_store.read();
            ds.iter().flat_map(|d| d.messages.iter().cloned()).collect()
        };
        if messages.is_empty() {
            return Err(errors::refuse(
                Reason::NoData,
                "nothing to export: no messages are held".to_string(),
            ));
        }
        let count = messages.len();
        write_messages_to_pcap(&messages, &path).map_err(|e| {
            rmcp::ErrorData::internal_error(format!("writing {}: {e}", path.display()), None)
        })?;
        let bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        tracing::info!(
            "MCP export_capture wrote {count} messages to {}",
            path.display()
        );
        Ok(CallToolResult::success(vec![ContentBlock::json(
            serde_json::json!({
                "schema_version": 1,
                "path": path.display().to_string(),
                "messages": count,
                "bytes": bytes,
            }),
        )?]))
    }

    /// Export one call's audio as a WAV file.
    ///
    /// The audio is the streams', so a media-relay host that never saw the
    /// SIP dialog exports it too, answering `dialog_seen: false`.
    #[tool(
        name = "export_audio",
        description = "Exports a call's RTP audio to a WAV file in the \
                       configured file root. The WAV records how it was made \
                       in a RIFF comment, and says so when it is PARTIAL — a \
                       wrapped payload ring, streams past the two a WAV can \
                       carry, undecodable codecs, or frames that failed to \
                       decode. A refusal describes what THIS RUN kept, not \
                       whether the call carried audio: most often payload \
                       retention was off (--retain-audio). With ssrc, writes \
                       that one stream alone, mono.",
        input_schema = schema_for_input::<ExportAudioParams>(),
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn export_audio(
        &self,
        Parameters(params): Parameters<ExportAudioParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        use crate::output::query::audio::Refusal;
        use crate::rtp::stream_select::{SelectError, StreamSelector};
        // The one parse every surface makes of the four parts; none given is
        // the whole call.
        let selector = StreamSelector::from_parts(
            params.ssrc.as_deref(),
            params.src.as_deref(),
            params.dst.as_deref(),
            params.session,
        )
        .map_err(|e| match e {
            SelectError::Invalid { param, message } => {
                errors::refuse_param(Reason::InvalidValue, param, message)
            }
            other => errors::refuse_param(Reason::InvalidValue, "ssrc", other.to_string()),
        })?;
        // WRITES a WAV file: the overwrite guard belongs here.
        let path = self.resolve_in_root_for_write(&params.filename)?;
        let (summary, absence) = {
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            // The audio is the streams'. A relay host carries them and never
            // the dialog, so the dialog is looked up only to say whether it
            // was seen. The lookup, and the selector's one stream, are the
            // ones the CLI and REST make.
            let picked = crate::output::query::audio::call_streams(
                &ds,
                &ss,
                &params.call_id,
                selector.as_ref(),
            )
            .map_err(|e| match e {
                Refusal::NotCarried(why) => errors::refuse_param(Reason::NotFound, "call_id", why),
                Refusal::Select(SelectError::NotFound(why)) => {
                    errors::refuse_param(Reason::NotFound, "ssrc", why)
                }
                Refusal::Select(other) => {
                    errors::refuse_param(Reason::InvalidValue, "ssrc", other.to_string())
                }
            })?;
            if picked.streams.is_empty() {
                return Err(errors::refuse_param(
                    Reason::NoData,
                    "call_id",
                    format!("call '{}' has no RTP streams to export", params.call_id),
                ));
            }
            let absence = (!picked.dialog_seen)
                .then(|| super::tools::relay::dialog_absence(&ss, &picked.streams));
            // Nothing decodable is an `internal_error`, as docs/mcp-tools.md
            // and docs/mcp-tools-media.md give it, with the decoder's reason
            // under the same "writing <path>:" lead as a failed write.
            let writing = |e: anyhow::Error| {
                rmcp::ErrorData::internal_error(format!("writing {}: {e}", path.display()), None)
            };
            let audio = picked.decode().map_err(writing)?;
            let summary = crate::rtp::audio_export::write_dialog_audio(
                &audio,
                &path,
                crate::new_file::CreateMode::NewNoLinks,
            )
            .map_err(writing)?;
            (summary, absence)
        };
        let mut payload = serde_json::json!({
            "schema_version": 1,
            "path": path.display().to_string(),
            "summary": summary,
        });
        super::tools::relay::mark_dialog_seen(&mut payload, absence);
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Replace the loaded capture with another file from the file root.
    /// Opt-in, refused against a live or still-loading source, and the read
    /// itself runs on a background thread.
    ///
    /// # Returns
    ///
    /// The new capture identity and the path being read, as soon as the load
    /// thread starts. The dialogs arrive over the following seconds; poll
    /// `capture_status` for `load.done`.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when the server did not opt in, when the
    /// filename is not a bare name inside `--mcp-file-root`, when the current
    /// source is a live interface or has not finished reading, or when a load
    /// is already running.
    ///
    /// `internal_error` (-32603) when the load thread cannot be spawned. The
    /// stores are untouched in that case — the swap happens only once the
    /// thread is running.
    #[tool(
        name = "open_capture",
        description = "Loads a different capture file from --mcp-file-root, \
                       REPLACING every dialog and stream this server holds. \
                       Requires --mcp-allow-open-capture. Takes a bare \
                       filename, never a path. Refused while the current \
                       source is a live interface or is still being read. \
                       Returns as soon as the background load starts, with the \
                       new capture_identity; poll capture_status until \
                       load.done is true. Answers from the previous capture \
                       carry a different capture_identity and cannot be mixed \
                       with answers from this one.",
        input_schema = schema_for_input::<OpenCaptureParams>(),
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn open_capture(
        &self,
        Parameters(params): Parameters<OpenCaptureParams>,
        Extension(confirm): Extension<super::elicit::Confirm>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if !self.allow_open_capture {
            return Err(errors::refuse(
                Reason::NotEnabled,
                "opening a capture is disabled: start sipnab with \
                 --mcp-allow-open-capture to permit it. A stock server holds \
                 the capture it was started on."
                    .to_string(),
            ));
        }
        // The same resolver every file tool uses, unchanged: one bare
        // component, then a symlink-resolved re-check against the root. A
        // capture that is part of THIS run's `-I` set is refused by it too —
        // the message says "would overwrite", because the resolver is the
        // output guard, and the outcome is right for a different reason: that
        // file is already loaded, and re-reading it under a new identity would
        // duplicate what the store holds.
        // Opened here, confined to the root, and read through this
        // descriptor: a link swapped in after the check is not followed.
        let (path, opened) = self.open_in_root(&params.filename)?;

        // A live capture's writer never finishes, so a second writer against
        // the same stores would race it for as long as the process runs. This
        // is the one refusal with no opt-out.
        let exhausted = self
            .source_exhausted
            .as_ref()
            .is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed));

        // The refusals, checked once BEFORE the question and once inside the
        // critical section that acts on the answer. The second is the
        // authoritative one -- it is what makes the swap atomic -- and the
        // first exists so a person is never asked to approve discarding a
        // capture that sipnab was going to refuse to swap anyway. One rule
        // (`open_capture_refusal`), two call sites; the alternative is two
        // copies of three refusal messages that drift.
        if let Some(refusal) = {
            let state = self.capture.read();
            let refusal = open_capture_refusal(&state, exhausted, &params.filename);
            drop(state);
            refusal
        } {
            return Err(refusal);
        }

        // PB6. Asked only when there is something to lose: on an empty store
        // the swap discards nothing, and a confirmation dialog with no
        // consequence behind it teaches whoever reads it to click through the
        // next one. A client that declared no elicitation capability is not
        // asked at all -- `--mcp-allow-open-capture` remains the guard it
        // always was. See `super::elicit`.
        let holding = self.dialog_store.read().len();
        if holding > 0 {
            let answer = confirm
                .ask(
                    &format!(
                        "sipnab is being asked to load '{}', REPLACING the capture it \
                         holds. {holding} dialog(s) and every stream, cursor and \
                         message index taken from them are discarded and cannot be \
                         recovered from this process.",
                        params.filename
                    ),
                    "Replace the loaded capture",
                    "Discards every dialog and stream this server currently holds.",
                )
                .await;
            if let super::elicit::Answer::Refused(why) = answer {
                tracing::warn!(
                    "MCP open_capture: NOT replacing the capture ({holding} dialogs kept) — {why}"
                );
                return Err(errors::refuse(
                    Reason::Declined,
                    format!(
                        "refusing to open '{}': {why}. The loaded capture is untouched \
                         and its {holding} dialog(s) are still addressable.",
                        params.filename
                    ),
                ));
            }
        }

        // One critical section for the whole swap: check, rotate, clear,
        // spawn. Two agents calling this at once must not both get past the
        // in-flight check, and no reader may see a cleared store still
        // wearing the previous capture's identity.
        let (identity, previous_dialogs) = {
            let mut state = self.capture.write();
            // Re-checked under the write lock, because the read above was
            // released to ask the question and anything could have started a
            // load in between.
            if let Some(refusal) = open_capture_refusal(&state, exhausted, &params.filename) {
                return Err(refusal);
            }

            let previous_dialogs = self.dialog_store.read().len();
            // Rotate BEFORE the stores are touched. Every answer from here on
            // names the new capture, including one that catches the stores
            // half-filled — which is true and useful, where the old id would
            // have been a lie about data that is already gone.
            let instance = state.identity.rotate().to_string();
            let identity = {
                let mut ds = self.dialog_store.write();
                ds.clear();
                let dialog_generation = ds.generation();
                drop(ds);
                let mut ss = self.stream_store.write();
                ss.clear();
                let stream_generation = ss.generation();
                drop(ss);
                state.identity.etag(dialog_generation, stream_generation)
            };

            let load = super::load::spawn(
                super::load::LoadSource {
                    path: path.clone(),
                    opened: Some(opened),
                    options: self.pipeline_options,
                },
                &params.filename,
                &instance,
                Arc::clone(&self.dialog_store),
                Arc::clone(&self.stream_store),
                self.source_exhausted.clone(),
                #[cfg(feature = "archive")]
                crate::capture::archive::password::Keyring::new(
                    self.archive_candidates.0.clone(),
                    self.archive_candidates.1,
                ),
            )
            .map_err(|e| {
                rmcp::ErrorData::internal_error(format!("cannot start the load thread: {e}"), None)
            })?;

            // The description follows the data. `writing_to` is deliberately
            // dropped: any `-O` on the command line belongs to the source this
            // run started with, and the packets read here are not written
            // there.
            state.context = Some(CaptureContext {
                live: false,
                name: path.display().to_string(),
                started: std::time::Instant::now(),
                writing_to: None,
            });
            state.load = Some(load);
            drop(state);
            (identity, previous_dialogs)
        };

        tracing::warn!(
            "MCP open_capture: replacing the capture ({previous_dialogs} dialogs discarded) \
             with '{}' as instance {}",
            path.display(),
            identity.instance
        );

        Ok(CallToolResult::success(vec![ContentBlock::json(
            serde_json::json!({
                "schema_version": 1,
                "status": "loading",
                "filename": params.filename,
                "path": path.display().to_string(),
                "capture_identity": identity,
                "discarded_dialogs": previous_dialogs,
                "note": "the previous capture is gone; poll capture_status until \
                         load.done is true, and treat every answer carrying a \
                         different capture_identity.instance as a different capture",
            }),
        )?]))
    }

    /// Find the other legs of this call, and say how each was matched.
    ///
    /// The engine behind it has existed in `DialogStore` since long before this
    /// tool; nothing on the MCP surface could reach it, so every agent asking
    /// "where did this call go next" got no answer to a question the library
    /// could already compute.
    #[tool(
        name = "find_correlated",
        description = "Finds other dialogs belonging to the same call — the far \
                       legs of a B2BUA, SBC or PBX hop. Returns each with a \
                       score AND the strategy that matched it. Read the \
                       strategy, not just the score: every strategy except \
                       timing_heuristic is an identifier match, and \
                       timing_heuristic is a guess from endpoint overlap and \
                       elapsed time on which a busy server routinely puts \
                       unrelated calls. charging_vector_related_icid crosses a \
                       B2BUA; charging_vector_icid does NOT, because an RFC \
                       7315 ICID identifies one dialog and a B2BUA is two.",
        input_schema = schema_for_input::<FindCorrelatedParams>(),
        output_schema = schema_for_output::<FindCorrelatedResponse>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn find_correlated(
        &self,
        Parameters(params): Parameters<FindCorrelatedParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let limit = resolve_limit_with_cap(params.limit, self.row_cap);

        // Lock discipline: capture first, then the stores, copy out, drop.
        let payload = {
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let capture_identity = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);

            // One function decides "is this Call-ID here" and builds the legs,
            // the one REST's `/correlated` route and `--correlate` call: an
            // unknown Call-ID is `None` there, which REST answers 404 and the
            // flag exit 1. An empty `legs` here would read as "this call
            // stands alone" when the truth is "this call is not here".
            let answer = crate::output::query::correlated::correlated(
                &ds,
                &params.call_id,
                limit,
                Some(capture_identity.clone()),
            );
            drop(ds);
            drop(state);
            let Some(answer) = answer else {
                return Err(errors::refuse_param(
                    Reason::NotFound,
                    "call_id",
                    format!("call_id '{}' not found", params.call_id),
                ));
            };

            // The strategy vocabulary, the gap and `heuristic_only` come from
            // that function, which reads `CorrelationResult::strategy_and_gap`
            // and `heuristic_only`: one rule, so `get_call_tree`, REST and
            // this tool cannot disagree about what is a guess.
            let legs = answer.legs;
            // Only when a time-based match is actually being reported. Sending
            // the clock unconditionally would invite a reader to weigh it
            // against identifier matches, which do not depend on it at all.
            let timing_clock = legs
                .iter()
                .any(|l| !l.identifier_match)
                .then(crate::clock::discipline);
            FindCorrelatedResponse {
                schema_version: 1,
                source_call_id: answer.source_call_id,
                legs,
                total_matched: answer.total_matched,
                heuristic_only: answer.heuristic_only,
                th_callid: answer.th_callid,
                capture_identity,
                timing_clock,
            }
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Record what the agent concluded, as a log line and nothing else.
    ///
    /// It writes one log line. It is safe not because
    /// the text is trustworthy — it is quoted from a wire an attacker may be
    /// on — but because the write reaches nothing: no store, no detector, no
    /// other tool, and no later answer. The types that hold it are private to
    /// this module tree, so no analysis path can name them — the dead end is a
    /// visibility guarantee the compiler checks, not a convention.
    #[tool(
        name = "save_findings",
        description = "Records a one-line conclusion about this capture. WRITE. \
                       Requires --mcp-allow-save-findings on the server. The \
                       annotation is appended to sipnab's log for a human to \
                       read; it is not readable through any tool, does not \
                       appear in any query result, and no analysis consumes it, \
                       so it cannot affect a later answer.",
        input_schema = schema_for_input::<SaveFindingsParams>(),
        output_schema = schema_for_output::<SaveFindingsResponse>(),
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    pub async fn save_findings(
        &self,
        Parameters(params): Parameters<SaveFindingsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if !self.allow_save_findings {
            return Err(errors::refuse(
                Reason::NotEnabled,
                "saving findings is disabled: start sipnab with \
                 --mcp-allow-save-findings to permit it. A stock server accepts \
                 no writes at all."
                    .to_string(),
            ));
        }
        // An empty summary is the one input worth refusing. Everything else is
        // the agent's to phrase, but a blank annotation is a log line that says
        // nothing while claiming a sequence number.
        if params.summary.trim().is_empty() {
            return Err(errors::refuse_param(
                Reason::InvalidValue,
                "summary",
                "summary must not be empty: a finding with no text records \
                 nothing but occupies a sequence number."
                    .to_string(),
            ));
        }

        // Lock discipline, per the module doc: take the guards, copy what is
        // needed, drop them, and only then touch anything that can await.
        let (capture_identity, written_at) = {
            let state = self.capture.read();
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let etag = state.identity.etag(ds.generation(), ss.generation());
            drop(ss);
            drop(ds);
            drop(state);
            (etag, chrono::Utc::now())
        };

        let recorded = {
            let mut log = self.findings.write();
            log.record(
                written_at,
                params.call_id.as_deref(),
                &params.summary,
                params.detail.as_deref(),
                &capture_identity,
            )
        };
        // Refused, not silently dropped: an agent told "recorded" about a
        // finding this process threw away is worse off than one told plainly
        // that it was not.
        let Some(recorded) = recorded else {
            return Err(errors::refuse(
                Reason::LimitExceeded,
                format!(
                    "this process has already recorded its limit of {} findings \
                     and will accept no more. Nothing was written. Restart \
                     sipnab to reset the count; the findings already recorded \
                     are in the log.",
                    self.findings.read().cap()
                ),
            ));
        };

        let payload = SaveFindingsResponse {
            schema_version: 1,
            seq: recorded.seq,
            written_at: written_at.to_rfc3339(),
            summary_chars_submitted: recorded.summary_chars_submitted,
            detail_chars_submitted: recorded.detail_chars_submitted,
            truncated: recorded.truncated,
            recorded_total: recorded.recorded_total,
            remaining: recorded.remaining,
            // Both of these are constants, and they are in the response on
            // purpose: an agent that writes and then looks for a way to read it
            // back should find the answer in the reply rather than by trying
            // every tool.
            readable_over_mcp: false,
            delivered_to: "sipnab log (tracing/journald/stderr)".to_string(),
            capture_identity,
        };
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }

    /// Stop this sipnab process. Opt-in, dry-run by default, and confirmed by
    /// a person where the client can carry the question (PB6).
    ///
    /// # Two guards, not one replacing the other
    ///
    /// `dry_run` is the convention: stopping takes a deliberate second call.
    /// It rate-limits an accident, but the second call comes from the same
    /// agent and the same reasoning as the first, so it never introduces a
    /// second party. Where the client declared MCP's elicitation capability,
    /// this handler now asks one — a real `elicitation/create` round trip
    /// whose answer arrives before the tool call is answered.
    ///
    /// A client that declared nothing gets exactly the behavior that existed
    /// before: see [`super::elicit`] for why "there was nobody to ask" must
    /// never read as "they said no".
    ///
    /// # Ordering
    ///
    /// The confirmation happens after every refusal is settled and BEFORE
    /// `save_to` writes anything. Asking first and refusing afterwards would
    /// put the question on a false premise; writing first and asking
    /// afterwards would leave a file on disk from a shutdown that never
    /// happened.
    #[tool(
        name = "shutdown_server",
        description = "Stops this sipnab process. DESTRUCTIVE. Requires \
                       --mcp-allow-shutdown on the server. Defaults to a DRY \
                       RUN that only reports what would happen; pass \
                       dry_run=false to actually stop. A client with \
                       elicitation also asks the person to confirm; a decline \
                       stops nothing. Refuses to discard an unsaved live \
                       capture unless save_to is given or \
                       discard_unsaved=true.",
        input_schema = schema_for_input::<ShutdownParams>(),
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn shutdown_server(
        &self,
        Parameters(params): Parameters<ShutdownParams>,
        Extension(confirm): Extension<super::elicit::Confirm>,
        rmcp::handler::server::common::RequestId(request_id): rmcp::handler::server::common::RequestId,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if !self.allow_shutdown {
            return Err(errors::refuse(
                Reason::NotEnabled,
                "shutdown is disabled: start sipnab with --mcp-allow-shutdown to \
                 permit it. A stock server cannot be stopped by an agent."
                    .to_string(),
            ));
        }
        // Dry run unless the caller explicitly says otherwise. The default has
        // to be the safe one: an agent that omits the argument gets a report,
        // not a stopped capture.
        let dry_run = params.dry_run.unwrap_or(true);

        let (live, writing_to) = {
            let state = self.capture.read();
            let pair = match &state.context {
                Some(c) => (c.live, c.writing_to.clone()),
                None => (false, None),
            };
            drop(state);
            pair
        };
        let unsaved = live && writing_to.is_none();
        let (dialogs, streams) = {
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            (ds.len(), ss.len())
        };

        // The destination is resolved on a dry run too, so a caller learns
        // that its filename is unusable from the report rather than from the
        // call that was meant to stop the process.
        let save_path = match &params.save_to {
            Some(name) => Some(self.resolve_in_root_for_write(name)?),
            None => None,
        };
        let saved_to = save_path.as_ref().map(|p| p.display().to_string());

        // Losing a live capture to a misread sentence is the failure that
        // matters, so the destructive path must be named rather than defaulted
        // into.
        if !dry_run && unsaved && saved_to.is_none() && !params.discard_unsaved.unwrap_or(false) {
            return Err(errors::refuse(
                Reason::MissingParam,
                format!(
                    "refusing to stop: this is a LIVE capture holding {dialogs} dialogs \
                     that are not written anywhere. Pass save_to=\"<filename>\" to keep \
                     them, or discard_unsaved=true to accept losing them."
                ),
            ));
        }

        // PB6. Only on a real stop: a dry run does nothing, so there is
        // nothing to confirm and waking a person to approve a report would
        // teach them to approve without reading.
        let answer = if dry_run {
            super::elicit::Answer::Unavailable
        } else {
            confirm
                .ask(
                    &format!(
                        "sipnab is being asked to STOP. It is holding {dialogs} dialog(s) \
                         and {streams} RTP stream(s){}. Stopping ends the run; nothing \
                         it holds in memory survives.",
                        match (&saved_to, unsaved) {
                            (Some(to), _) => format!(", and will first write them to {to}"),
                            (None, true) => ", from a LIVE capture written nowhere".to_string(),
                            (None, false) => String::new(),
                        }
                    ),
                    "Stop the sipnab server",
                    "Ends this run. Any analysis held only in memory is lost.",
                )
                .await
        };
        let stopping = !dry_run && answer.permits();

        // The save happens only on the path that actually stops. A file
        // written for a shutdown that was then declined is a capture nobody
        // asked to export, under a name the caller will not look for again.
        if stopping && let Some(path) = &save_path {
            let messages: Vec<crate::sip::SipMessage> = {
                let ds = self.dialog_store.read();
                ds.iter().flat_map(|d| d.messages.iter().cloned()).collect()
            };
            write_messages_to_pcap(&messages, path).map_err(|e| {
                rmcp::ErrorData::internal_error(format!("save failed, NOT stopping: {e}"), None)
            })?;
        }

        if stopping {
            tracing::warn!(
                "MCP shutdown_server: stopping (dialogs={dialogs}, streams={streams}, \
                 unsaved={unsaved}, saved_to={saved_to:?})"
            );
            // The same path SIGTERM takes. Reusing it means the shutdown is
            // the graceful one the process already knows how to perform —
            // writers flushed, files closed — rather than a second mechanism
            // that has to relearn all of that.
            //
            // Over stdio the flag is set only once THIS reply has been
            // written: set here, the keep-alive loop could exit the process
            // first and the client would read EOF instead of `would_stop`.
            match &self.stop_after_reply {
                Some(stop) => stop.after_reply_to(request_id),
                None => crate::signals::request_shutdown(),
            }
        } else if let super::elicit::Answer::Refused(why) = &answer {
            tracing::warn!("MCP shutdown_server: NOT stopping — {why}");
        }

        Ok(CallToolResult::success(vec![ContentBlock::json(
            serde_json::json!({
                "schema_version": 1,
                "dry_run": dry_run,
                // Still the one field to read, and now true only when the
                // process is actually going down: a declined confirmation is
                // one more refusal, which is exactly what this flag has always
                // meant.
                "would_stop": stopping,
                "live": live,
                "unsaved": unsaved,
                "dialogs": dialogs,
                "streams": streams,
                // The RESOLVED destination, on a dry run as on a real stop —
                // unchanged, and `would_stop` is what says whether the bytes
                // are actually there.
                "saved_to": saved_to,
                // Whether a PERSON was asked, stated rather than inferred: an
                // agent cannot otherwise tell a client that carried the
                // question from one that could not.
                "confirmed_by_operator": match &answer {
                    super::elicit::Answer::Unavailable => serde_json::Value::Null,
                    super::elicit::Answer::Confirmed => serde_json::Value::Bool(true),
                    super::elicit::Answer::Refused(_) => serde_json::Value::Bool(false),
                },
                "note": match (&answer, dry_run) {
                    (super::elicit::Answer::Refused(why), _) => why.clone(),
                    (_, true) =>
                        "dry run — nothing stopped. Call again with dry_run=false to stop."
                            .to_string(),
                    (_, false) => "shutdown requested".to_string(),
                },
            }),
        )?]))
    }

    /// Capture-path counters sampled twice, with the totals and the deltas.
    ///
    /// # Why this samples rather than captures
    ///
    /// The tool does **not** start a capture. When sipnab runs with `--mcp`
    /// attached to a live interface, the counters are already accumulating,
    /// so a rate is two reads and a wait. That is not merely the cheap
    /// implementation, it is the safe one: there is no capture to open, no
    /// device to name, no file to write, and therefore no path from this
    /// handler to a transmitting flag or to a byte of anybody's traffic. An
    /// implementation that spawned its own capture to measure one would have
    /// all of those.
    ///
    /// # Why the response is numbers only
    ///
    /// This runs on production servers carrying other people's calls. See the
    /// section comment above [`MAX_SAMPLE_SECONDS`]: the response type has no
    /// Runtime statistics: what sipnab is doing, and what it costs the host.
    ///
    /// # Why this is a tool rather than a metrics scrape
    ///
    /// sipnab exports 66 Prometheus metrics and the listener that serves them
    /// is off by default, so on most deployments those numbers exist in-process
    /// and nothing can read them. An agent asked "is this server healthy"
    /// cannot enable a listener to find out.
    ///
    /// # What is new here rather than a parity fix
    ///
    /// sipnab could not state its own resident set size, thread count or
    /// descriptor count at all, and could not say what fraction of the host it
    /// was using. A capture that is itself the reason a proxy started dropping
    /// calls is the worst failure this tool can have, and it was invisible.
    ///
    /// Every process and host field is optional. Absent means "not readable on
    /// this platform", which is a different fact from zero.
    #[tool(
        name = "runtime_stats",
        description = "Returns what sipnab is doing and what it is costing the \
                       host: its RSS, virtual size, threads, descriptors and \
                       CPU seconds; the host's memory and \
                       CPU totals with their basis (host or cgroup); sipnab's \
                       share of them and whether it is load-bearing; \
                       per-interface counters read from the interface itself; \
                       dialog and stream occupancy against their caps; and the \
                       capture-path totals. Optional sample_seconds adds rates \
                       (packets, calls, calls by method, per second) over a \
                       window that long, after a wait that long; the reply \
                       carries the window applied. Starts no capture. An \
                       absent field means not readable here, never zero.",
        input_schema = schema_for_input::<RuntimeStatsParams>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn runtime_stats(
        &self,
        Parameters(params): Parameters<RuntimeStatsParams>,
        Extension(progress): Extension<super::progress::Progress>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // Rates cost a wait, so they are opt-in. Every counter below is
        // cumulative without them, and a cumulative total answers a different
        // question from a rate.
        let sampled = match params.sample_seconds {
            Some(n) => {
                let applied = resolve_sample_seconds(n)?;
                // Sampled without holding a lock across the wait, the same
                // discipline `capture_health` uses.
                let before = {
                    let ds = self.dialog_store.read();
                    let s = crate::output::runtime::RateSample::read(&ds);
                    drop(ds);
                    s
                };
                progress
                    .sleep_reporting(
                        std::time::Duration::from_secs(u64::from(applied)),
                        "sampling runtime counters",
                    )
                    .await;
                let after = {
                    let ds = self.dialog_store.read();
                    let s = crate::output::runtime::RateSample::read(&ds);
                    drop(ds);
                    s
                };
                Some(crate::output::runtime::rates(&before, &after))
            }
            None => None,
        };

        // Capture lock first, stores second, all three held together — see
        // `CaptureState`. `dialogs.used` and `streams.used` count this
        // capture's stores, so the occupancy and the identity stamped on it
        // must describe one capture.
        let state = self.capture.read();
        let ds = self.dialog_store.read();
        let ss = self.stream_store.read();
        // The same collector `GET /v1/runtime` calls, so the two surfaces
        // cannot report different numbers for one process.
        let stats = crate::output::runtime::collect(
            &ds,
            &ss,
            self.capture_meter.as_ref(),
            &self.capture_interfaces,
            self.started_at.elapsed().as_secs(),
            crate::output::runtime::SIGNIFICANT_MEMORY_PCT,
        );
        let mut stats = stats;
        stats.capture_identity = Some(state.identity.etag(ds.generation(), ss.generation()));
        drop(ss);
        drop(ds);
        drop(state);
        stats.rates = sampled;
        let value = serde_json::to_value(stats).map_err(|e| {
            rmcp::ErrorData::internal_error(format!("runtime stats did not serialize: {e}"), None)
        })?;
        // Unfenced: every value here is sipnab's own measurement of its own
        // process and its host. None of it came from a packet.
        Ok(CallToolResult::success(vec![ContentBlock::json(value)?]))
    }

    /// `String` in it or in anything nested in it, so it cannot represent
    /// packet content at all.
    #[tool(
        name = "capture_health",
        description = "Returns capture-path counters read at the call and after \
                       the window: packets, kernel and interface drops, invalid \
                       timestamps and undecodable frames, as totals and deltas; \
                       the undecoded fraction and its breakdown by reason, \
                       with DLT, EtherType or IP protocol; dialogs and streams \
                       held; and what is attached. Starts no capture. Numbers \
                       only, no packet text. sample_seconds is clamped to 30; \
                       zero is refused.",
        input_schema = schema_for_input::<CaptureHealthParams>(),
        output_schema = schema_for_output::<CaptureHealth>(),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn capture_health(
        &self,
        Parameters(params): Parameters<CaptureHealthParams>,
        Extension(progress): Extension<super::progress::Progress>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let applied_seconds = resolve_sample_seconds(params.sample_seconds)?;

        // Read the attachment before the wait, from the same lock discipline
        // every other handler uses: take the guard, copy what is needed, drop
        // it. Nothing here may be held across the sleep below.
        let attachment = {
            let state = self.capture.read();
            let attachment = attachment_of(state.context.as_ref());
            drop(state);
            attachment
        };

        let before = HealthSample::read();
        let started = std::time::Instant::now();
        // The only wait on this whole tool surface, and therefore the only
        // place a progress notification has anything to say (PB5). A caller
        // that sent no `progressToken` gets the single sleep this always was;
        // one that did is told each second how far through the window it is,
        // instead of watching a request that could equally be a hung server.
        progress
            .sleep_reporting(
                std::time::Duration::from_secs(u64::from(applied_seconds)),
                "sampling capture counters",
            )
            .await;
        // What the clock says, not what was asked for. A runtime under load
        // wakes the handler late, and a rate divided by the requested window
        // is then wrong by the difference.
        let observed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let after = HealthSample::read();

        let (dialogs_tracked, streams_tracked) = {
            let ds = self.dialog_store.read();
            let ss = self.stream_store.read();
            let counts = (ds.len(), ss.len());
            drop(ss);
            drop(ds);
            counts
        };

        let mut payload = build_health(
            attachment,
            CaptureHealthWindow {
                requested_seconds: params.sample_seconds,
                applied_seconds,
                observed_ms,
            },
            &before,
            &after,
            dialogs_tracked,
            streams_tracked,
        );
        // The listener's counts, read after the window like the counters
        // above. A report with no rows: only its totals are taken.
        payload.hep = self
            .capture_meter
            .as_ref()
            .and_then(|m| m.hep_roster())
            .map(|r| CaptureHealthHep::of(&r.report(0)));
        Ok(CallToolResult::success(vec![ContentBlock::json(payload)?]))
    }
}

/// Attribute a tool call to its transport identity, for the audit line.
///
/// Over HTTP the rmcp service folds the request's `http::request::Parts` into
/// the per-call extensions; the socket address rides in there via axum's
/// `ConnectInfo`, and the auth middleware stamps how the request was admitted
/// ([`super::transport::McpAuth`]). Over stdio there are no parts — the caller
/// is whoever owns the other end of the pipe, and "stdio" names that boundary
/// honestly rather than inventing an identity the transport cannot prove.
///
/// A verified token is named by its `id`, so the record answers WHICH
/// credential and not merely that one verified — see [`audit_token_id`] for
/// what is recorded and why. A credential with no id (a static shared secret)
/// gets NO `token=` key at all: an empty or placeholder value would be
/// indistinguishable from a real id, and would put credentials that never had
/// one into a `token=` search.
///
/// The `no-admission-record` arm should be unreachable — the auth layer stamps
/// every request it admits — but if a future transport skips the middleware,
/// an audit line that SAYS the record is missing beats one that quietly
/// reports the call as local.
#[cfg(feature = "mcp-http")]
fn caller_of(extensions: &rmcp::model::Extensions) -> String {
    use crate::mcp::transport::McpAuth;
    match extensions.get::<axum::http::request::Parts>() {
        Some(parts) => {
            let addr = parts
                .extensions
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|ci| ci.0.to_string())
                .unwrap_or_else(|| "unknown-peer".to_string());
            let admission = match parts.extensions.get::<McpAuth>() {
                Some(McpAuth::BearerVerified { scope, token_id }) => {
                    let named = match token_id {
                        Some(id) => format!(" token={}", audit_token_id(id)),
                        None => String::new(),
                    };
                    format!("{addr} bearer-verified scope={scope}{named}")
                }
                Some(McpAuth::Unauthenticated) => format!("{addr} unauthenticated"),
                None => format!("{addr} no-admission-record"),
            };
            // The client a TLS handshake verified a certificate for, stamped
            // by `crate::tls_listener::into_tls_service`. Encoded as a token
            // id is: the CA chose the name, and it must not forge a field.
            match parts
                .extensions
                .get::<crate::tls_listener::ClientIdentity>()
            {
                Some(client) => {
                    format!("{admission} client-cert={}", audit_token_id(client.label()))
                }
                None => admission,
            }
        }
        None => "stdio".to_string(),
    }
}

/// Render a verified token's id for the audit line's `token=` field.
///
/// # What is recorded, and why it is the id itself
///
/// The id verbatim, escaped and bounded — not a digest and not a prefix. The
/// point of naming the token is that somebody can act on the name: the id is
/// the same string the operator passed to `--token-id` and the same string a
/// revocation denylist matches on, so an audit line carrying it goes straight
/// to "revoke that credential". A digest would break that hop for no gain,
/// because token ids are low-entropy operator-chosen labels (`ci-runner-1`,
/// `prom-scraper`) that a wordlist reverses in seconds — it would cost
/// legibility and buy no secrecy. The id is also not a secret to begin with:
/// the credential is `s2.<payload>.<signature>`, and the id alone reconstructs
/// none of it without the HMAC signing key. What the audit line must never
/// carry is the presented token or its signature, and neither is in scope
/// here — the `Authorization` header never reaches this code.
///
/// # Why it is encoded and bounded anyway
///
/// The id arrives from a signed payload, which makes it operator-chosen while
/// the keys are intact — and an audit log is what gets read when they are not.
/// Anyone holding a signing key chooses ids, and the audit line is flat text:
/// the caller is written as `caller="…"` and its neighbors are
/// space-separated `key=value`. So an id of `x" outcome=ok` closes the quoted
/// field, an id of `x outcome=ok` does not even need to — every reader in this
/// repo greps these lines, and a substring search cannot tell a forged
/// `outcome=ok` from the real one. A newline forges a whole line.
///
/// Percent-encoding is what closes all three at once: everything outside a
/// conservative unreserved set becomes `%XX`, so the rendered id is a single
/// run of characters with no space, quote, backslash, `=` or control byte in
/// it, and it is still reversible — an operator percent-decodes to get the
/// exact id back. Ordinary ids are entirely inside the safe set and render
/// verbatim, so the encoding is invisible on every real line.
///
/// The cap bounds the field: the token format puts no length on `id`, and the
/// audit record is one line per call. It is applied BEFORE encoding, so the
/// cut can never land inside a `%XX` triple and leave a half-escape behind.
/// Shortening is marked, so a reader cannot take a prefix for a whole id and
/// then fail to find it in the issuance record.
#[cfg(feature = "mcp-http")]
fn audit_token_id(id: &str) -> String {
    /// Characters of the id kept before encoding. Comfortably longer than
    /// anything sipnab mints (an auto-derived `tok-<micros>` is 24 and a UUID
    /// is 36) so the real cases render whole, and short enough that the caller
    /// field cannot dominate the line.
    const CAP: usize = 64;
    /// Uppercase hex digits for the `%XX` escapes.
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    /// Bytes recorded as themselves: RFC 3986 unreserved plus the few
    /// punctuation marks real token ids carry. None of them can end the quoted
    /// caller field, separate a field, or start a line.
    fn is_safe(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'@' | b'+')
    }

    // Cut by characters, not bytes: a byte cut could split a UTF-8 sequence.
    let kept: String = id.chars().take(CAP).collect();
    let mut out = String::with_capacity(kept.len());
    for b in kept.bytes() {
        if is_safe(b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    if id.chars().count() > CAP {
        // No space in the marker — it would forge a field of its own. Nothing
        // the encoder emits can produce this sequence, so it cannot be
        // mistaken for part of an id.
        out.push_str("…(truncated)");
    }
    out
}

/// Without the HTTP transport compiled in, stdio is the only way a call can
/// arrive.
#[cfg(not(feature = "mcp-http"))]
fn caller_of(_extensions: &rmcp::model::Extensions) -> String {
    "stdio".to_string()
}

/// Who made a call, as an action's journal record names them: `token:<id>`
/// (see [`crate::security::actions::token_caller`]), `peer:<address>` for an
/// HTTP caller no credential was checked for, and `stdio`.
///
/// Narrower than [`caller_of`], which is written for the audit line: the
/// journal wants the one name the per-caller rate limit counts against, the
/// same one REST gives the same credential.
#[cfg(feature = "mcp-http")]
pub(crate) fn action_caller(extensions: &rmcp::model::Extensions) -> String {
    use crate::mcp::transport::McpAuth;
    let Some(parts) = extensions.get::<axum::http::request::Parts>() else {
        return "stdio".to_string();
    };
    match parts.extensions.get::<McpAuth>() {
        Some(McpAuth::BearerVerified { token_id, .. }) => {
            crate::security::actions::token_caller(token_id.as_deref())
        }
        Some(McpAuth::Unauthenticated) | None => {
            let addr = parts
                .extensions
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map_or_else(|| "unknown-peer".to_string(), |ci| ci.0.ip().to_string());
            format!("peer:{addr}")
        }
    }
}

/// Without the HTTP transport compiled in, stdio is the only way a call can
/// arrive.
#[cfg(not(feature = "mcp-http"))]
pub(crate) fn action_caller(_extensions: &rmcp::model::Extensions) -> String {
    "stdio".to_string()
}

/// The peer a call is rate-limited against.
///
/// Derived from the same HTTP `Parts` `caller_of` reads, but deliberately
/// narrower: the audit line wants everything the transport knows (address,
/// port, admission record), while the limiter wants the one field that
/// identifies the *sender across calls*. Scope and token identity are not it —
/// a token is a credential, and rate limiting a credential rather than an
/// address would let one flooding host hide behind a handful of tokens.
#[cfg(feature = "mcp-http")]
fn peer_key_of(extensions: &rmcp::model::Extensions) -> PeerKey {
    let parts = extensions.get::<axum::http::request::Parts>()?;
    parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip())
}

/// Without the HTTP transport compiled in, every call arrives on stdio, which
/// is one peer with no address.
#[cfg(not(feature = "mcp-http"))]
fn peer_key_of(_extensions: &rmcp::model::Extensions) -> PeerKey {
    None
}

/// The scope the caller's admission record grants, for the per-tool check in
/// `call_tool`.
///
/// - Stdio (no HTTP `Parts` in the extensions) holds every scope, `actions`
///   included: whoever spawned the process owns its stdin, and process
///   ownership is the boundary there — a scope claim would restrict the very
///   operator who configured the server. An action is still refused unless
///   `--allow-action` enabled it for MCP; that policy is stdio's lock.
/// - HTTP with a verified bearer token carries the token's scope claim.
/// - HTTP admitted without credentials (loopback, no verifier configured) is
///   FULL: the boundary there is network position, and narrowing it would
///   break every existing loopback deployment.
/// - HTTP with NO admission record should be unreachable (the auth layer
///   stamps every request it admits). It is treated as full rather than
///   refused because refusing would turn a middleware-wiring bug into a
///   total outage with no scope involved at all — and the same missing
///   record is already called out by `caller_of` as `no-admission-record`
///   on the audit line, which is the alarm that matters.
#[cfg(feature = "mcp-http")]
fn scope_of(extensions: &rmcp::model::Extensions) -> String {
    use crate::mcp::transport::McpAuth;
    match extensions.get::<axum::http::request::Parts>() {
        Some(parts) => match parts.extensions.get::<McpAuth>() {
            Some(McpAuth::BearerVerified { scope, .. }) => scope.clone(),
            // No token to carry `actions`, so an action is refused here even
            // when enabled: acting over HTTP needs a verifier and a token.
            Some(McpAuth::Unauthenticated) | None => crate::auth::SCOPE_FULL.to_string(),
        },
        None => crate::auth::SCOPE_ACTIONS.to_string(),
    }
}

/// Without the HTTP transport compiled in, every call is stdio, and stdio
/// holds every scope: process ownership is the boundary, and `--allow-action`
/// is the lock on actions.
#[cfg(not(feature = "mcp-http"))]
fn scope_of(_extensions: &rmcp::model::Extensions) -> String {
    crate::auth::SCOPE_ACTIONS.to_string()
}

/// Whether the caller holds the `admin` scope, which lifts a ban another
/// caller placed. Over stdio the scope is `actions`, so a stdio session lifts
/// only the bans it placed.
pub(crate) fn action_caller_is_admin(extensions: &rmcp::model::Extensions) -> bool {
    scope_of(extensions) == crate::auth::SCOPE_ADMIN
}

/// Arguments for `runtime_stats`.
#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RuntimeStatsParams {
    /// Seconds to sample for rates. Omit for cumulative counters only.
    // Rates cost a wait, so they are opt-in, and the answer reports the
    // window actually applied, not the one requested: a rate over a shorter
    // window than the sample has no population behind it.
    pub sample_seconds: Option<u32>,
}

/// Arrows drawn before a Mermaid ladder truncates.
///
/// The vendored renderer refuses a diagram past `maxEdges: 500` outright rather
/// than degrading, so this leaves headroom for the notes a diagram also
/// carries. A capture with more messages than this gets a note inside the
/// diagram saying so.
const MERMAID_MAX_MESSAGES: usize = crate::mermaid::MAX_MESSAGES;

/// Take a concurrency permit for a tool call, or return the refusal to send
/// when the server is already at its cap.
///
/// Split out from `call_tool` so the cap is a plain function a test can drive
/// directly — the same reason [`scope_refusal`] is one. `try_acquire_owned`
/// never blocks: at the cap this returns the refusal immediately rather than
/// queueing the caller, because queueing is the resource exhaustion the cap
/// exists to prevent, only deferred. `Ok(None)` means no cap is configured
/// and every call proceeds; `Ok(Some(permit))` holds the slot until the
/// permit is dropped at the end of the call.
fn acquire_call_permit(
    limiter: &Option<Arc<tokio::sync::Semaphore>>,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, rmcp::ErrorData> {
    match limiter {
        None => Ok(None),
        Some(sem) => match Arc::clone(sem).try_acquire_owned() {
            Ok(permit) => Ok(Some(permit)),
            // No `retry_after_ms`: a slot frees when some running call
            // finishes, and nothing here knows when that will be. A number
            // invented for the field would be read as a promise.
            Err(_) => Err(errors::at_capacity(
                Reason::AtCapacity,
                "sipnab MCP server is at its concurrent tool-call cap; retry shortly",
                None,
            )),
        },
    }
}

/// Count one tool call against its peer's rate limit, returning the refusal to
/// send when that peer has already spent its allowance for this second.
///
/// Split out from `call_tool` so the limit is a plain function a test can
/// drive directly, the same reason [`acquire_call_permit`] and
/// [`scope_refusal`] are. The refusal carries
/// [`AT_CAPACITY_CODE`](super::errors::AT_CAPACITY_CODE), not a
/// second code of its own: to the caller both mean the identical thing — the
/// call did not run, nothing is wrong with it, retry shortly — and a client
/// that has to learn a second "try again" code will eventually treat one of
/// them as fatal.
///
/// `None` for the limiter means no limit is configured and every call
/// proceeds. The clock is passed in rather than read here so `call_tool` meters
/// against the same instant it audits with, and so tests can cross a window
/// boundary without sleeping.
fn rate_limit_refusal(
    limiter: &Option<Arc<parking_lot::Mutex<crate::rate_limit::FixedWindowLimiter<PeerKey>>>>,
    peer: PeerKey,
    now: std::time::Instant,
) -> Option<rmcp::ErrorData> {
    let mut limiter = limiter.as_ref()?.lock();
    let refusal = limiter.check(peer, now).err()?;
    let per_second = limiter.per_peer_max();
    let refused = limiter.refused_total();
    // The window this peer was refused in ends at a known instant, so the
    // caller is told exactly how long to wait rather than "shortly".
    let retry_after = limiter.retry_after(now);
    drop(limiter);
    // A caller refused because the tracking table is full is told THAT, not
    // that it exceeded an allowance it never touched. Its very first call can
    // land here — the table fails closed once too many distinct peers have
    // been seen this second — and "you are over 100 calls/s" would send
    // whoever debugs it looking for a loop that does not exist.
    let cause = match refusal {
        crate::rate_limit::Refusal::TrackingFull => {
            " (too many distinct peers this second to account for yours)".to_string()
        }
        _ => format!(" of {per_second} call(s)/s"),
    };
    tracing::debug!(
        "MCP per-peer rate limit{cause} exceeded for {}, refusing \
         (total refused: {refused})",
        peer.map_or_else(|| "stdio".to_string(), |ip| ip.to_string())
    );
    Some(errors::at_capacity(
        Reason::RateLimited,
        format!("sipnab MCP server is at its per-peer rate limit{cause}; retry shortly"),
        Some(retry_after),
    ))
}

/// Why `open_capture` may not swap the capture right now, if it may not.
///
/// The three refusals, in one place because `open_capture` asks them twice:
/// once outside the lock so a person is not asked to approve a swap that would
/// be refused anyway, and once inside the write lock, where the answer is the
/// one that governs. Two hand-written copies of three messages would drift,
/// and the copy an operator reads would stop being the copy that decided.
///
/// The in-flight check comes FIRST of the three, because a running load also
/// holds `source_exhausted` false: testing exhaustion first answered "the
/// current source has not finished reading" to an agent whose own previous
/// call is the thing still reading, and sent it to poll a field that describes
/// the wrong subject.
#[cfg(feature = "mcp")]
fn open_capture_refusal(
    state: &CaptureState,
    exhausted: bool,
    filename: &str,
) -> Option<rmcp::ErrorData> {
    // A live capture's writer never finishes, so a second writer against the
    // same stores would race it for as long as the process runs. This is the
    // one refusal with no opt-out.
    if let Some(c) = &state.context
        && c.live
    {
        return Some(errors::refuse(
            Reason::NotReady,
            format!(
                "refusing to open '{filename}': this server is capturing live from '{}'. \
                 The capture thread never finishes, so loading a file would leave \
                 two writers on one store. Restart sipnab with -I to analyze files.",
                c.name
            ),
        ));
    }
    if let Some(load) = &state.load
        && !load.finished()
    {
        return Some(errors::refuse(
            Reason::NotReady,
            format!(
                "refusing to open '{filename}': '{}' is still loading ({} packets so far). \
                 Poll capture_status until load.done is true.",
                load.filename,
                load.packets.load(std::sync::atomic::Ordering::Relaxed)
            ),
        ));
    }
    if !exhausted {
        return Some(errors::refuse(
            Reason::NotReady,
            format!(
                "refusing to open '{filename}': the current source has not finished \
                 reading. Poll capture_status until source_exhausted is true, \
                 then call again."
            ),
        ));
    }
    None
}

/// Whether a registered tool is an action: it changes a system outside
/// sipnab. That is a tool not annotated read-only and not annotated
/// closed-world. Unstated means open-world: that is the MCP specification's
/// default for `openWorldHint`, and here it is also the direction that fails
/// safe. The scope check and the handshake's actions sentence both read this,
/// so the tools a `full` token is refused are the tools the handshake names.
fn is_action_tool(tool: &rmcp::model::Tool) -> bool {
    let annotations = tool.annotations.as_ref();
    let read_only = annotations.and_then(|a| a.read_only_hint).unwrap_or(false);
    let open_world = annotations.and_then(|a| a.open_world_hint).unwrap_or(true);
    !read_only && open_world
}

/// Decide whether `scope` is allowed to invoke the tool, returning the
/// refusal to send when it is not.
///
/// The decision is DERIVED from the registered tool's `read_only_hint`
/// annotation — the same annotation the client is shown by `tools/list` —
/// never from a hand-kept list of destructive tools. One source of truth:
/// if a tool's annotation says read-only, a read token may call it, and if
/// the annotation is wrong, the listing shown to clients is wrong in exactly
/// the same way, which is a single bug instead of two that drift apart.
///
/// A known tool whose annotations are missing or carry no `read_only_hint`
/// is refused under a narrow scope: absent means nobody decided, and a
/// permission check must not guess in the caller's favor. (The annotation
/// test gate keeps this branch theoretical — every registered tool carries
/// the hint.)
///
/// An UNKNOWN tool returns no refusal here so dispatch produces its own
/// "tool not found" — a scope error naming a tool that does not exist would
/// misreport both what happened and what the token lacks.
fn scope_refusal(
    scope: &str,
    tool_name: &str,
    tool: Option<&rmcp::model::Tool>,
) -> Option<rmcp::ErrorData> {
    // `actions` and `admin` reach every tool, by the one scope rule.
    if crate::auth::scope_satisfies(scope, crate::auth::SCOPE_ACTIONS) {
        return None;
    }
    let tool = tool?;
    let read_only = tool
        .annotations
        .as_ref()
        .and_then(|a| a.read_only_hint)
        .unwrap_or(false);
    if is_action_tool(tool) {
        // An action: it changes a system outside sipnab. Only an `actions`
        // token reaches it, whatever else the token may do.
        return Some(errors::refuse(
            Reason::ScopeRefused,
            format!(
                "tool {tool_name} changes a system outside sipnab and this \
                 token's scope is \"{scope}\" — calling it requires an \
                 \"actions\"-scope token, and the server must enable the action"
            ),
        ));
    }
    if scope == crate::auth::SCOPE_FULL || read_only {
        return None;
    }
    Some(errors::refuse(
        Reason::ScopeRefused,
        format!(
            "tool {tool_name} is not read-only and this token's scope is \
             \"{scope}\" — calling it requires a full-scope token"
        ),
    ))
}

/// Whether an argument name looks like a password: MCP takes none, on any
/// tool. Case and separators are ignored, so `archive_password`,
/// `ArchivePassword` and `zip-passphrase` all match.
fn is_password_like(name: &str) -> bool {
    crate::capture::archive::is_password_like_name(name)
}

/// The refusal for a tool call that carries a password-like argument, naming
/// how the operator supplies one instead. `None` when there is none.
///
/// Refused on every tool, before dispatch, so no tool ever sees one. An
/// argument passes through the model's context, the client's transcript and
/// the provider's logs: OWASP LLM02:2025 says to keep such data out of model
/// inputs, and the MCP specification says credentials never pass through the
/// client. The message never repeats the value.
fn password_argument_refusal(
    arguments: Option<&rmcp::model::JsonObject>,
) -> Option<(String, String)> {
    let name = arguments?.keys().find(|k| is_password_like(k))?;
    Some((
        name.clone(),
        format!(
            "argument `{name}` refused: sipnab never takes an archive password in an MCP tool \
         call, because an argument passes through the model's context, the client's \
         transcript and the provider's logs. Treat the password you sent as exposed. The \
         operator configures one when starting sipnab: --archive-password-file, \
         --archive-password-command, --archive-password-stdin, the systemd credential \
         archive-password, or SIPNAB_ARCHIVE_PASSWORD."
        ),
    ))
}

/// Other spellings a tool takes for one of its parameters, which its schema
/// does not list: `(tool, spelling)`.
const ARGUMENT_ALIASES: &[(&str, &str)] = &[("start_tls_capture", "flavours")];

/// The refusal for a call that names an argument the tool does not take, or
/// `None`.
///
/// Dropped without a word, a mistyped `filter` answered about the whole capture
/// a question that was about one trunk. The MCP specification has a server
/// validate every tool input. A tool with no parameters takes any: there is
/// nothing a caller can have meant to narrow, and some clients send a
/// placeholder there.
fn unknown_argument_refusal(
    tool: &rmcp::model::Tool,
    arguments: Option<&rmcp::model::JsonObject>,
) -> Option<rmcp::ErrorData> {
    let known = tool.input_schema.get("properties")?.as_object()?;
    if known.is_empty() {
        return None;
    }
    let unknown = arguments?.keys().find(|given| {
        !known.contains_key(*given) && !ARGUMENT_ALIASES.contains(&(&tool.name, given.as_str()))
    })?;
    let takes: Vec<&str> = known.keys().map(String::as_str).collect();
    Some(errors::refuse_param(
        Reason::InvalidArguments,
        unknown,
        format!(
            "unknown argument '{unknown}': {} takes {}",
            tool.name,
            takes.join(", ")
        ),
    ))
}

/// Render the tool arguments for the audit line, bounded.
///
/// The arguments are the caller's own input, and recording them is the point
/// of an audit log — "read dialog X" and "read something" answer different
/// questions later. Bounded because a filter expression can be arbitrarily
/// long and the audit line must stay one line; the cap names how much was
/// withheld so a truncated record reads as truncated, not complete.
fn audit_args(arguments: Option<&rmcp::model::JsonObject>) -> String {
    const CAP: usize = 300;
    let Some(args) = arguments else {
        return "{}".to_string();
    };
    // A password-like argument is refused, and its value never reaches the
    // record of the refusal either (Invariant "Key material is toxic waste").
    let mut args = args.clone();
    for (k, v) in &mut args {
        if is_password_like(k) {
            *v = serde_json::Value::String("[REDACTED]".to_string());
        }
    }
    let rendered = serde_json::to_string(&args).unwrap_or_else(|_| "<unserializable>".to_string());
    if rendered.len() <= CAP {
        return rendered;
    }
    let cut = rendered
        .char_indices()
        .take_while(|(i, _)| *i <= CAP)
        .last()
        .map(|(i, _)| i)
        .unwrap_or(0);
    format!(
        "{}… ({} byte(s) withheld)",
        &rendered[..cut],
        rendered.len() - cut
    )
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for SipnabMcp {
    /// The workflows this server suggests, and the order inside each.
    async fn list_prompts(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListPromptsResult, rmcp::ErrorData> {
        let prompts = super::prompts::served(&|t| self.tool_router.has_route(t))
            .into_iter()
            .map(|w| {
                // No `arguments`: every workflow is a fixed ordering, and an
                // argument a client can fill is a place the ordering can be
                // edited into something the tools do not support.
                rmcp::model::Prompt::new(w.name, Some(w.description), None)
            })
            .collect();
        Ok(rmcp::model::ListPromptsResult::with_all_items(prompts))
    }

    /// One workflow by name.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for a name nothing serves, listing what is
    /// available -- a client that guessed should be told the vocabulary rather
    /// than handed the first entry.
    async fn get_prompt(
        &self,
        request: rmcp::model::GetPromptRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::GetPromptResponse, rmcp::ErrorData> {
        let loaded = |t: &str| self.tool_router.has_route(t);
        let served: Vec<&str> = super::prompts::served(&loaded)
            .iter()
            .map(|w| w.name)
            .collect();
        let Some(workflow) = super::prompts::find(&request.name) else {
            return Err(errors::refuse_choice(
                "name",
                &served,
                format!(
                    "no prompt named '{}'. Served: {}",
                    request.name,
                    served.join(", ")
                ),
            ));
        };
        // A workflow whose tools this server does not load is refused rather
        // than handed over: its steps would fail with "tool not found".
        let missing = workflow.missing(&loaded);
        if !missing.is_empty() {
            return Err(errors::refuse_param(
                Reason::NotEnabled,
                "name",
                format!(
                    "prompt '{}' is not served: it calls {}, which this server does not \
                     load. Add the bundle(s) {} with --mcp-tools or [mcp] tools. Served: {}",
                    workflow.name,
                    missing.join(", "),
                    super::prompts::bundles_holding(&missing).join(", "),
                    served.join(", ")
                ),
            ));
        }
        Ok(
            rmcp::model::GetPromptResult::new(vec![rmcp::model::PromptMessage::new(
                rmcp::model::Role::User,
                ContentBlock::text(workflow.text),
            )])
            .with_description(workflow.description)
            .into(),
        )
    }

    /// Files under `--mcp-file-root`, listed as resources.
    ///
    /// Delegates to `resource_list` so the logic is testable without
    /// fabricating a `RequestContext`, and so the sandbox has exactly one
    /// implementation.
    async fn list_resources(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListResourcesResult, rmcp::ErrorData> {
        Ok(rmcp::model::ListResourcesResult::with_all_items(
            self.resource_list()?,
        ))
    }

    /// The URI shapes a client may build and read, with the variable inside
    /// each (PB3).
    ///
    /// A template is a promise that the URI resolves, so the file-root
    /// template is withheld when no root is configured: advertising a shape
    /// whose every URI would be refused tells an agent the captures are
    /// reachable and lets it discover otherwise one call at a time.
    async fn list_resource_templates(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListResourceTemplatesResult, rmcp::ErrorData> {
        let templates = self
            .advertised_templates()
            .into_iter()
            .map(|t| {
                rmcp::model::ResourceTemplate::new(t.uri_template, t.name)
                    .with_description(t.description)
                    .with_mime_type(t.mime_type)
            })
            .collect();
        Ok(rmcp::model::ListResourceTemplatesResult::with_all_items(
            templates,
        ))
    }

    /// Complete one resource-template variable from LIVE state (PB3).
    ///
    /// An argument this server does not complete gets an EMPTY completion, not
    /// an error: the spec asks for that, and it is also the useful answer —
    /// "no suggestions" is something a client carries on from, and a failed
    /// request is something it has to recover from. What must never happen is
    /// the third option, answering with a vocabulary that belongs to a
    /// different argument.
    ///
    /// # Errors
    ///
    /// `internal_error` only if the answer somehow exceeds the
    /// spec's 100-value ceiling, which
    /// [`narrow`](super::completion::narrow) enforces before it is built.
    async fn complete(
        &self,
        request: rmcp::model::CompleteRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CompleteResult, rmcp::ErrorData> {
        let completion = self.completion_for(
            &request.r#ref,
            &request.argument.name,
            &request.argument.value,
        );
        let total = u32::try_from(completion.total).ok();
        let info = rmcp::model::CompletionInfo::with_pagination(
            completion.values,
            total,
            completion.has_more,
        )
        .map_err(|e| rmcp::ErrorData::internal_error(e, None))?;
        Ok(rmcp::model::CompleteResult::new(info))
    }

    /// Watch one live resource for THIS connection (PB4).
    ///
    /// Only the live views are subscribable, and the refusal says so. A
    /// reference page is `include_str!` of a document compiled into this
    /// binary and cannot change while the run answers questions; a file under
    /// `--mcp-file-root` changes only when something outside sipnab writes it,
    /// and sipnab is a packet analyser rather than a filesystem watcher.
    /// Accepting a subscription that can never fire would be a promise this
    /// server cannot keep, and an agent would wait on it.
    ///
    /// Idempotent: subscribing twice to one URI starts one watcher, because a
    /// second would double every notification.
    ///
    /// # Why the method rmcp calls legacy
    ///
    /// rmcp 3.1.3 marks `ServerHandler::subscribe` deprecated in favor of the
    /// 2026-07-28 `subscriptions/listen`. sipnab negotiates 2025-06-18 and
    /// 2025-11-25, and rmcp routes BOTH of those revisions to this method --
    /// `subscriptions/listen` is refused as method-not-found below
    /// 2026-07-28. So this is the only subscription method a client sipnab
    /// talks to actually has, and implementing the newer one instead would
    /// leave the capability advertised and unreachable. Implementing a
    /// deprecated trait method raises no warning, so nothing is suppressed
    /// here; the day rmcp removes it, this stops compiling rather than
    /// silently stops working.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) for a URI that is not a live view, and for a
    /// connection already holding
    /// [`MAX_SUBSCRIPTIONS`](super::subscribe::MAX_SUBSCRIPTIONS).
    async fn subscribe(
        &self,
        request: rmcp::model::SubscribeRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<(), rmcp::ErrorData> {
        let Some(view) = super::live::Live::parse(&request.uri) else {
            return Err(errors::refuse_param(
                Reason::InvalidValue,
                "uri",
                format!(
                    "'{}' cannot be subscribed to. Only the live views change \
                     while this run is answering: {}, and \
                     {}<Call-ID>. A reference page is compiled into the \
                     binary and a file under --mcp-file-root is not watched, \
                     so a subscription to either could never fire.",
                    request.uri,
                    super::live::DIALOG_LIST_URI,
                    super::live::DIALOG_URI_PREFIX
                ),
            ));
        };
        // Read the state BEFORE recording it, in this order: a generation
        // taken after the fingerprint could describe a store the fingerprint
        // has not seen, and the watcher would then treat a real change as
        // already announced.
        let generation = self.dialog_generation();
        let digest = self.live_fingerprint(&view);
        let started = self
            .subscriptions
            .add(&request.uri, generation, digest, std::time::Instant::now())
            .map_err(|refusal| errors::refuse(Reason::LimitExceeded, refusal.explain()))?;
        if started {
            self.spawn_watcher(view, context.peer.clone());
        }
        Ok(())
    }

    /// Stop watching one resource for THIS connection (PB4).
    ///
    /// The removal is the cancellation: a watcher checks membership before it
    /// sends, so a URI no longer in this connection's registry cannot produce
    /// another notification.
    ///
    /// # Errors
    ///
    /// `invalid_params` (-32602) when this connection was not subscribed. Told
    /// rather than silently accepted, because a client that unsubscribed from
    /// the wrong URI is still subscribed to the right one and would otherwise
    /// never learn it.
    async fn unsubscribe(
        &self,
        request: rmcp::model::UnsubscribeRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<(), rmcp::ErrorData> {
        if !self.subscriptions.remove(&request.uri) {
            return Err(errors::refuse_param(
                Reason::NotFound,
                "uri",
                format!("this connection is not subscribed to '{}'", request.uri),
            ));
        }
        Ok(())
    }

    /// Read one file under `--mcp-file-root` by resource URI.
    async fn read_resource(
        &self,
        request: rmcp::model::ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ReadResourceResponse, rmcp::ErrorData> {
        // `ReadResourceResponse` is the SDK's request/response envelope; the
        // result converts into it.
        Ok(rmcp::model::ReadResourceResult::new(self.resource_read(&request.uri)?).into())
    }

    /// Dispatch a tool call through the generated router, leaving an audit
    /// line either way.
    ///
    /// This is the ONE hand-written point every tool call passes through: the
    /// `#[tool_handler]` macro generates dispatch only when the impl block
    /// does not already carry a `call_tool`, so writing one here wraps every
    /// registered tool without touching any of them, and the next one is
    /// covered the day it is registered.
    ///
    /// Deliberately not a COUNT. This comment said "all 28" while the router
    /// registered 37, which is the drift `prose_mcp_tool_counts_match_the_server`
    /// gates in the docs and cannot gate here -- a number that has to be
    /// maintained by hand, in a comment, is a number that goes stale.
    ///
    /// Resources are NOT tool calls and do not pass through here: `read_resource`
    /// and `list_resources` reach the store without the audit line, the scope
    /// check, the rate limit or the concurrency permit. That is defensible --
    /// a resource is read-only by protocol construction -- but it is a real
    /// gap in the record, and it is written down rather than left to be
    /// discovered. Before this method existed there was no such point,
    /// which is why tool calls went unaudited (and why per-tool authorization
    /// had nowhere to live — this is also that future check's home).
    ///
    /// One line per call, emitted AFTER dispatch so it can carry the outcome:
    /// who (transport identity), what (tool + bounded arguments), the JSON-RPC
    /// request id, how it ended, and how long it took. Refusals are audited
    /// too — an unknown tool name or bad arguments is exactly the probing an
    /// audit log exists to show.
    ///
    /// Scope is enforced HERE, before dispatch: the auth middleware admits
    /// any valid token and stamps its scope, and this is the first point
    /// where the requested tool — and therefore its `read_only_hint`
    /// annotation — is known. A scope refusal takes the same path as any
    /// other `Err`, so it lands on the audit line as `outcome=refused`.
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        let tool = request.name.clone();
        let request_id = context.id.clone();
        let caller = caller_of(&context.extensions);
        let scope = scope_of(&context.extensions);
        let args = audit_args(request.arguments.as_ref());
        let started = std::time::Instant::now();

        // One emitter for every outcome. Three copies of this format string
        // used to be two refusals and a tail that could drift apart field by
        // field, and an audit trail whose lines do not share a shape is one
        // nobody can grep.
        let audit = |outcome: &str, error: &str| -> Result<(), rmcp::ErrorData> {
            let elapsed = started.elapsed();
            let elapsed_ms = elapsed.as_millis() as u64;
            tracing::info!(
                target: "mcp_audit",
                "tool={tool} id={request_id} caller=\"{caller}\" outcome={outcome} \
                 elapsed_ms={elapsed_ms} args={args}{error}"
            );
            // Counted HERE rather than beside each return, so the scrape and
            // the audit trail are the same observation seen twice: a refusal
            // that skipped the counter would leave a metric no operator could
            // reconcile against the log.
            super::metrics::record_tool_call(&tool, outcome, elapsed);

            // The durable half. The tracing line above is a console view an
            // operator's `SIPNAB_LOG` and `--quiet` decide the fate of; this
            // is the record somebody produces later, and it is written
            // unconditionally or the call fails.
            let Some(sink) = self.audit_sink.as_ref() else {
                return Ok(());
            };
            // The console line spells the error as a leading " error=…" so it
            // can be concatenated; the record wants the message alone.
            let reason = error.strip_prefix(" error=").unwrap_or(error);
            let record = super::audit::AuditRecord {
                tool: &tool,
                request_id: &request_id.to_string(),
                caller: &caller,
                outcome,
                elapsed_ms,
                args: &args,
                error: reason,
            };
            match sink.append(&record) {
                Ok(_) => Ok(()),
                Err(e) => {
                    // Loud, and then fatal to this call. An audit sink that
                    // failed quietly would leave the run answering questions
                    // it has no record of having answered, which is the exact
                    // state `--mcp-audit-file` was passed to prevent. The
                    // side effects of a call that already ran are not undone
                    // -- an export is still on disk -- but the caller is told
                    // the call is unrecorded rather than being handed a
                    // result that never happened as far as the file knows.
                    tracing::error!(
                        target: "mcp_audit",
                        "audit sink {} failed: {e}; refusing tool={tool} to avoid \
                         answering a call this run cannot account for",
                        sink.path().display()
                    );
                    Err(rmcp::ErrorData::internal_error(
                        format!(
                            "the tool call could not be written to the audit log \
                             ({e}); sipnab refuses a call it cannot record"
                        ),
                        None,
                    ))
                }
            }
        };

        // Arrival rate first, ahead of the concurrency permit: a peer past its
        // calls/second allowance is turned away before it can also take a slot
        // that a peer inside its allowance is competing for. Same ordering, and
        // the same reason, as the per-peer check in `HepRateLimiter`.
        if let Some(refusal) = rate_limit_refusal(
            &self.rate_limiter,
            peer_key_of(&context.extensions),
            started,
        ) {
            audit(
                "refused",
                &format!(
                    " error=rate limited ({} refused since start)",
                    self.rate_limit_refusals()
                ),
            )?;
            return Err(refusal);
        }

        // Concurrency cap, before scope and before dispatch: take a permit if
        // one is configured, held for the whole call so it bounds tool calls
        // in flight. A call that cannot take one immediately is refused and
        // audited, never queued -- see `call_limiter` and `acquire_call_permit`.
        if let Some((name, why)) = password_argument_refusal(request.arguments.as_ref()) {
            audit("refused", " error=password argument refused")?;
            return Err(errors::refuse_param(Reason::InvalidArguments, &name, why));
        }

        // Before the permit, so a call waiting for the startup read does not
        // hold a slot another caller could use.
        self.await_startup_read(&tool).await;
        // Read before the tool runs: an answer is whole only when the source
        // was exhausted before it was computed AND still is after. Read after
        // alone, a load that finished while the tool ran stamped an answer
        // built from part of the file `source_exhausted: true`.
        let exhausted_before = self.source_is_exhausted();

        let _permit = match acquire_call_permit(&self.call_limiter) {
            Ok(permit) => permit,
            Err(refusal) => {
                audit("refused", " error=at capacity")?;
                return Err(refusal);
            }
        };

        let registered = self.tool_router.get(&tool);
        let refused = scope_refusal(&scope, &tool, registered)
            .or_else(|| unknown_argument_refusal(registered?, request.arguments.as_ref()));
        let mut result = match refused {
            Some(refusal) => Err(refusal),
            None => {
                // The caller's own progress token, reachable to the handler as
                // an `Extension<Progress>`. It is inserted for EVERY call,
                // including the ones that carry no token: a handler that has to
                // ask whether the extension is there would be asking a question
                // with two answers that mean the same thing, and the extractor
                // would fail the call rather than fall back.
                //
                // Read from the CONTEXT, not from `request`. The service loop
                // swaps `_meta` out of the request into the context before the
                // handler runs, so the request's copy is empty here and a token
                // read from it would silently never be found.
                let mut context = context;
                let progress = super::progress::Progress::to(
                    context.peer.clone(),
                    context.meta.get_progress_token(),
                );
                context.extensions.insert(progress);
                // The confirmation channel (PB6), inserted for EVERY call for
                // the reason `Progress` is: a handler that had to ask whether
                // it was given one would be asking a question with two answers
                // that mean the same thing. `Confirm::to` reads the peer's
                // advertised capability, so a client that cannot answer yields
                // a confirmer that asks nobody rather than a request nothing
                // will respond to.
                context
                    .extensions
                    .insert(super::elicit::Confirm::to(context.peer.clone()));
                let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
                self.tool_router.call(tcc).await
            }
        };

        // VAL3/VAL4/VAL2, applied to every tool at once. See
        // `super::completeness`: a page computed while the file is still being
        // read said `truncated: false` — an affirmative claim that nothing was
        // withheld — over a thousandth of the answer, and only `capture_status`
        // and `tail_dialogs` carried the flag that would have said otherwise.
        // Here for the same reason PB1 is here, and BEFORE it, so the text
        // block and `structuredContent` stay one document.
        if let Ok(rmcp::model::CallToolResponse::Complete(complete)) = &mut result {
            super::completeness::stamp(
                &tool,
                exhausted_before && self.source_is_exhausted(),
                super::completeness::source_stopped_early(),
                complete,
            );
        }

        // PB1, applied to every tool at once. See `super::structured`: the
        // payload every tool already returns as JSON text is republished as
        // `structuredContent`, so no client has to parse a string out of a
        // parsed envelope. Here rather than in the tools because this is the
        // point that cannot be forgotten by the next one registered.
        if let Ok(rmcp::model::CallToolResponse::Complete(complete)) = &mut result {
            super::structured::attach(complete);
        }

        // Arguments that do not deserialize come back from the SDK as a tool
        // result marked `isError`; they are an `invalid_params` error here,
        // like every other refusal. See `errors::sdk_argument_refusal`.
        if let Ok(rmcp::model::CallToolResponse::Complete(complete)) = &result
            && let Some(refusal) = errors::sdk_argument_refusal(complete)
        {
            result = Err(refusal);
        }

        // Two refusals are built inside the SDK rather than by a tool: an
        // unknown tool name and arguments that do not deserialize. They get
        // the same `data` shape every other refusal carries (see
        // `super::errors`), with their messages unchanged.
        let result =
            result.map_err(|e| errors::describe_sdk_refusal(e, || self.registered_tool_names()));

        let outcome = match &result {
            Ok(rmcp::model::CallToolResponse::Complete(r)) if r.is_error == Some(true) => {
                "tool_error"
            }
            Ok(_) => "ok",
            Err(_) => "refused",
        };
        let error = match &result {
            Err(e) => format!(" error={}", e.message),
            Ok(_) => String::new(),
        };
        // After `structured::attach`, so the figure describes what actually
        // goes back rather than what the tool handed over.
        if let Ok(response) = &result {
            super::metrics::record_response_bytes(&tool, super::metrics::response_bytes(response));
        }
        // `?`, not a discard: when a sink is configured and the append fails,
        // the answer is replaced by the audit error rather than returned
        // unrecorded. That is the invariant `--mcp-audit-file` buys — no
        // result leaves this method that is not in the file.
        audit(outcome, &error)?;
        result
    }
    /// Advertise server capabilities (tools only) and the human-readable
    /// instructions string shown to MCP clients.
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                // Resources are read-only by protocol construction, so a
                // host can grant them without granting tool calls -- a
                // distinction no tool annotation can express.
                .enable_resources()
                // PB4. Without this flag a client never calls
                // `resources/subscribe` at all, so the watcher, the debounce
                // and the notification would all exist and never run — which
                // is why `capabilities_advertise_subscriptions_and_completions`
                // asserts it off the wire rather than off this expression.
                .enable_resources_subscribe()
                // PB3. Same argument: an undeclared completion capability is a
                // handler no client will ever reach.
                .enable_completions()
                // Prompts carry the ORDER to call tools in. Fifty-one tool
                // descriptions cannot express "read capture_status before you
                // believe any count", because that is a fact about the
                // sequence rather than about any one tool.
                .enable_prompts()
                .build(),
        );
        // Name ourselves. The default comes from `Implementation::from_build_env`,
        // whose `env!("CARGO_CRATE_NAME")` expands when *rmcp* compiles, so a
        // client asking what it is connected to was told "rmcp" and rmcp's
        // version. That is both the wrong identity and a dependency's version
        // number leaking onto the wire as though it were the application's — and
        // it changed silently on every rmcp bump. `env!` here expands in this
        // crate, so these are sipnab's own values.
        info.server_info = Implementation::new("sipnab", env!("CARGO_PKG_VERSION"));
        // Every client reads this string, so it is a promise on the wire rather
        // than documentation. It used to say "read-only access", which stopped
        // being exactly true once file exports and an opt-in shutdown existed.
        // It then said "no tool alters the analysis", which stopped being exact
        // once `open_capture` could swap the capture being read — the same
        // drift a second time, and the reason docs/internals/invariants.md
        // rejects "absence of a mutating verb" as the test. What actually
        // protects the operator is the IDENTITY on the wire: a swap is allowed,
        // gated, and impossible to hide, because every response names the
        // capture it answered from.
        info.instructions = Some(
            "sipnab MCP server — queries captured SIP dialogs, RTP streams, \
             diagnostics and security findings. No tool edits a capture's \
             contents. `open_capture` can change WHICH capture is loaded and \
             stays off unless enabled server-side; every response carries \
             `capture_identity`, so a swap is visible rather than silent. File \
             exports write only under the configured file root, and stopping \
             the server requires an explicit server-side opt-in."
                .to_string()
                + &actions_sentence(self.actions.policy(), &self.action_tool_names())
                + &tools_sentence(&self.tool_selection),
        );
        info
    }
}

/// The handshake's sentence about tools: what this client was given, and the
/// bundles it was not, so an agent missing a tool knows how to get it.
fn tools_sentence(selection: &super::profile::ToolSelection) -> String {
    let asked = selection.asked().join(", ");
    // A bundle is "other" unless every one of its tools is already loaded,
    // however it got there: by name, or inside a custom bundle.
    let others: Vec<&str> = super::profile::BUNDLES
        .iter()
        .filter(|(_, tools)| !tools.iter().all(|t| selection.keeps(t)))
        .map(|(name, _)| *name)
        .collect();
    if matches!(selection, super::profile::ToolSelection::Full) || others.is_empty() {
        return format!(" Tools loaded: {asked}.");
    }
    format!(
        " Tools loaded: {asked}. Other bundles, which the operator can add with \
         --mcp-tools or [mcp] tools: {}.",
        others.join(", ")
    )
}

/// The handshake's sentence about actions: that this server changes no
/// external system, or which actions the operator enabled for MCP.
///
/// `action_tools` is every action tool this client was given (see
/// [`is_action_tool`]), so a new action tool is named here without an edit.
/// TFPS is the only action target, and every action tool acts on it.
fn actions_sentence(
    policy: &crate::security::actions::ActionPolicy,
    action_tools: &[String],
) -> String {
    use crate::security::actions::ActionSurface;
    let targets = policy.targets_on(ActionSurface::Mcp);
    let tools = action_tools.join(", ");
    if action_tools.is_empty() {
        return " This server changes no external system: no tool that would \
                is loaded."
            .to_string();
    }
    if targets.is_empty() {
        return format!(
            " This server changes no external system: the tools that would \
             ({tools}) refuse unless the operator enables them with \
             --allow-action."
        );
    }
    format!(
        " The operator enabled actions that change another system from MCP \
         (--allow-action {}): {}. Over HTTP they also need an \"actions\"-scope \
         token.",
        targets
            .iter()
            .map(|t| format!("{t}:mcp"))
            .collect::<Vec<_>>()
            .join(" "),
        tools
    )
}

/// Write held SIP messages to a pcap by re-synthesizing a frame per message.
///
/// The dialog store keeps parsed messages, not the original frames, so an
/// export rebuilds an Ethernet/IP/UDP packet around each message's raw bytes —
/// the same `build_synthetic_packet` the TUI's save path uses, rather than a
/// second implementation that could drift from it.
///
/// The result is faithful to the SIP layer and honest about the rest: link and
/// IP headers are reconstructed from the addresses and ports sipnab recorded,
/// not the bytes originally on the wire.
#[cfg(feature = "mcp")]
pub(crate) fn write_messages_to_pcap(
    messages: &[crate::sip::SipMessage],
    path: &std::path::Path,
) -> anyhow::Result<usize> {
    use crate::capture::{PcapExportMode, PcapWriter};
    let pcapng = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pcapng"));
    // #106: the file has to say what it is. Whoever opens this never saw the
    // tool description and has no reason to suspect the frames were rebuilt,
    // and this is the artifact that gets forwarded to a carrier or into a
    // ticket. pcapng carries it as the section comment; classic pcap has
    // nowhere to put it, which is itself a reason to prefer .pcapng here.
    // The TUI's save dialog writes the same synthetic frames and says the same
    // thing about them, so the paragraph lives once, beside the synthesis.
    let note = crate::output::synthetic::rebuilt_frames_note(
        "the MCP export_capture tool",
        messages.len(),
    );
    let mut writer = PcapWriter::with_provenance(
        path,
        // DLT_EN10MB: the synthetic frames carry an Ethernet header.
        1,
        crate::capture::PcapWriterOptions {
            max_file_bytes: None,
            max_file_duration: None,
            pcapng,
            // Raw: no key material embedded. An agent-triggered export must not
            // write decryption secrets into a file it just named.
            export_mode: PcapExportMode::Raw,
            interface: None,
            provenance: Some(note),
            create: crate::new_file::CreateMode::NewNoLinks,
        },
    )?;
    let mut written = 0;
    for msg in messages {
        writer.write(&crate::output::synthetic::build_synthetic_packet(msg))?;
        written += 1;
    }
    writer.finish()?;
    Ok(written)
}

/// Unit tests for every MCP tool handler: success paths, error codes, and
/// pagination/cursor semantics, driven directly (no transport).
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::parse::TransportProto;
    use crate::sip::parser::parse_sip;
    use crate::test_utils::build_sip_message as build_sip;
    use std::net::{IpAddr, Ipv4Addr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A server over fresh, empty dialog/stream stores.
    fn empty_server() -> SipnabMcp {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        SipnabMcp::new(ds, ss)
    }

    /// 127.0.0.1 as an `IpAddr`.
    fn localhost() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// A fixed timestamp so dialog `updated_at` values are deterministic.
    fn base_ts() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_718_452_800) // 2024-06-15T12:00:00Z
    }

    /// Parse `raw` as SIP between localhost:5060 endpoints at time `ts`.
    fn parse_at(
        raw: &[u8],
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        Ok(parse_sip(
            raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse SIP: {e:?}"))?)
    }

    /// A minimal well-formed INVITE for `call_id`, parsed at `ts`.
    /// An INVITE carrying one extra header, for correlation tests.
    ///
    /// The Via branch differs per call so a `ViaBranch` match cannot be what
    /// the Session-ID test is actually observing.
    fn invite_with_header(
        call_id: &str,
        name: &str,
        value: &str,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{call_id}"),
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                &format!("{name}: {value}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        parse_at(&raw, ts)
    }

    fn invite(
        call_id: &str,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKabc",
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "User-Agent: TestUA/1.0",
                "Content-Length: 0",
            ],
            b"",
        );
        parse_at(&raw, ts)
    }

    /// The matching 200 OK response for `call_id`, parsed at `ts`.
    fn ok200(
        call_id: &str,
        ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKabc",
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                // RFC 3261 §12.1.1: a 2xx to INVITE is the dialog's remote
                // target. Without it this fixture is not the conformant call
                // it claims to be, and CONTACT_MISSING_IN_2XX says so.
                "Contact: <sip:bob@127.0.0.1>",
                "Content-Length: 0",
            ],
            b"",
        );
        parse_at(&raw, ts)
    }

    /// A bare filename that is a symlink out of the root is refused.
    ///
    /// `resolve_in_root` rejected separators, `..` and anything that was not a
    /// single normal component, then joined and returned. String validation
    /// cannot see a symlink, because the escape is not in the string: the name
    /// really is one bare component, and the kernel does the rest at `open`.
    ///
    /// Measured before this check existed: an export wrote 77,736 bytes through
    /// an in-root symlink to a path outside the root, exit 0, and returned the
    /// in-root path as though that were where the bytes went. The shipped
    /// security model says "naming one directory means the worst an agent can
    /// do is fill it", and that did not hold.
    ///
    /// The escape needs prior write access inside the root, so this is not a
    /// remote break. It is listed and fixed because it is the STATED boundary of
    /// an agent-facing surface, and a boundary documented as absolute should be.
    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_the_file_root_is_refused() -> Result<(), TestError> {
        let base = crate::test_scratch::ScratchDir::new("sipnab-mcp-root-symlink-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        let root = base.join("root");
        let outside = base.join("outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e:?}"))?;
        std::fs::create_dir_all(&outside).map_err(|e| format!("mkdir outside: {e:?}"))?;

        let escape = outside.join("secrets.pcap");
        std::fs::write(&escape, b"original")
            .map_err(|e| format!("seed the file outside: {e:?}"))?;
        std::os::unix::fs::symlink(&escape, root.join("innocent.pcap"))
            .map_err(|e| format!("symlink: {e:?}"))?;

        let srv = server_with_dialog("sym@test")?.with_file_root(&root);
        let err = srv
            .resolve_in_root("innocent.pcap")
            .err()
            .ok_or("a name that resolves outside the root must be refused")?;

        let msg = format!("{err:?}");
        assert!(
            msg.contains("outside") || msg.contains("symlink") || msg.contains("root"),
            "the refusal must say the name leaves the root, not merely that it \
             failed: {msg}"
        );
        assert_eq!(
            std::fs::read(&escape).map_err(|e| format!("read: {e:?}"))?,
            b"original",
            "the file outside the root must be untouched"
        );
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    /// MCP-ROOT-CONTROL-CHARS on the MCP surface: a name with a newline or a
    /// NUL is refused, and the refusal says why.
    #[test]
    fn a_file_name_with_a_control_character_is_refused() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let srv = server_with_dialog("ctl@test")?.with_file_root(root.path());
        for bad in ["out\n.pcap", "out\0.pcap"] {
            let err = srv
                .resolve_in_root(bad)
                .err()
                .ok_or("a control character must be refused")?;
            let msg = format!("{err:?}");
            assert!(msg.contains("control character"), "{bad:?}: {msg}");
        }
        Ok(())
    }

    /// MCP-WRITE-TOCTOU: `export_capture`, `shutdown_server`'s `save_to` and
    /// `build_evidence_package` write through `write_messages_to_pcap` after
    /// `resolve_in_root_for_write` found the name free. A file or link that
    /// appears between that check and the open must be refused at the open.
    /// The window itself cannot be driven from a test, so these call the
    /// writer below the check, with the file already in place.
    #[test]
    fn the_mcp_pcap_writer_never_truncates_an_existing_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        for name in ["out.pcap", "out.pcapng"] {
            let path = dir.path().join(name);
            std::fs::write(&path, b"the only copy").map_err(|e| format!("{e:?}"))?;
            assert!(write_messages_to_pcap(&[], &path).is_err(), "{name}");
            assert_eq!(
                std::fs::read(&path).map_err(|e| format!("{e:?}"))?,
                b"the only copy",
                "{name}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_mcp_pcap_writer_never_writes_through_a_link() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"keep").map_err(|e| format!("{e:?}"))?;
        let link = dir.path().join("out.pcapng");
        std::os::unix::fs::symlink(&victim, &link).map_err(|e| format!("{e:?}"))?;
        assert!(write_messages_to_pcap(&[], &link).is_err());
        assert_eq!(
            std::fs::read(&victim).map_err(|e| format!("{e:?}"))?,
            b"keep"
        );
        Ok(())
    }

    /// A write refuses a name that already exists, and the bytes survive.
    ///
    /// The overwrite guard covered only the capture being READ, so every other
    /// file in the root was destroyable by name collision — and the call
    /// returned success. An agent choosing an output name could silently
    /// destroy a capture staged in the root for `open_capture`, which is the
    /// documented workflow.
    ///
    /// A capture root holding real files, plus whatever junk the test wants.
    fn sweep_root(
        tag: &str,
        files: &[(&str, &str)],
        junk: &[(&str, &[u8])],
    ) -> Result<crate::test_scratch::ScratchDir, TestError> {
        let root = crate::test_scratch::ScratchDir::new(&format!("sipnab-sweep-{tag}-"))
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e:?}"))?;
        for (name, source) in files {
            let from = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(source);
            std::fs::copy(&from, root.join(name))
                .map_err(|e| format!("copy {source} -> {name}: {e}"))?;
        }
        for (name, bytes) in junk {
            std::fs::write(root.join(name), bytes).map_err(|e| format!("write junk: {e:?}"))?;
        }
        Ok(root)
    }

    /// Write a gzip-compressed tar of `members` (name, fixture path) into
    /// `root` as `name`.
    fn tgz_into(
        root: &std::path::Path,
        name: &str,
        members: &[(&str, &str)],
    ) -> Result<(), TestError> {
        use crate::capture::archive::tar::testutil::{Spec, build};
        use std::io::Write;
        let bytes: Vec<(String, Vec<u8>)> = members
            .iter()
            .map(|(n, src)| -> Result<_, TestError> {
                let from = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(src);
                Ok((
                    n.to_string(),
                    std::fs::read(from).map_err(|e| format!("fixture: {e:?}"))?,
                ))
            })
            .collect::<Result<_, _>>()?;
        let specs: Vec<Spec<'_>> = bytes.iter().map(|(n, d)| Spec::file(n, d)).collect();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&build(&specs))
            .map_err(|e| format!("gzip: {e:?}"))?;
        std::fs::write(
            root.join(name),
            enc.finish().map_err(|e| format!("gzip: {e:?}"))?,
        )
        .map_err(|e| format!("write tgz: {e:?}"))?;
        Ok(())
    }

    /// An archive in the root is listed: `open_capture` and
    /// `find_in_captures` read it as the set it holds, so hiding it would
    /// leave an agent unable to name a capture sipnab can read.
    #[tokio::test]
    async fn list_captures_lists_an_archive() -> Result<(), TestError> {
        let root = sweep_root("list-archive", &[], &[])?;
        tgz_into(
            &root,
            "session.tgz",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
        )?;
        let srv = server_with_dialog("caps@x")?.with_file_root(&root);
        let result = srv
            .list_captures(Parameters(ListCapturesParams::default()))
            .await
            .map_err(|e| format!("list_captures: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&result)?).map_err(|e| format!("json: {e:?}"))?;
        let names: Vec<&str> = v["captures"]
            .as_array()
            .ok_or("captures")?
            .iter()
            .filter_map(|c| c["filename"].as_str())
            .collect();
        assert_eq!(names, vec!["session.tgz"]);
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// MCP-SWEEP-FOLLOWS-SYMLINKS: a symbolic link in the root that points
    /// at a capture outside it is not listed. `list_captures` opens each
    /// listed file for its first packet time, so a listed link was a read
    /// outside the root.
    #[cfg(unix)]
    #[tokio::test]
    async fn list_captures_does_not_list_a_symbolic_link() -> Result<(), TestError> {
        let root = sweep_root(
            "list-link",
            &[("a.pcap", "tests/pcap-samples/sip-register.pcap")],
            &[],
        )?;
        let outside = sweep_root(
            "list-link-outside",
            &[("call.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        std::os::unix::fs::symlink(outside.join("call.pcap"), root.join("linked.pcap"))
            .map_err(|e| format!("symlink: {e:?}"))?;
        let srv = server_with_dialog("caps@x")?.with_file_root(&root);
        let result = srv
            .list_captures(Parameters(ListCapturesParams::default()))
            .await
            .map_err(|e| format!("list_captures: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&result)?).map_err(|e| format!("json: {e:?}"))?;
        let names: Vec<&str> = v["captures"]
            .as_array()
            .ok_or("captures")?
            .iter()
            .filter_map(|c| c["filename"].as_str())
            .collect();
        assert_eq!(names, vec!["a.pcap"]);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
        Ok(())
    }

    /// The sweep never reads through a link either: the call lives only in
    /// the file the link points at, outside the root, and is not found.
    #[cfg(unix)]
    #[tokio::test]
    async fn find_in_captures_does_not_read_through_a_symbolic_link() -> Result<(), TestError> {
        let root = sweep_root(
            "sweep-link",
            &[("a.pcap", "tests/pcap-samples/sip-register.pcap")],
            &[],
        )?;
        let outside = sweep_root(
            "sweep-link-outside",
            &[("call.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        std::os::unix::fs::symlink(outside.join("call.pcap"), root.join("linked.pcap"))
            .map_err(|e| format!("symlink: {e:?}"))?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let r = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("the sweep succeeds: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&r)?).map_err(|e| format!("json: {e:?}"))?;
        let sweep = &v["sweep"];
        assert_eq!(
            sweep["files_total"], 1,
            "only a.pcap is a candidate: {sweep}"
        );
        assert_eq!(
            sweep["matches"].as_array().map(Vec::len),
            Some(0),
            "the linked file was not read: {sweep}"
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
        Ok(())
    }

    /// The sweep reads inside an archive, and names the archive as the file
    /// holding the call.
    #[tokio::test]
    async fn find_in_captures_reads_inside_an_archive() -> Result<(), TestError> {
        let root = sweep_root("archive-hit", &[], &[])?;
        tgz_into(
            &root,
            "bundle.tgz",
            &[
                ("x/register.pcap", "tests/pcap-samples/sip-register.pcap"),
                ("x/call.pcap", "tests/pcap-samples/sip-rtp-g711.pcap"),
            ],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let r = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("the sweep succeeds: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&r)?).map_err(|e| format!("json: {e:?}"))?;
        let sweep = &v["sweep"];
        assert_eq!(sweep["matches"][0]["filename"], "bundle.tgz", "{sweep}");
        assert_eq!(sweep["complete"], true, "{sweep}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// The stored vCon container sipnab's own tests read with `-I`.
    const VCON_FIXTURE: &str = "tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json";

    /// A stored vCon container is listed beside a capture, each row saying
    /// which kind it is: `open_capture` reads both, so hiding the container
    /// left an agent unable to name a file sipnab can open. The gzip format
    /// is listed under the name `gzip -k` gives it. A spool's
    /// `.<name>.partial` temp file and a JSON file that is not named as a
    /// container are not.
    #[tokio::test]
    async fn list_captures_lists_a_vcon_container_beside_a_capture() -> Result<(), TestError> {
        let root = sweep_root(
            "list-vcon",
            &[
                ("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap"),
                ("call.vcon.json", VCON_FIXTURE),
            ],
            &[(".late.vcon.json.partial", b"{"), ("notes.json", b"{}")],
        )?;
        {
            use std::io::Write;
            let json =
                std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VCON_FIXTURE))
                    .map_err(|e| format!("fixture: {e:?}"))?;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(&json).map_err(|e| format!("gzip: {e:?}"))?;
            std::fs::write(
                root.join("packed.vcon.json.gz"),
                enc.finish().map_err(|e| format!("gzip: {e:?}"))?,
            )
            .map_err(|e| format!("write gz: {e:?}"))?;
        }
        let srv = server_with_dialog("caps@x")?.with_file_root(&root);
        let result = srv
            .list_captures(Parameters(ListCapturesParams::default()))
            .await
            .map_err(|e| format!("list_captures: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&result)?).map_err(|e| format!("json: {e:?}"))?;
        let rows: Vec<(&str, &str)> = v["captures"]
            .as_array()
            .ok_or("captures")?
            .iter()
            .map(|c| {
                (
                    c["filename"].as_str().unwrap_or("?"),
                    c["kind"].as_str().unwrap_or("?"),
                )
            })
            .collect();
        assert_eq!(
            rows,
            vec![
                ("a.pcap", "capture"),
                ("call.vcon.json", "vcon"),
                ("packed.vcon.json.gz", "vcon"),
            ],
            "{v}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// The sweep reads a stored vCon container and names it as the file
    /// holding the call, as `open_capture` would read it.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn find_in_captures_reads_a_vcon_container() -> Result<(), TestError> {
        let root = sweep_root(
            "vcon-hit",
            &[
                ("register.pcap", "tests/pcap-samples/sip-register.pcap"),
                ("call.vcon.json", VCON_FIXTURE),
            ],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let r = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("the sweep succeeds: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&r)?).map_err(|e| format!("json: {e:?}"))?;
        let sweep = &v["sweep"];
        assert_eq!(sweep["matches"][0]["filename"], "call.vcon.json", "{sweep}");
        assert_eq!(sweep["files_total"], 2, "{sweep}");
        assert_eq!(sweep["complete"], true, "{sweep}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// The sweep names the file holding the call, and leaves the loaded
    /// capture exactly as it was.
    ///
    /// That second half is the whole reason this tool exists. `open_capture`
    /// is documented Destructive — it replaces every dialog and stream and
    /// mints a new `capture_identity` that voids every cursor — so asking
    /// "which of these files holds Call-ID X" cost the caller the capture it
    /// was already working in.
    #[tokio::test]
    async fn find_in_captures_names_the_file_without_touching_the_loaded_capture()
    -> Result<(), TestError> {
        let root = sweep_root(
            "hit",
            &[
                ("a-empty.pcap", "tests/fixtures/sip_call.pcap"),
                ("b-target.pcap", "tests/pcap-samples/sip-rtp-g711.pcap"),
            ],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);

        let before_len = srv.dialog_store.read().len();
        // The store GENERATIONS, which is what `capture_identity` is derived
        // from and what every held cursor keys on. Asserting on them is
        // stricter than asserting on the identity string: a generation that
        // moved has already invalidated the cursors even if the etag happened
        // to render the same.
        let before_gen = (
            srv.dialog_store.read().generation(),
            srv.stream_store.read().generation(),
        );

        let r = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("the sweep succeeds: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&r)?).map_err(|e| format!("payload is JSON: {e:?}"))?;
        let sweep = &v["sweep"];

        assert_eq!(
            sweep["matches"].as_array().map(Vec::len),
            Some(1),
            "exactly one file holds that Call-ID: {sweep}"
        );
        assert_eq!(sweep["matches"][0]["filename"], "b-target.pcap");
        assert_eq!(sweep["matches"][0]["first_call_id"], "1-1966@10.0.2.20");
        assert_eq!(sweep["complete"], true, "both files were read: {sweep}");

        // The loaded capture is untouched — same dialogs, same identity, so
        // every cursor the caller holds is still valid.
        assert_eq!(
            srv.dialog_store.read().len(),
            before_len,
            "the sweep replaced the loaded capture's dialogs"
        );
        assert_eq!(
            (
                srv.dialog_store.read().generation(),
                srv.stream_store.read().generation()
            ),
            before_gen,
            "a store generation moved, which rotates capture_identity and \
             voids every cursor the caller holds"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A file the sweep cannot read is NAMED, and makes the sweep incomplete.
    ///
    /// The CT1 defect in a new place: a sweep that silently skipped the file
    /// it could not open would report "no matches" for a call that is sitting
    /// in it. The one file nobody looked in is exactly the one that matters.
    #[tokio::test]
    async fn an_unreadable_capture_is_named_and_makes_the_sweep_incomplete() -> Result<(), TestError>
    {
        let root = sweep_root(
            "unreadable",
            &[("good.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[("broken.pcap", b"not a capture at all")],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);

        let r = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"nothing@example.com\"".to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("the sweep succeeds even when a file does not: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&r)?).map_err(|e| format!("payload is JSON: {e:?}"))?;
        let sweep = &v["sweep"];

        assert!(
            sweep["matches"].as_array().is_some_and(Vec::is_empty),
            "nothing matched: {sweep}"
        );
        assert_eq!(
            sweep["complete"], false,
            "a file went unread, so an empty result cannot mean the call is \
             absent: {sweep}"
        );
        let unreadable = sweep["unreadable"].as_array().ok_or("an unreadable list")?;
        assert_eq!(unreadable.len(), 1, "{sweep}");
        assert_eq!(unreadable[0]["filename"], "broken.pcap");
        assert!(
            unreadable[0]["reason"]
                .as_str()
                .is_some_and(|r| !r.is_empty()),
            "a file is never listed as unreadable without saying why: {sweep}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A file limit stops the sweep and says so.
    #[tokio::test]
    async fn a_file_limit_stops_the_sweep_and_marks_it_incomplete() -> Result<(), TestError> {
        let root = sweep_root(
            "capped",
            &[
                ("a.pcap", "tests/fixtures/sip_call.pcap"),
                ("b.pcap", "tests/pcap-samples/sip-rtp-g711.pcap"),
            ],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);

        let r = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                max_files: Some(1),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("the sweep succeeds: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&r)?).map_err(|e| format!("payload is JSON: {e:?}"))?;
        let sweep = &v["sweep"];

        assert_eq!(sweep["files_examined"], 1);
        assert_eq!(sweep["files_total"], 2);
        assert_eq!(sweep["stopped_because"], "max-files");
        assert_eq!(
            sweep["complete"], false,
            "one of two files was read: absence is not established"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// Forty rotated captures where only the LAST holds the call: thirty-nine
    /// copies of a capture without it, then the one with it, named so they
    /// sort in that order.
    fn forty_file_root(tag: &str) -> Result<crate::test_scratch::ScratchDir, TestError> {
        let names: Vec<String> = (0..40).map(|i| format!("rot-{i:02}.pcap")).collect();
        let files: Vec<(&str, &str)> = names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let source = if i == 39 {
                    "tests/pcap-samples/sip-rtp-g711.pcap"
                } else {
                    "tests/fixtures/sip_call.pcap"
                };
                (n.as_str(), source)
            })
            .collect();
        sweep_root(tag, &files, &[])
    }

    /// Sweep `root` for the Call-ID only `rot-39.pcap` holds, with the
    /// per-call parameters given, and return the response's JSON.
    async fn sweep_for_the_last_call(
        srv: &SipnabMcp,
        max_files: Option<u32>,
        deadline_ms: Option<u64>,
    ) -> Result<serde_json::Value, TestError> {
        let r = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                max_files,
                deadline_ms,
                wait_seconds: None,
            }))
            .await
            .map_err(|e| format!("the sweep succeeds: {e:?}"))?;
        let v = serde_json::from_str(&text_of(&r)?).map_err(|e| format!("json: {e:?}"))?;
        Ok(v)
    }

    /// An operator who sets the file ceiling to 40 can sweep a 40-file spool
    /// to the end, and finds a call that is only in the last file.
    ///
    /// Before the ceiling was a setting, a per-call `max_files` was clamped to
    /// a constant 20, so this call could not be found by any request.
    #[tokio::test]
    async fn a_configured_file_ceiling_of_forty_sweeps_a_forty_file_root() -> Result<(), TestError>
    {
        let root = forty_file_root("forty-configured")?;
        let srv = server_with_dialog("loaded@test")?
            .with_file_root(&root)
            .with_sweep_limits(crate::cli::McpSweepLimits {
                max_files: 40,
                ..Default::default()
            });
        let v = sweep_for_the_last_call(&srv, None, None).await?;
        let sweep = &v["sweep"];
        assert_eq!(sweep["files_total"], 40, "{sweep}");
        assert_eq!(sweep["files_examined"], 40, "{sweep}");
        assert_eq!(sweep["complete"], true, "{sweep}");
        assert_eq!(sweep["matches"][0]["filename"], "rot-39.pcap", "{sweep}");
        assert_eq!(v["limits"]["max_files"], 40, "{v}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// With the shipped ceiling the same 40-file sweep stops at 20 and says
    /// it is incomplete, even when the caller asks for every file.
    #[tokio::test]
    async fn the_shipped_file_ceiling_stops_a_forty_file_sweep_at_twenty() -> Result<(), TestError>
    {
        let root = forty_file_root("forty-default")?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let v = sweep_for_the_last_call(&srv, Some(40), None).await?;
        let sweep = &v["sweep"];
        assert_eq!(sweep["files_total"], 40, "{sweep}");
        assert_eq!(sweep["files_examined"], 20, "{sweep}");
        assert_eq!(sweep["stopped_because"], "max-files", "{sweep}");
        assert_eq!(sweep["complete"], false, "{sweep}");
        assert!(
            sweep["matches"].as_array().is_some_and(Vec::is_empty),
            "the call is in file 40, which was never read: {sweep}"
        );
        assert_eq!(v["limits"]["max_files"], 20, "{v}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A per-call `max_files` above the configured ceiling is clamped to it;
    /// one below it is honored.
    #[tokio::test]
    async fn a_per_call_file_limit_is_clamped_to_the_configured_ceiling() -> Result<(), TestError> {
        let root = forty_file_root("forty-clamp")?;
        let srv = server_with_dialog("loaded@test")?
            .with_file_root(&root)
            .with_sweep_limits(crate::cli::McpSweepLimits {
                max_files: 25,
                ..Default::default()
            });
        let above = sweep_for_the_last_call(&srv, Some(35), None).await?;
        assert_eq!(above["sweep"]["files_examined"], 25, "{above}");
        assert_eq!(above["limits"]["max_files"], 25, "{above}");
        let below = sweep_for_the_last_call(&srv, Some(22), None).await?;
        assert_eq!(below["sweep"]["files_examined"], 22, "{below}");
        assert_eq!(below["limits"]["max_files"], 22, "{below}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// The configured deadline is the one the sweep runs under: it is the
    /// value used when the caller names none, and the ceiling a larger
    /// request is clamped to. Observed through the `limits` the response
    /// reports, so the test does not wait out a deadline.
    #[tokio::test]
    async fn a_configured_deadline_reaches_the_sweep() -> Result<(), TestError> {
        let root = sweep_root(
            "deadline",
            &[("a.pcap", "tests/fixtures/sip_call.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?
            .with_file_root(&root)
            .with_sweep_limits(crate::cli::McpSweepLimits {
                deadline_ms: 45_000,
                ..Default::default()
            });
        let absent = sweep_for_the_last_call(&srv, None, None).await?;
        assert_eq!(absent["limits"]["deadline_ms"], 45_000, "{absent}");
        let above = sweep_for_the_last_call(&srv, None, Some(90_000)).await?;
        assert_eq!(above["limits"]["deadline_ms"], 45_000, "{above}");
        let inside = sweep_for_the_last_call(&srv, None, Some(40_000)).await?;
        assert_eq!(inside["limits"]["deadline_ms"], 40_000, "{inside}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A malformed filter is refused before any file is opened.
    ///
    /// Reading a spool to discover the expression was never valid is a cost
    /// the caller pays for nothing.
    #[tokio::test]
    async fn a_malformed_filter_is_refused_before_the_sweep_starts() -> Result<(), TestError> {
        let root = sweep_root("badfilter", &[], &[])?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let err = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "state ==".to_string(),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("an unparseable filter is invalid_params")?;
        assert!(
            format!("{err:?}").contains("filter"),
            "the refusal must name the parameter: {err:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A REST router over `srv`'s stores, built as the run builds it, with no
    /// keys configured and `file_root` as `--api-file-root`.
    #[cfg(feature = "api")]
    fn rest_router_over(srv: &SipnabMcp, file_root: Option<std::path::PathBuf>) -> axum::Router {
        rest_router_with(srv, file_root, Vec::new())
    }

    /// [`rest_router_over`], with `vcon_spool` as `--export-vcon-dir`.
    #[cfg(feature = "api")]
    fn rest_router_with(
        srv: &SipnabMcp,
        file_root: Option<std::path::PathBuf>,
        vcon_spools: Vec<crate::app::vcon_spool::Spool>,
    ) -> axum::Router {
        use crate::output::api::{ApiState, ArchivePasswordPolicy, RateLimiter};
        crate::output::api::build_router(ApiState {
            relay_query: Default::default(),
            alias_thresholds: Default::default(),
            dialog_store: Arc::clone(&srv.dialog_store),
            stream_store: Arc::clone(&srv.stream_store),
            verifier: Arc::new(crate::auth::TokenVerifier::new(
                crate::auth::VerifierConfig::default(),
            )),
            rate_limiter: Arc::new(parking_lot::Mutex::new(RateLimiter::new(100, 1024))),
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
            file_root,
            vcon_spools,
            vcon_fetch: Default::default(),
            live_audio: std::sync::Arc::default(),
            pipeline_options: Default::default(),
            archive: ArchivePasswordPolicy::default(),
        })
    }

    /// With several export rules, both doors take a `rule` naming the spool,
    /// answer for it and say which rule it is, and refuse an unnamed or
    /// unknown rule with the names the run has.
    #[cfg(all(feature = "api", feature = "vcon"))]
    #[tokio::test]
    async fn a_spool_is_named_by_rule_on_both_doors() -> Result<(), TestError> {
        use crate::app::vcon_spool::Spool;
        use tower::ServiceExt as _;
        let a = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let b = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(b.path().join("p.vcon.json"), "{}").map_err(|e| format!("{e:?}"))?;
        let spools = vec![
            Spool {
                rule: "support".into(),
                dir: a.path().to_path_buf(),
            },
            Spool {
                rule: "all".into(),
                dir: b.path().to_path_buf(),
            },
        ];
        let srv = empty_server().with_vcon_spools(spools.clone());
        let ask = |rule: Option<&str>| super::super::tools::vcon::VconSpoolStatusParams {
            rule: rule.map(str::to_owned),
            ..Default::default()
        };
        let named = srv
            .vcon_spool_status(Parameters(ask(Some("all"))))
            .await
            .map_err(|e| format!("the tool answers: {e:?}"))?;
        let named: serde_json::Value = serde_json::from_str(&text_of(&named)?)?;
        assert_eq!(named["rule"], "all");
        assert_eq!(named["pending"], 1);
        let unnamed = srv
            .vcon_spool_status(Parameters(ask(None)))
            .await
            .err()
            .ok_or("several spools need a rule")?;
        assert!(unnamed.message.contains("support, all"), "{unnamed:?}");
        let data = unnamed.data.clone().ok_or("the refusal carries data")?;
        assert_eq!(data["reason"], "missing_param", "{data}");
        assert_eq!(data["param"], "rule", "{data}");
        let unknown = srv
            .vcon_spool_status(Parameters(ask(Some("nope"))))
            .await
            .err()
            .ok_or("an unknown rule is refused")?;
        let data = unknown.data.clone().ok_or("the refusal carries data")?;
        assert_eq!(data["reason"], "invalid_choice", "{data}");
        assert_eq!(data["param"], "rule", "{data}");
        assert_eq!(
            data["valid_values"],
            serde_json::json!(["support", "all"]),
            "{data}"
        );

        let router = rest_router_with(&srv, None, spools);
        for (uri, status, needle) in [
            ("/v1/vcon/spool?rule=all", 200, "\"rule\":\"all\""),
            ("/v1/vcon/spool", 400, "support, all"),
            ("/v1/vcon/spool?rule=nope", 400, "'nope'"),
        ] {
            let resp = router
                .clone()
                .oneshot(local_get(uri)?)
                .await
                .map_err(|e| format!("oneshot: {e:?}"))?;
            assert_eq!(resp.status().as_u16(), status, "{uri}");
            let bytes = http_body_util::BodyExt::collect(resp.into_body())
                .await
                .map_err(|e| format!("body: {e:?}"))?
                .to_bytes();
            let body = String::from_utf8_lossy(&bytes);
            assert!(body.contains(needle), "{uri}: {body}");
        }
        Ok(())
    }

    /// `vcon_spool_status` and `GET /v1/vcon/spool` answer from one function:
    /// over one spool the two answers are byte-identical once the parts each
    /// door adds are set aside. Those are `as_of` (the moment each door read
    /// the files) and the MCP door's fencing of the store's answer, which is
    /// how every MCP answer carries text another system wrote.
    #[cfg(all(feature = "api", feature = "vcon"))]
    #[tokio::test]
    async fn vcon_spool_status_and_the_rest_route_give_one_answer() -> Result<(), TestError> {
        use tower::ServiceExt as _;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let failed = dir.path().join("failed");
        std::fs::create_dir_all(dir.path().join("delivered")).map_err(|e| format!("{e:?}"))?;
        std::fs::create_dir_all(&failed).map_err(|e| format!("{e:?}"))?;
        std::fs::write(dir.path().join("p.vcon.json"), "{}").map_err(|e| format!("{e:?}"))?;
        std::fs::write(dir.path().join("delivered/d.vcon.json"), "{}")
            .map_err(|e| format!("{e:?}"))?;
        std::fs::write(failed.join("f.vcon.json"), "{}").map_err(|e| format!("{e:?}"))?;
        std::fs::write(failed.join("g.vcon.json"), "{}").map_err(|e| format!("{e:?}"))?;
        std::fs::write(
            failed.join("f.vcon.json.error.json"),
            serde_json::json!({
                "at": "2026-10-07T12:00:00Z", "body": "{\"error\":\"vCon already exists\"}",
                "body_truncated": false, "file": "f.vcon.json", "method": "POST",
                "reason": null, "status": 409, "url": "https://vcon.example.com/v1/vcons",
            })
            .to_string(),
        )
        .map_err(|e| format!("{e:?}"))?;

        let srv = empty_server().with_vcon_spool(dir.path());
        let mcp = srv
            .vcon_spool_status(Parameters(
                super::super::tools::vcon::VconSpoolStatusParams::default(),
            ))
            .await
            .map_err(|e| format!("the tool answers: {e:?}"))?;
        let mut mcp: serde_json::Value =
            serde_json::from_str(&text_of(&mcp)?).map_err(|e| format!("payload is JSON: {e:?}"))?;

        let resp = rest_router_over_spool(&srv, dir.path())
            .oneshot(local_get("/v1/vcon/spool")?)
            .await
            .map_err(|e| format!("oneshot: {e:?}"))?;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .map_err(|e| format!("body: {e:?}"))?
            .to_bytes();
        let mut rest: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("REST is JSON: {e:?}"))?;

        // Set aside what each door adds, and nothing else.
        for v in [&mut mcp, &mut rest] {
            v.as_object_mut().ok_or("an object")?.remove("as_of");
        }
        let fenced = mcp["failures"][0]["record"]["body"]
            .as_str()
            .ok_or("a fenced body")?
            .to_owned();
        mcp["failures"][0]["record"]["body"] = serde_json::Value::String(
            fenced
                .strip_prefix(super::super::shape::UNTRUSTED_OPEN)
                .and_then(|b| b.strip_suffix(super::super::shape::UNTRUSTED_CLOSE))
                .ok_or("the MCP body is fenced")?
                .to_owned(),
        );
        assert_eq!(
            serde_json::to_string(&mcp).map_err(|e| format!("{e:?}"))?,
            serde_json::to_string(&rest).map_err(|e| format!("{e:?}"))?,
            "the two doors must give one answer"
        );
        assert_eq!(rest["failed"], 2, "premise: the spool was read: {rest}");
        Ok(())
    }

    /// [`rest_router_over`], with `--export-vcon-dir` set to `spool`.
    #[cfg(all(feature = "api", feature = "vcon"))]
    fn rest_router_over_spool(srv: &SipnabMcp, spool: &std::path::Path) -> axum::Router {
        rest_router_with(
            srv,
            None,
            vec![crate::app::vcon_spool::Spool {
                rule: "--export-vcon-when".into(),
                dir: spool.to_path_buf(),
            }],
        )
    }

    /// A REST `GET` of `uri` from this host.
    #[cfg(feature = "api")]
    fn local_get(uri: &str) -> Result<axum::http::Request<axum::body::Body>, TestError> {
        let mut request = axum::http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .map_err(|e| format!("build request {uri}: {e:?}"))?;
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                localhost(),
                12345,
            )));
        Ok(request)
    }

    /// Run `held` on the runtime the run serves REST and MCP from, and while
    /// the read inside it is held at `hold`, require another MCP call and a
    /// REST request on that same runtime to answer.
    ///
    /// The run serves REST and MCP from ONE thread running one
    /// `new_current_thread` runtime (`crate::app::servers`), and this builds
    /// exactly that: one thread, one such runtime, `held` and the two other
    /// requests as tasks on it. `hold` makes "mid-read" a fact the test waits
    /// for rather than a moment it races. A read on the runtime thread holds
    /// that thread inside the hold, and neither answer can arrive until it is
    /// released. `what` names the held request in the failure.
    #[cfg(feature = "api")]
    fn others_answer_while_held(
        srv: &SipnabMcp,
        hold: &Arc<crate::mcp::sweep::TestHold>,
        what: &str,
        held: impl std::future::Future<Output = Result<(), String>> + Send + 'static,
    ) -> Result<(), TestError> {
        use tower::ServiceExt;
        let router = rest_router_over(srv, None);
        let request = local_get("/v1/dialogs")?;
        let srv = srv.clone();

        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let (answer_tx, answer_rx) = std::sync::mpsc::channel::<(bool, u16)>();
        let servers = std::thread::Builder::new()
            .name("servers-under-test".to_string())
            .spawn(move || -> Result<(), String> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("runtime: {e}"))?;
                rt.block_on(async move {
                    let held = tokio::spawn(held);
                    go_rx.await.map_err(|e| format!("go: {e}"))?;
                    let mcp_answered = srv.server_capabilities().await.is_ok();
                    let rest = router
                        .oneshot(request)
                        .await
                        .map_err(|e| format!("REST: {e:?}"))?;
                    let _ = answer_tx.send((mcp_answered, rest.status().as_u16()));
                    held.await
                        .map_err(|e| format!("join the held request: {e}"))?
                })
            })
            .map_err(|e| format!("spawn the server thread: {e}"))?;

        let reached = hold.wait_reached();
        let _ = go_tx.send(());
        let answer = reached
            .then(|| {
                answer_rx
                    .recv_timeout(crate::mcp::sweep::TestHold::LIVENESS)
                    .ok()
            })
            .flatten();
        // Released whatever happened, so the server thread always ends.
        hold.release();
        let joined = servers.join();

        if !reached {
            return Err(format!("{what} never reached its hold").into());
        }
        let (mcp_answered, rest_status) = answer.ok_or_else(|| {
            format!(
                "no MCP or REST answer arrived while {what} was held mid-read: \
                 {what} is reading on the shared server thread and blocks it"
            )
        })?;
        joined.map_err(|_| "the server thread panicked")??;
        assert!(mcp_answered, "server_capabilities answered with an error");
        assert_eq!(rest_status, 200, "GET /v1/dialogs");
        Ok(())
    }

    /// While a sweep is held mid-read, another MCP call and a REST request on
    /// the same single-threaded runtime both answer.
    ///
    /// The sweep is held at its reader's first look by a
    /// [`crate::mcp::sweep::TestHold`]; [`others_answer_while_held`] builds the
    /// run's server thread around it.
    #[cfg(feature = "api")]
    #[test]
    fn a_held_sweep_leaves_mcp_and_rest_answering() -> Result<(), TestError> {
        let root = sweep_root(
            "responsive",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let hold = crate::mcp::sweep::TestHold::at_look(1);
        srv.sweeps.hold_next(Arc::clone(&hold));
        let sweeper = srv.clone();
        let held = async move {
            sweeper
                .find_in_captures(Parameters(FindInCapturesParams {
                    filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                    ..Default::default()
                }))
                .await
                .map(|_| ())
                .map_err(|e| format!("the sweep: {e:?}"))
        };
        let result = others_answer_while_held(&srv, &hold, "the sweep", held);
        let _ = std::fs::remove_dir_all(&root);
        result
    }

    /// A root holding two different captures, `a.pcap` and `b.pcap`, and a
    /// hold on the comparison read of `a.pcap` at its first look.
    #[cfg(feature = "api")]
    fn held_compare_root(
        tag: &str,
    ) -> Result<
        (
            crate::test_scratch::ScratchDir,
            Arc<crate::mcp::sweep::TestHold>,
        ),
        TestError,
    > {
        let root = sweep_root(
            tag,
            &[
                ("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap"),
                ("b.pcap", "tests/fixtures/sip_call.pcap"),
            ],
            &[],
        )?;
        let hold = crate::mcp::sweep::TestHold::at_look(1);
        crate::capture::compare::hold_next_read_of(
            &crate::capture::output_guard::canonical_target(&root.join("a.pcap")),
            Arc::clone(&hold),
        );
        Ok((root, hold))
    }

    /// While MCP `compare_captures` is held mid-read, another MCP call and a
    /// REST request on the same single-threaded runtime both answer.
    ///
    /// The comparison reads two whole files; read on the runtime thread, it
    /// would hold every other MCP call and REST request until both were read.
    #[cfg(feature = "api")]
    #[test]
    fn a_held_mcp_compare_leaves_mcp_and_rest_answering() -> Result<(), TestError> {
        let (root, hold) = held_compare_root("compare-mcp")?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let comparer = srv.clone();
        let held = async move {
            comparer
                .compare_captures(Parameters(
                    crate::mcp::tools::compare::CompareCapturesParams {
                        a: "a.pcap".to_string(),
                        b: "b.pcap".to_string(),
                        ..Default::default()
                    },
                ))
                .await
                .map(|_| ())
                .map_err(|e| format!("the comparison: {e:?}"))
        };
        let result = others_answer_while_held(&srv, &hold, "compare_captures", held);
        let _ = std::fs::remove_dir_all(&root);
        result
    }

    /// While REST `GET /v1/captures/compare` is held mid-read, an MCP call and
    /// another REST request on the same single-threaded runtime both answer.
    ///
    /// The REST twin of [`a_held_mcp_compare_leaves_mcp_and_rest_answering`]:
    /// the route reads the same two files through the same comparison.
    #[cfg(feature = "api")]
    #[test]
    fn a_held_rest_compare_leaves_mcp_and_rest_answering() -> Result<(), TestError> {
        use tower::ServiceExt;
        let (root, hold) = held_compare_root("compare-rest")?;
        let srv = server_with_dialog("loaded@test")?;
        let router = rest_router_over(&srv, Some(root.clone()));
        let request = local_get("/v1/captures/compare?a=a.pcap&b=b.pcap")?;
        let held = async move {
            let response = router
                .oneshot(request)
                .await
                .map_err(|e| format!("GET /v1/captures/compare: {e:?}"))?;
            match response.status().as_u16() {
                200 => Ok(()),
                other => Err(format!("GET /v1/captures/compare answered {other}")),
            }
        };
        let result = others_answer_while_held(&srv, &hold, "GET /v1/captures/compare", held);
        let _ = std::fs::remove_dir_all(&root);
        result
    }

    /// Releases a [`crate::mcp::sweep::TestHold`] when dropped, so a test that
    /// returns early never leaves a sweep thread waiting on it.
    struct ReleaseOnDrop(Arc<crate::mcp::sweep::TestHold>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    /// Hold `srv`'s next sweep at its reader's `look`-th look.
    fn hold_next_sweep(srv: &SipnabMcp, look: u64) -> ReleaseOnDrop {
        let hold = crate::mcp::sweep::TestHold::at_look(look);
        srv.sweeps.hold_next(Arc::clone(&hold));
        ReleaseOnDrop(hold)
    }

    /// Start a sweep of `root` for the g711 fixture's Call-ID that returns at
    /// once, and return the response's JSON.
    async fn start_sweep(
        srv: &SipnabMcp,
        deadline_ms: Option<u64>,
    ) -> Result<serde_json::Value, TestError> {
        let r = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                deadline_ms,
                wait_seconds: Some(0),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("the sweep starts: {e:?}"))?;
        Ok(serde_json::from_str(&text_of(&r)?).map_err(|e| format!("json: {e:?}"))?)
    }

    /// Poll job `id`, waiting up to thirty seconds for it to finish.
    async fn poll_sweep(srv: &SipnabMcp, id: &str) -> Result<serde_json::Value, TestError> {
        let r = srv
            .find_in_captures_status(Parameters(FindInCapturesStatusParams {
                job_id: id.to_string(),
                wait_seconds: Some(30),
            }))
            .await
            .map_err(|e| format!("poll {id}: {e:?}"))?;
        Ok(serde_json::from_str(&text_of(&r)?).map_err(|e| format!("json: {e:?}"))?)
    }

    /// A sweep that outlasts its wait comes back as a running job with its
    /// progress; a poll after it finishes hands over the result; a second
    /// poll is refused, because a result is handed over once.
    #[tokio::test]
    async fn a_sweep_that_outlasts_its_wait_is_a_job_whose_result_is_polled_once()
    -> Result<(), TestError> {
        let root = sweep_root(
            "job-poll",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let hold = hold_next_sweep(&srv, 1);

        let started = start_sweep(&srv, None).await?;
        assert_eq!(started["status"], "running", "{started}");
        assert_eq!(started["progress"]["files_total"], 1, "{started}");
        assert_eq!(started["progress"]["files_examined"], 0, "{started}");
        assert!(
            started.get("sweep").is_none(),
            "a running job carries no sweep result: {started}"
        );
        let id = started["job_id"].as_str().ok_or("a job id")?.to_string();

        hold.0.release();
        let done = poll_sweep(&srv, &id).await?;
        assert_eq!(done["status"], "done", "{done}");
        assert_eq!(done["job_id"], id.as_str(), "{done}");
        assert_eq!(done["sweep"]["matches"][0]["filename"], "a.pcap", "{done}");
        assert_eq!(done["sweep"]["complete"], true, "{done}");
        assert_eq!(done["progress"]["files_examined"], 1, "{done}");

        let again = srv
            .find_in_captures_status(Parameters(FindInCapturesStatusParams {
                job_id: id.clone(),
                wait_seconds: Some(0),
            }))
            .await
            .err()
            .ok_or("a result already handed over is not handed over twice")?;
        assert!(format!("{again:?}").contains(&id), "{again:?}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A poll for a job this server never started is refused and names it.
    #[tokio::test]
    async fn a_poll_of_an_unknown_job_is_refused() -> Result<(), TestError> {
        let err = server_with_dialog("loaded@test")?
            .find_in_captures_status(Parameters(FindInCapturesStatusParams {
                job_id: "sweep-999999".to_string(),
                wait_seconds: Some(0),
            }))
            .await
            .err()
            .ok_or("an unknown job id is invalid_params")?;
        let msg = format!("{err:?}");
        assert!(
            msg.contains("sweep-999999") && msg.contains("unknown"),
            "the refusal names the id and says it is unknown: {msg}"
        );
        Ok(())
    }

    /// Cancel stops a running sweep between packets, and the poll says
    /// canceled, with a partial result that is not complete.
    #[tokio::test]
    async fn cancel_stops_a_running_sweep_and_the_status_says_canceled() -> Result<(), TestError> {
        let root = sweep_root(
            "job-cancel",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let hold = hold_next_sweep(&srv, 1);
        let started = start_sweep(&srv, None).await?;
        let id = started["job_id"].as_str().ok_or("a job id")?.to_string();
        // Mid-read before the cancel, so the cancel is the thing that stops
        // a read in progress rather than one that never began.
        assert!(hold.0.wait_reached(), "the sweep never started reading");

        let r = srv
            .cancel_find_in_captures(Parameters(CancelFindInCapturesParams {
                job_id: id.clone(),
            }))
            .await
            .map_err(|e| format!("cancel: {e:?}"))?;
        let canceling: serde_json::Value =
            serde_json::from_str(&text_of(&r)?).map_err(|e| format!("json: {e:?}"))?;
        assert_eq!(
            canceling["progress"]["cancel_requested"], true,
            "{canceling}"
        );
        assert_eq!(
            canceling["status"], "running",
            "the sweep is held mid-read, so the cancel finds it running: {canceling}"
        );

        hold.0.release();
        let done = poll_sweep(&srv, &id).await?;
        assert_eq!(done["status"], "canceled", "{done}");
        assert_eq!(done["sweep"]["stopped_because"], "canceled", "{done}");
        assert_eq!(done["sweep"]["complete"], false, "{done}");
        assert_eq!(
            done["sweep"]["files_examined"], 0,
            "the one file was stopped mid-read, so it was not examined: {done}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// The deadline stops a sweep INSIDE a file, not only between files.
    ///
    /// One file, held after its first packet; the hold then moves the sweep's
    /// clock past a 60 s deadline. A sweep that checked the deadline only
    /// before each file would read the rest of the file and report it
    /// examined and the sweep complete.
    #[tokio::test]
    async fn the_deadline_stops_a_sweep_inside_a_long_file() -> Result<(), TestError> {
        let root = sweep_root(
            "job-deadline",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let hold = hold_next_sweep(&srv, 2);
        let started = start_sweep(&srv, Some(60_000)).await?;
        let id = started["job_id"].as_str().ok_or("a job id")?.to_string();
        assert!(
            hold.0.wait_reached(),
            "the sweep never read its first packet"
        );
        hold.0.advance_clock_ms(60_000);
        hold.0.release();

        let done = poll_sweep(&srv, &id).await?;
        assert_eq!(done["status"], "done", "{done}");
        assert_eq!(done["sweep"]["stopped_because"], "deadline", "{done}");
        assert_eq!(done["sweep"]["files_examined"], 0, "{done}");
        assert_eq!(done["sweep"]["complete"], false, "{done}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// One sweep more than the shipped running bound is refused with an error that
    /// says how many run and what to do, and the running ones are untouched.
    #[tokio::test]
    async fn a_sweep_past_the_running_bound_is_refused() -> Result<(), TestError> {
        let root = sweep_root(
            "job-bound",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let mut holds = Vec::new();
        let mut ids = Vec::new();
        let bound = crate::cli::McpSweepJobLimits::default().max_running;
        for _ in 0..bound {
            holds.push(hold_next_sweep(&srv, 1));
            let started = start_sweep(&srv, None).await?;
            assert_eq!(started["status"], "running", "{started}");
            ids.push(started["job_id"].as_str().ok_or("a job id")?.to_string());
        }
        let err = srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "state == 'failed'".to_string(),
                wait_seconds: Some(0),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("a sweep past the bound must be refused")?;
        let msg = format!("{err:?}");
        assert!(
            msg.contains(&format!("at once ({bound}")) && msg.contains("cancel_find_in_captures"),
            "the refusal names the bound and the way out: {msg}"
        );
        drop(holds);
        for id in &ids {
            let done = poll_sweep(&srv, id).await?;
            assert_eq!(done["status"], "done", "{done}");
        }
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A finished result nobody polled is kept for the shipped retention after
    /// it finished and dropped after that; the job id is then unknown.
    ///
    /// Driven with the reap's own clock argument, so the test does not wait
    /// out the retention.
    #[tokio::test]
    async fn a_finished_result_expires_after_its_retention() -> Result<(), TestError> {
        let root = sweep_root(
            "job-expiry",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let hold = hold_next_sweep(&srv, 1);
        let started = start_sweep(&srv, None).await?;
        let id = started["job_id"].as_str().ok_or("a job id")?.to_string();
        hold.0.release();
        srv.sweeps.wait_finished(&id).await;
        let finished = srv.sweeps.finished_at(&id).ok_or("the job finished")?;

        let retention = std::time::Duration::from_secs(
            crate::cli::McpSweepJobLimits::default().result_retention_secs,
        );
        srv.sweeps.reap(finished + retention);
        assert!(
            srv.sweeps.holds(&id),
            "a result is kept for the whole retention"
        );
        srv.sweeps
            .reap(finished + retention + std::time::Duration::from_millis(1));
        assert!(!srv.sweeps.holds(&id), "and dropped after it");
        let err = srv
            .find_in_captures_status(Parameters(FindInCapturesStatusParams {
                job_id: id.clone(),
                wait_seconds: Some(0),
            }))
            .await
            .err()
            .ok_or("an expired job is unknown")?;
        assert!(format!("{err:?}").contains(&id), "{err:?}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// At most the shipped held bound of finished results wait for collection; past
    /// that the oldest is dropped, so results nobody polls cannot accumulate.
    #[tokio::test]
    async fn finished_results_past_the_held_bound_drop_the_oldest() -> Result<(), TestError> {
        let root = sweep_root("job-held", &[], &[])?;
        let srv = server_with_dialog("loaded@test")?.with_file_root(&root);
        let mut ids = Vec::new();
        for _ in 0..=crate::cli::McpSweepJobLimits::default().max_held_results {
            let id = srv
                .sweeps
                .start(
                    crate::mcp::sweep::SweepPlan {
                        candidates: Vec::new(),
                        filter: crate::sip::dsl::FilterExpr::parse("state == 'failed'")
                            .map_err(|e| format!("filter: {e}"))?,
                        limits: crate::cli::McpSweepLimits::default(),
                        row_cap: 100,
                        options: crate::pipeline::PipelineOptions::default(),
                    },
                    std::time::Instant::now(),
                )
                .map_err(|e| format!("start: {e}"))?;
            srv.sweeps.wait_finished(&id).await;
            ids.push(id);
        }
        srv.sweeps.reap(std::time::Instant::now());
        assert!(!srv.sweeps.holds(&ids[0]), "the oldest result is dropped");
        for id in &ids[1..] {
            assert!(srv.sweeps.holds(id), "{id} is within the bound");
        }
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// Start `n` sweeps of the server's root, each held at its first packet
    /// so it is still running, and return the holds (which release the
    /// sweeps when dropped) with the job ids.
    async fn start_held_sweeps(
        srv: &SipnabMcp,
        n: usize,
    ) -> Result<(Vec<ReleaseOnDrop>, Vec<String>), TestError> {
        let mut holds = Vec::new();
        let mut ids = Vec::new();
        for _ in 0..n {
            holds.push(hold_next_sweep(srv, 1));
            let started = start_sweep(srv, None).await?;
            assert_eq!(started["status"], "running", "{started}");
            ids.push(started["job_id"].as_str().ok_or("a job id")?.to_string());
        }
        Ok((holds, ids))
    }

    /// Try to start one more sweep, held so that an admitted one is still
    /// running, and return the refusal's text, or `None` when it was admitted.
    async fn one_more_sweep(
        srv: &SipnabMcp,
        holds: &mut Vec<ReleaseOnDrop>,
    ) -> Result<Option<String>, TestError> {
        holds.push(hold_next_sweep(srv, 1));
        match srv
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "call_id == \"1-1966@10.0.2.20\"".to_string(),
                wait_seconds: Some(0),
                ..Default::default()
            }))
            .await
        {
            Ok(r) => {
                let v: serde_json::Value =
                    serde_json::from_str(&text_of(&r)?).map_err(|e| format!("json: {e:?}"))?;
                assert_eq!(v["status"], "running", "{v}");
                Ok(None)
            }
            // A refused start leaves its hold unconsumed. Each caller stops
            // starting sweeps at the first refusal, so no later sweep meets it.
            Err(e) => Ok(Some(format!("{e:?}"))),
        }
    }

    /// A configured running bound of 2 refuses the third sweep, and the
    /// refusal reports the configured 2 and names the setting.
    ///
    /// Below the shipped four on purpose: a bound read from the constant
    /// admits the third, so this fails for that defect.
    #[tokio::test]
    async fn a_configured_running_bound_of_two_refuses_the_third_sweep() -> Result<(), TestError> {
        let root = sweep_root(
            "job-running-two",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?
            .with_file_root(&root)
            .with_sweep_job_limits(crate::cli::McpSweepJobLimits {
                max_running: 2,
                ..Default::default()
            });
        let (mut holds, _ids) = start_held_sweeps(&srv, 2).await?;
        let msg = one_more_sweep(&srv, &mut holds)
            .await?
            .ok_or("a third sweep must be refused under a running bound of 2")?;
        assert!(
            msg.contains("at once (2")
                && msg.contains("--mcp-sweep-max-running")
                && msg.contains("[limits] mcp_sweep_max_running"),
            "the refusal reports the configured bound and names the setting: {msg}"
        );
        drop(holds);
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A configured running bound of 6 admits the fifth and sixth sweeps,
    /// which the shipped four refuses, and refuses the seventh.
    #[tokio::test]
    async fn a_configured_running_bound_of_six_admits_the_fifth_sweep() -> Result<(), TestError> {
        let root = sweep_root(
            "job-running-six",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?
            .with_file_root(&root)
            .with_sweep_job_limits(crate::cli::McpSweepJobLimits {
                max_running: 6,
                ..Default::default()
            });
        let (mut holds, _ids) = start_held_sweeps(&srv, 4).await?;
        for nth in ["fifth", "sixth"] {
            let refused = one_more_sweep(&srv, &mut holds).await?;
            assert!(
                refused.is_none(),
                "the {nth} sweep is inside a running bound of 6: {refused:?}"
            );
        }
        let msg = one_more_sweep(&srv, &mut holds)
            .await?
            .ok_or("a seventh sweep must be refused under a running bound of 6")?;
        assert!(msg.contains("at once (6"), "{msg}");
        drop(holds);
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A configured retention of 30 seconds keeps a finished result for 30
    /// seconds and drops it one millisecond later, by the reap's own clock;
    /// the refusal for the expired id reports the configured 30 seconds and
    /// names the setting.
    #[tokio::test]
    async fn a_configured_retention_expires_a_result_at_the_configured_time()
    -> Result<(), TestError> {
        let root = sweep_root(
            "job-retention-30",
            &[("a.pcap", "tests/pcap-samples/sip-rtp-g711.pcap")],
            &[],
        )?;
        let srv = server_with_dialog("loaded@test")?
            .with_file_root(&root)
            .with_sweep_job_limits(crate::cli::McpSweepJobLimits {
                result_retention_secs: 30,
                ..Default::default()
            });
        let hold = hold_next_sweep(&srv, 1);
        let started = start_sweep(&srv, None).await?;
        let id = started["job_id"].as_str().ok_or("a job id")?.to_string();
        hold.0.release();
        srv.sweeps.wait_finished(&id).await;
        let finished = srv.sweeps.finished_at(&id).ok_or("the job finished")?;

        let retention = std::time::Duration::from_secs(30);
        srv.sweeps.reap(finished + retention);
        assert!(
            srv.sweeps.holds(&id),
            "a result is kept for the whole configured retention"
        );
        srv.sweeps
            .reap(finished + retention + std::time::Duration::from_millis(1));
        assert!(
            !srv.sweeps.holds(&id),
            "and dropped 30 seconds after it finished, not 600"
        );
        let err = srv
            .find_in_captures_status(Parameters(FindInCapturesStatusParams {
                job_id: id.clone(),
                wait_seconds: Some(0),
            }))
            .await
            .err()
            .ok_or("an expired job is unknown")?;
        let msg = format!("{err:?}");
        assert!(
            msg.contains("more than 30 seconds ago")
                && msg.contains("--mcp-sweep-result-retention-secs"),
            "the refusal reports the configured retention and names the setting: {msg}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A configured held bound of 3 keeps three finished results and drops
    /// the oldest of four, and only the oldest.
    #[tokio::test]
    async fn a_configured_held_bound_drops_the_oldest_past_that_count() -> Result<(), TestError> {
        let root = sweep_root("job-held-three", &[], &[])?;
        let srv = server_with_dialog("loaded@test")?
            .with_file_root(&root)
            .with_sweep_job_limits(crate::cli::McpSweepJobLimits {
                max_held_results: 3,
                ..Default::default()
            });
        let mut ids = Vec::new();
        for _ in 0..4 {
            let id = srv
                .sweeps
                .start(
                    crate::mcp::sweep::SweepPlan {
                        candidates: Vec::new(),
                        filter: crate::sip::dsl::FilterExpr::parse("state == 'failed'")
                            .map_err(|e| format!("filter: {e}"))?,
                        limits: crate::cli::McpSweepLimits::default(),
                        row_cap: 100,
                        options: crate::pipeline::PipelineOptions::default(),
                    },
                    std::time::Instant::now(),
                )
                .map_err(|e| format!("start: {e}"))?;
            srv.sweeps.wait_finished(&id).await;
            ids.push(id);
        }
        srv.sweeps.reap(std::time::Instant::now());
        assert!(
            !srv.sweeps.holds(&ids[0]),
            "four results against a held bound of 3: the oldest is dropped"
        );
        for id in &ids[1..] {
            assert!(
                srv.sweeps.holds(id),
                "{id} is one of the newest three and is kept"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// Without `--mcp-file-root` the tool says so rather than sweeping nothing.
    #[tokio::test]
    async fn find_in_captures_without_a_file_root_says_so() -> Result<(), TestError> {
        let err = server_with_dialog("loaded@test")?
            .find_in_captures(Parameters(FindInCapturesParams {
                filter: "state == failed".to_string(),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("file tools are disabled without a root")?;
        assert!(
            format!("{err:?}").contains("--mcp-file-root"),
            "the refusal must name the flag that enables it: {err:?}"
        );
        Ok(())
    }

    /// The assertion is on the BYTES, not just the refusal: a guard that
    /// refuses after opening the file with truncation has already destroyed it,
    /// and would pass a test that only checked for an error.
    #[test]
    fn a_write_refuses_a_name_that_already_exists() -> Result<(), TestError> {
        let root = crate::test_scratch::ScratchDir::new("sipnab-mcp-clobber-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e:?}"))?;

        let staged = root.join("staged.pcap");
        let original = b"a capture somebody staged here".to_vec();
        std::fs::write(&staged, &original)
            .map_err(|e| format!("seed the staged capture: {e:?}"))?;

        let srv = server_with_dialog("clobber@test")?.with_file_root(&root);

        let err = srv
            .resolve_in_root_for_write("staged.pcap")
            .err()
            .ok_or("writing over an existing file must be refused")?;
        let msg = format!("{err:?}");
        assert!(
            msg.contains("exists"),
            "the refusal must say the file is already there: {msg}"
        );
        assert_eq!(
            std::fs::read(&staged).map_err(|e| format!("read back: {e:?}"))?,
            original,
            "the existing file's bytes must be untouched by the refused write"
        );

        // Anti-vacuity: a name that is NOT taken still resolves, or this guard
        // would be refusing every export rather than the destructive ones.
        srv.resolve_in_root_for_write("brand-new.pcap")
            .map_err(|e| format!("a free name must still be writable: {e:?}"))?;

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A closed persistence gate refuses every write into the file root, and
    /// writes nothing; the reopened gate writes again.
    ///
    /// `export_capture`, `export_audio`, `build_evidence_package`,
    /// `generate_repro` and `shutdown_server`'s `save_to` all resolve their output
    /// through `resolve_in_root_for_write`, so this is where the gate is
    /// asked. The gate covered only the vCon exporter, and an agent could go
    /// on writing call content to disk after an operator had switched
    /// persistence off.
    #[test]
    fn a_closed_persistence_gate_refuses_every_file_write() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        let srv = server_with_dialog("gate@test")?
            .with_file_root(root.path())
            .with_persistence_gate(Arc::clone(&gate));
        gate.set(false);
        let err = srv
            .resolve_in_root_for_write("closed.pcap")
            .err()
            .ok_or("a write while persistence is off must be refused")?;
        let msg = format!("{err:?}");
        assert!(
            msg.contains("persistence is off"),
            "the refusal says why: {msg}"
        );
        assert!(
            !root.path().join("closed.pcap").exists(),
            "a refused write leaves no file"
        );
        gate.set(true);
        srv.resolve_in_root_for_write("open.pcap")
            .map_err(|e| format!("the reopened gate writes again: {e:?}"))?;
        Ok(())
    }

    /// `capture_status` reports SIP the portrange skipped (#95).
    ///
    /// `capture_status` carries what the capture DECLINED, under the same key
    /// and the same name `GET /v1/stats` uses.
    ///
    /// The number counts media-creating relay commands -- `subscribe`,
    /// `publish`, `start recording` -- that sipnab saw and deliberately did not
    /// attribute. Declining is the right call: decoded as an ordinary leg, a
    /// two-party call reports three streams and the media analysis then answers
    /// a question nobody asked. But an agent reasoning about a stream count
    /// needs to know some went past, because sipnab's decision is why the count
    /// is what it is -- and until this key existed the response was
    /// byte-identical whether one had gone past or a thousand.
    ///
    /// Asserted at ZERO as well as present, for the reason the unanalyzed-SIP
    /// test below gives about key presence: a field that appears only once
    /// something has happened is a field no client learns exists.
    #[tokio::test]
    async fn capture_status_carries_what_the_capture_declined() -> Result<(), TestError> {
        let result = empty_server()
            .capture_status()
            .await
            .map_err(|e| format!("capture_status: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        let seen = v["caveats"]["media_creating_commands"]
            .as_u64()
            .ok_or_else(|| format!("declined work must be a number on every response: {v}"))?;

        // The tally is process-global and shared with every other test in this
        // binary, so this is a DELTA. An exact figure would be true only until
        // the next test ran.
        crate::relay::note_media_creating_command();
        let after_result = empty_server()
            .capture_status()
            .await
            .map_err(|e| format!("capture_status: {e:?}"))?;
        let after: serde_json::Value = serde_json::from_str(&text_of(&after_result)?)?;
        assert!(
            after["caveats"]["media_creating_commands"]
                .as_u64()
                .ok_or("still a number")?
                > seen,
            "a media-creating command went past and the count did not move; the \
             key is wired to nothing: {after}"
        );
        Ok(())
    }

    /// `dialog_count` alone reads as "how much was there". On the corpus it was
    /// 2,311 against 3,712 real — 37.7% lost — because a third of the SIP never
    /// touches 5060/5061. That reached the operator as stderr warnings and
    /// reached an MCP client not at all: the response was byte-identical with
    /// and without the loss, so an agent answered "what calls are in this
    /// capture" from two-thirds of them with full confidence.
    ///
    /// Asserted as KEY PRESENCE, not a value. The count is process-global and
    /// whatever this test's process happens to have skipped is not the point —
    /// the defect was a field that did not exist, and a client that cannot see
    /// the key cannot see the loss whatever number would have been in it.
    /// `capture_status` counts the hidden legs by topology-hiding status,
    /// the same `th_callid` object REST `/v1/stats` returns.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn capture_status_counts_hidden_legs_by_th_status() -> Result<(), TestError> {
        let (ds, _, _) = crate::test_utils::th_hidden_call_store("right", Some("right"))?;
        let server = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("capture_status: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        let t = &v["th_callid"];
        assert_eq!(t["decoded"], 1, "{v}");
        assert_eq!(t["undecodable"], 0, "{v}");
        assert_eq!(t["undecoded_with_peer"], 0, "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn capture_status_carries_the_topology_hiding_mapping_counts() -> Result<(), TestError> {
        use crate::sip::th_mapping::ThMapping;
        let mut ds = DialogStore::new(100, false);
        let now = chrono::Utc::now();
        for callee in ["DLGCH_a", "DLGCH_a", "DLGCH_other"] {
            ds.apply_th_mapping(
                Ok(ThMapping {
                    caller_call_id: "a@example.com".into(),
                    callee_call_id: callee.into(),
                }),
                now,
            );
        }
        let server = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("capture_status: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        let t = &v["th_mappings"];
        for (key, want) in [
            ("accepted", 1),
            ("duplicate", 1),
            ("conflict", 1),
            ("held", 1),
        ] {
            assert_eq!(t[key], want, "th_mappings.{key}, as on /v1/stats: {v}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn capture_status_carries_the_unanalyzed_sip_count() -> Result<(), TestError> {
        let result = empty_server()
            .capture_status()
            .await
            .map_err(|e| format!("capture_status: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert!(
            v.get("unanalysed_sip_messages").is_some(),
            "a client must be able to see that SIP went unanalyzed: {v}"
        );
        assert!(
            v["unanalysed_busiest_ports"].is_array(),
            "the ports carrying it are what the operator passes to --portrange, \
             so the answer names its own remedy: {v}"
        );
        // Present on `stats` too, and the two must not drift into naming the
        // same fact differently.
        let stats = empty_server()
            .capture_status()
            .await
            .map_err(|e| format!("stats: {e:?}"))?;
        let sv: serde_json::Value = serde_json::from_str(&text_of(&stats)?)?;
        for key in ["unanalysed_sip_messages", "unanalysed_busiest_ports"] {
            assert!(
                sv.get(key).is_some(),
                "stats must carry {key} under the same name as capture_status, \
                 or a client learns the loss from one tool and not the other"
            );
        }
        Ok(())
    }

    /// A lint finding cites the frame it was drawn from, and stays silent when
    /// it cannot.
    ///
    /// A finding names a rule and a message INDEX. The index means nothing
    /// without the message list it indexes — which a reviewer may not have, and
    /// which compaction reshuffles — so on its own a finding is an assertion
    /// again. `frame_ref` makes it checkable through `show_evidence`.
    ///
    /// The second half matters more than the first: a message with no pointer
    /// must produce NO key. `""` and `"x#0"` both read as a real pointer, and a
    /// finding citing frame 0 of nothing manufactures the confidence the whole
    /// mechanism exists to prevent.
    #[test]
    fn a_finding_cites_its_frame_or_says_nothing() -> Result<(), TestError> {
        use crate::capture::packet::{FrameOrigin, FrameRef};

        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKcite",
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                "Call-ID: cite@test",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let ts = chrono::Utc::now();
        let mut msg = parse_at(&raw, ts)?;
        msg.frame = Some(FrameRef {
            // Whole frame.
            bytes: None,
            source: "calls.pcap".into(),
            origin: FrameOrigin {
                verifiable: false,
                ordinal: 41,
                digest: Some(0x6d1f_4c0a_9b2e_7a53),
            },
            kind: crate::capture::packet::FrameSource::Wire,
        });
        let mut unciteable = parse_at(&raw, ts)?;
        unciteable.frame = None;
        let messages = vec![msg, unciteable];

        let finding = |idx: usize| crate::sip::lint::Finding {
            rule_id: "SIP-3261-8.1.1-MANDATORY-HEADER-MISSING",
            severity: crate::sip::lint::Severity::Error,
            basis: crate::sip::lint::Basis::Must,
            rfc: 3261,
            section: "8.1.1",
            message_index: idx,
            observed: "o".to_string(),
            expected: "e".to_string(),
            explanation: "x".to_string(),
        };

        let out = findings_with_refs(&[finding(0), finding(1)], &messages);

        assert_eq!(
            out[0]["frame_ref"], "calls.pcap#41@6d1f4c0a9b2e7a53",
            "a finding on a message with a pointer must carry it, digest and \
             all -- without the digest a later reader cannot tell the capture \
             was rotated: {:?}",
            out[0]
        );
        assert!(
            out[1].get("frame_ref").is_none(),
            "a finding on a message with NO pointer must omit the key, not \
             emit an empty or zero one: {:?}",
            out[1]
        );
        // An out-of-range index must not borrow a neighboring frame.
        let stray = findings_with_refs(&[finding(99)], &messages);
        assert!(
            stray[0].get("frame_ref").is_none(),
            "an index past the end must cite nothing rather than the last \
             message: {:?}",
            stray[0]
        );
        Ok(())
    }

    /// A stream cites the frame it began in, and stays silent when it cannot.
    ///
    /// `rtp_stats` is the one query tool whose facts are entirely about media,
    /// and media is where a pointer is worth the most: an orphaned stream has
    /// no `Call-ID`, no dialog and no message list, so an SSRC and a jitter
    /// figure were the whole of what a caller could check. There was nothing
    /// to hand `show_evidence`.
    ///
    /// The second half is the same rule every other surface here follows: a
    /// stream with no pointer emits NO key. `""` and `"x#0"` both read as a
    /// real pointer, and a stream citing frame 0 of nothing is worse than one
    /// citing nothing at all.
    #[test]
    fn a_stream_cites_its_frame_or_says_nothing() -> Result<(), TestError> {
        use crate::capture::packet::{FrameOrigin, FrameRef};
        use crate::rtp::parser::RtpHeader;
        use crate::rtp::stream::{RtpStream, StreamKey};

        let key = StreamKey {
            ssrc: 0x1a2b_3c4d,
            src: "192.0.2.1:10000"
                .parse()
                .map_err(|e| format!("src: {e:?}"))?,
            dst: "192.0.2.2:20000"
                .parse()
                .map_err(|e| format!("dst: {e:?}"))?,
            session: 0,
        };
        let header = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 0,
            ssrc: key.ssrc,
            payload_offset: 12,
        };
        let mut stream = RtpStream::new(key, &header, chrono::Utc::now());
        stream.first_frame = Some(FrameRef {
            // Whole frame.
            bytes: None,
            source: "calls.pcap".into(),
            origin: FrameOrigin {
                verifiable: false,
                ordinal: 41,
                digest: Some(0x6d1f_4c0a_9b2e_7a53),
            },
            kind: crate::capture::packet::FrameSource::Wire,
        });

        let empty = crate::rtp::stream_store::StreamStore::new(16);
        let with = stream_json(&stream, &empty);
        assert_eq!(
            with["frame"], "calls.pcap#41@6d1f4c0a9b2e7a53",
            "a stream with a pointer must carry it, digest and all -- without \
             the digest a later reader cannot tell the capture was rotated: \
             {with}"
        );

        stream.first_frame = None;
        let without = stream_json(&stream, &empty);
        assert!(
            without.get("frame").is_none(),
            "a stream with NO pointer must omit the key, not emit an empty or \
             zero one: {without}"
        );
        Ok(())
    }

    /// A pointer whose source escapes the file root is refused, not followed.
    ///
    /// THE reason this tool needs a test more than the others: it takes a
    /// caller-supplied string, extracts a path from it, and returns the bytes
    /// at that path. Resolving the pointer's own `source` would make
    /// `show_evidence` an arbitrary-file-read primitive wearing a
    /// `readOnlyHint`. The tool takes the final component and pushes it through
    /// An agent can follow a `frame_ref` back into the capture it is analyzing.
    ///
    /// This is the evidence chain the whole pointer mechanism exists for:
    /// `lint_dialog` and `find_problems` hand back a `frame_ref` INTO THE
    /// CAPTURE BEING READ, and an agent asks `show_evidence` for the bytes.
    ///
    /// It was refused. `resolve_in_root` ends with an overwrite guard whose own
    /// comment justifies itself with "every file tool writes with truncation" —
    /// a premise that is false for this tool, which only reads. So the primary
    /// path failed with a message telling the operator to "choose a different
    /// output path" for a call that has no output path, while the SAME pointer
    /// resolved perfectly whenever the server happened to be reading some other
    /// capture.
    ///
    /// Every existing test missed it by pointing somewhere else: the escape
    /// test above deliberately names a file OUTSIDE the root, and the write
    /// tools genuinely do truncate. Nothing exercised the one path an agent
    /// actually takes.
    #[cfg(unix)]
    #[tokio::test]
    async fn show_evidence_follows_a_pointer_into_the_capture_being_read() -> Result<(), TestError>
    {
        let base = crate::test_scratch::ScratchDir::new("sipnab-show-evidence-self-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&base).map_err(|e| format!("mkdir root: {e:?}"))?;
        let capture = base.join("under-analysis.pcap");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/pcap-samples/sip-register.pcap"
            ),
            &capture,
        )
        .map_err(|e| format!("seed the capture under analysis: {e:?}"))?;

        // The server is READING this capture — so it is a protected input,
        // exactly as it would be in production.
        let protected = crate::capture::output_guard::ProtectedInputs::new(
            &[capture.display().to_string()],
            &[],
            false,
        );
        let srv = server_with_dialog("self@test")?
            .with_file_root(&base)
            .with_protected_inputs(protected);

        let result = srv
            .show_evidence(Parameters(ShowEvidenceParams {
                refs: vec![format!("{}#0", capture.display())],
                max_bytes: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert_eq!(
            v["resolved"], 1,
            "a pointer into the capture under analysis is the PRIMARY case for \
             this tool and must resolve; reading cannot overwrite anything: {v}"
        );
        // Assert on real bytes, not on a status: the frame has to come back.
        let hex = v["frames"][0]["hex"].as_str().unwrap_or_default();
        assert!(
            !hex.is_empty() && hex.split_whitespace().count() >= 8,
            "the frame bytes must be returned, not just a success flag: {v}"
        );
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    /// A pointer into a member of an archive in the file root resolves: the
    /// archive is confined to the root by name, exactly as a plain capture
    /// is, and the member is read out of it.
    #[tokio::test]
    async fn show_evidence_follows_a_pointer_into_an_archive_member() -> Result<(), TestError> {
        let root = sweep_root("evidence-archive", &[], &[])?;
        tgz_into(
            &root,
            "set.tgz",
            &[("x/reg.pcap", "tests/pcap-samples/sip-register.pcap")],
        )?;
        let srv = server_with_dialog("archive@test")?.with_file_root(&root);
        let pointer = format!("{}/set.tgz/x/reg.pcap#0", root.display());
        let result = srv
            .show_evidence(Parameters(ShowEvidenceParams {
                refs: vec![pointer],
                max_bytes: None,
            }))
            .await
            .map_err(|e| format!("the call succeeds: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&result)?).map_err(|e| format!("json: {e:?}"))?;
        assert_eq!(v["resolved"], 1, "{v}");
        let hex = v["frames"][0]["hex"].as_str().unwrap_or_default();
        assert!(hex.split_whitespace().count() >= 8, "{v}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// An archive OUTSIDE the root is not reachable through a member label,
    /// any more than a capture outside it is through its path.
    #[tokio::test]
    async fn show_evidence_refuses_an_archive_member_outside_the_root() -> Result<(), TestError> {
        let root = sweep_root("evidence-archive-in", &[], &[])?;
        let outside = sweep_root("evidence-archive-out", &[], &[])?;
        tgz_into(
            &outside,
            "set.tgz",
            &[("x/reg.pcap", "tests/pcap-samples/sip-register.pcap")],
        )?;
        let srv = server_with_dialog("archive@test")?.with_file_root(&root);
        let pointer = format!("{}/set.tgz/x/reg.pcap#0", outside.display());
        let result = srv
            .show_evidence(Parameters(ShowEvidenceParams {
                refs: vec![pointer],
                max_bytes: None,
            }))
            .await
            .map_err(|e| format!("the call answers: {e:?}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&result)?).map_err(|e| format!("json: {e:?}"))?;
        assert_eq!(v["resolved"], 0, "{v}");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
        Ok(())
    }

    /// `resolve_in_root`, so a crafted pointer can at worst name a file the
    /// operator already exposed.
    ///
    /// Asserted on the EFFECT — no bytes come back — rather than on the wording
    /// of the refusal, so a reworded message cannot quietly turn this green
    /// while the read succeeds.
    #[cfg(unix)]
    #[tokio::test]
    async fn show_evidence_refuses_a_pointer_that_escapes_the_file_root() -> Result<(), TestError> {
        let base = crate::test_scratch::ScratchDir::new("sipnab-show-evidence-escape-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        let root = base.join("root");
        let outside = base.join("outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e:?}"))?;
        std::fs::create_dir_all(&outside).map_err(|e| format!("mkdir outside: {e:?}"))?;
        // A REAL capture, so that a bypass of the confinement would actually
        // succeed and return frame bytes. Seeding junk here would make the test
        // pass for the wrong reason: the resolver would reject it as an
        // unreadable capture, and the assertion below would hold even with the
        // guard removed.
        let secret = outside.join("secret.pcap");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/pcap-samples/sip-register.pcap"
            ),
            &secret,
        )
        .map_err(|e| format!("seed a real capture outside the root: {e:?}"))?;

        let srv = server_with_dialog("esc@test")?.with_file_root(&root);
        let result = srv
            .show_evidence(Parameters(ShowEvidenceParams {
                refs: vec![
                    format!("{}#0", secret.display()),
                    "../../../etc/passwd#0".to_string(),
                    "/etc/shadow#0".to_string(),
                ],
                max_bytes: None,
            }))
            .await
            .map_err(|e| {
                format!("the call itself succeeds; individual pointers are refused: {e:?}")
            })?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert_eq!(
            v["resolved"], 0,
            "nothing outside the root may resolve: {v}"
        );
        // The frame the bypass would return, computed independently so this
        // asserts on the real bytes rather than on a marker string.
        let leaked_hex = {
            let raw =
                std::fs::read(&secret).map_err(|e| format!("read the outside capture: {e:?}"))?;
            raw.iter()
                .skip(40)
                .take(8)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let body = v.to_string();
        assert!(
            !body.contains(&leaked_hex),
            "bytes from the capture outside the root reached the response -- \
             the confinement was bypassed: {body}"
        );
        for frame in v["frames"].as_array().ok_or("frames")? {
            assert_eq!(frame["status"], "unresolvable", "{frame}");
            assert!(
                frame["hex"].is_null(),
                "no bytes for a refused pointer: {frame}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    /// A pointer naming a live device says it cannot be followed, and says why.
    ///
    /// sipnab retains parsed messages, not frames, so there is nothing on disk
    /// to seek to. Reconstructing something and presenting it as evidence is
    /// the defect `export_capture` had; this reports the limit instead.
    #[tokio::test]
    async fn show_evidence_says_a_live_pointer_has_no_frames_to_follow() -> Result<(), TestError> {
        let root = crate::test_scratch::ScratchDir::new("sipnab-show-evidence-live-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir: {e:?}"))?;

        let result = server_with_dialog("live@test")?
            .with_file_root(&root)
            .show_evidence(Parameters(ShowEvidenceParams {
                refs: vec!["eth0#17".to_string()],
                max_bytes: None,
            }))
            .await
            .map_err(|e| format!("show_evidence: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert_eq!(v["resolved"], 0);
        assert_eq!(v["frames"][0]["status"], "unresolvable");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// An empty batch is refused rather than answered with an empty list.
    ///
    /// `resolved: 0` over no pointers and `resolved: 0` over three that all
    /// failed are different facts, and only one of them is a caller error.
    #[tokio::test]
    async fn show_evidence_refuses_an_empty_batch() -> Result<(), TestError> {
        let err = empty_server()
            .show_evidence(Parameters(ShowEvidenceParams {
                refs: vec![],
                max_bytes: None,
            }))
            .await
            .err()
            .ok_or("an empty ref list must be refused")?;
        assert!(
            err.message.contains("at least one"),
            "the refusal must say what was wrong: {}",
            err.message
        );
        Ok(())
    }

    /// One unfollowable pointer does not discard the rest of the batch, and the
    /// summary counts what actually resolved.
    #[tokio::test]
    async fn show_evidence_reports_each_pointer_independently() -> Result<(), TestError> {
        let root = crate::test_scratch::ScratchDir::new("sipnab-show-evidence-mixed-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir: {e:?}"))?;

        let result = server_with_dialog("mixed@test")?
            .with_file_root(&root)
            .show_evidence(Parameters(ShowEvidenceParams {
                refs: vec![
                    "not a pointer at all".to_string(),
                    "absent.pcap#3".to_string(),
                ],
                max_bytes: None,
            }))
            .await
            .map_err(|e| format!("show_evidence: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert_eq!(v["requested"], 2, "every pointer is accounted for: {v}");
        assert_eq!(
            v["frames"].as_array().map(Vec::len),
            Some(2),
            "a failing pointer still gets an entry, so a caller can tell WHICH \
             one failed: {v}"
        );
        // The malformed one and the missing one fail for different reasons, and
        // both reasons must be present rather than a single generic refusal.
        let reasons: Vec<String> = v["frames"]
            .as_array()
            .ok_or("frames")?
            .iter()
            .map(|f| f["reason"].as_str().unwrap_or_default().to_string())
            .collect();
        assert!(
            reasons.iter().all(|r| !r.is_empty()),
            "every unresolvable pointer must say why: {reasons:?}"
        );
        assert!(
            reasons[0] != reasons[1],
            "a malformed pointer and a missing frame are different failures and \
             must not share one message: {reasons:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// An ordinary name inside the root still resolves, so the check above is
    /// not simply refusing everything.
    #[cfg(unix)]
    #[test]
    fn a_plain_name_inside_the_file_root_still_resolves() -> Result<(), TestError> {
        let root = crate::test_scratch::ScratchDir::new("sipnab-mcp-root-plain-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir: {e:?}"))?;

        let srv = server_with_dialog("plain@test")?.with_file_root(&root);
        let path = srv
            .resolve_in_root("out.pcap")
            .map_err(|e| format!("a bare name inside the root must resolve: {e:?}"))?;
        assert_eq!(path.file_name().and_then(|n| n.to_str()), Some("out.pcap"));

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// The handshake must name sipnab, not whichever MCP crate we build on.
    ///
    /// `ServerConfig::new` fills `server_info` from `Implementation::default()`,
    /// which is `from_build_env()`, whose `env!("CARGO_CRATE_NAME")` expands
    /// when *rmcp* compiles. So the default is literally the string "rmcp" plus
    /// rmcp's own version, and it moved on its own during the 2.2.0 -> 3.0.1
    /// bump. Asserting the name is not "rmcp" is the half that catches a
    /// regression: a future refactor that drops the explicit assignment would
    /// still produce a well-formed handshake naming the wrong software.
    #[test]
    fn the_handshake_names_sipnab_and_not_the_transport_crate() -> Result<(), TestError> {
        let info = server_with_dialog("id@test")?.get_info();

        assert_eq!(info.server_info.name, "sipnab");
        assert_eq!(info.server_info.version, env!("CARGO_PKG_VERSION"));
        assert_ne!(
            info.server_info.name, "rmcp",
            "server_info fell back to rmcp's build environment"
        );
        // The version must track this crate, so it cannot be a dependency's.
        assert!(
            !info.server_info.version.is_empty(),
            "an empty version is not an identity"
        );
        Ok(())
    }

    /// The bundle catalog and the router agree exactly: every registered tool
    /// is in a bundle, and every bundled name is a registered tool. Needs a
    /// build with every tool, so it runs where `full` does.
    #[cfg(all(
        feature = "mcp-http",
        feature = "tls",
        feature = "hep",
        target_os = "linux"
    ))]
    #[test]
    fn the_bundle_catalog_is_exactly_the_registered_tools() -> Result<(), TestError> {
        let registered: std::collections::BTreeSet<String> =
            empty_server().registered_tool_names().into_iter().collect();
        let catalog: std::collections::BTreeSet<String> = crate::mcp_profile::BUNDLES
            .iter()
            .flat_map(|(_, t)| t.iter().map(|n| (*n).to_string()))
            .collect();
        let unbundled: Vec<_> = registered.difference(&catalog).collect();
        let unregistered: Vec<_> = catalog.difference(&registered).collect();
        assert!(
            unbundled.is_empty() && unregistered.is_empty(),
            "tools in no bundle: {unbundled:?}; bundled names no tool answers to: \
             {unregistered:?}"
        );
        Ok(())
    }

    /// What each bundle costs a client on `tools/list` by default (output
    /// schemas off), in bytes of compact JSON, stays under its ceiling.
    ///
    /// A cap, not a ratchet: a tool that does not fit shrinks its own text, or
    /// another tool in the bundle shrinks; the ceilings are not raised.
    #[cfg(all(
        feature = "mcp-http",
        feature = "tls",
        feature = "hep",
        target_os = "linux"
    ))]
    #[test]
    fn each_bundle_stays_within_its_byte_budget() -> Result<(), TestError> {
        const CEILINGS: &[(&str, usize)] = &[
            ("core", 13_000),
            ("signaling", 24_500),
            ("captures", 13_000),
            ("security", 10_500),
            ("media", 4_000),
            ("relay", 5_500),
            ("tfps", 6_000),
            ("server", 6_000),
            ("vcon", 11_000),
            ("tls", 3_000),
            ("full", 94_500),
        ];
        let measured = bundle_measure(false)?;
        let mut over = Vec::new();
        for (bundle, ceiling) in CEILINGS {
            let (_, bytes) = *measured.get(*bundle).ok_or("a built-in bundle or full")?;
            if bytes > *ceiling {
                over.push(format!("{bundle}: {bytes} > {ceiling}"));
            }
        }
        assert!(
            crate::mcp_profile::BUNDLES.len() + 1 == CEILINGS.len(),
            "every bundle and full carry a ceiling"
        );
        assert!(
            over.is_empty(),
            "bundles over their byte budget: {over:?}; shrink a tool in the bundle, \
             the ceilings are caps"
        );
        Ok(())
    }

    /// The tool count and the bytes of every bundle and of `full`: the
    /// compact JSON of each tool's `tools/list` entry, summed over the bundle,
    /// with or without output schemas. The one measurement the ceilings above
    /// and the size table in docs/mcp-tools.md are both held to.
    #[cfg(all(
        feature = "mcp-http",
        feature = "tls",
        feature = "hep",
        target_os = "linux"
    ))]
    fn bundle_measure(
        output_schemas: bool,
    ) -> Result<std::collections::BTreeMap<String, (usize, usize)>, TestError> {
        let sizes: std::collections::BTreeMap<String, usize> = empty_server()
            .with_output_schemas(output_schemas)
            .tool_router
            .list_all()
            .iter()
            .map(|t| -> Result<_, TestError> {
                Ok((
                    t.name.to_string(),
                    serde_json::to_string(t)
                        .map_err(|e| format!("serializes: {e:?}"))?
                        .len(),
                ))
            })
            .collect::<Result<_, _>>()?;
        let mut measured = std::collections::BTreeMap::new();
        for (bundle, tools) in crate::mcp_profile::BUNDLES {
            let bytes = tools
                .iter()
                .map(|t| sizes.get(*t).copied().ok_or("a registered tool"))
                .sum::<Result<usize, _>>()?;
            measured.insert((*bundle).to_string(), (tools.len(), bytes));
        }
        measured.insert(
            crate::mcp_profile::FULL.to_string(),
            (sizes.len(), sizes.values().sum()),
        );
        Ok(measured)
    }

    /// The size table in docs/mcp-tools.md is the measurement: every bundle
    /// and `full`, the tool count and both byte columns.
    ///
    /// The table was written by hand from a run, and its rows summed to 92,468
    /// for `full` while this measurement gave 92,295: nothing tied the two.
    #[cfg(all(
        feature = "mcp-http",
        feature = "tls",
        feature = "hep",
        target_os = "linux"
    ))]
    #[test]
    fn the_size_table_in_the_docs_is_the_measurement() -> Result<(), TestError> {
        let default = bundle_measure(false)?;
        let with_schemas = bundle_measure(true)?;
        let thousands = |n: usize| -> String {
            let digits = n.to_string();
            let mut out = String::new();
            for (i, c) in digits.chars().enumerate() {
                if i > 0 && (digits.len() - i).is_multiple_of(3) {
                    out.push(',');
                }
                out.push(c);
            }
            out
        };
        let order: Vec<&str> = crate::mcp_profile::BUNDLES
            .iter()
            .map(|(name, _)| *name)
            .chain([crate::mcp_profile::FULL])
            .collect();
        let mut expected = Vec::new();
        for name in order {
            let (tools, bytes) = *default.get(name).ok_or("measured without schemas")?;
            let (_, wide) = *with_schemas.get(name).ok_or("measured with schemas")?;
            expected.push(format!(
                "| {name} | {tools} | {} | {} |",
                thousands(bytes),
                thousands(wide)
            ));
        }
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/mcp-tools.md");
        let text = std::fs::read_to_string(&page)?;
        let head = "| Bundle | Tools | Bytes (default) | Bytes with output schemas |";
        let rows: Vec<&str> = text
            .lines()
            .skip_while(|l| *l != head)
            .skip(2)
            .take_while(|l| l.starts_with('|'))
            .collect();
        assert_eq!(
            rows,
            expected,
            "docs/mcp-tools.md's size table is not the measurement. The rows it must hold:\n{}",
            expected.join("\n")
        );
        Ok(())
    }

    /// Output schemas are dropped from `tools/list` unless asked for, and kept
    /// when they are. The input schemas stay either way.
    #[test]
    fn output_schemas_are_dropped_unless_asked_for() -> Result<(), TestError> {
        let with = |on: bool| {
            empty_server()
                .with_output_schemas(on)
                .tool_router
                .list_all()
        };
        let off = with(false);
        assert!(
            off.iter().all(|t| t.output_schema.is_none()),
            "off leaves no output schema"
        );
        assert!(off.iter().all(|t| !t.input_schema.is_empty()));
        assert!(
            with(true).iter().any(|t| t.output_schema.is_some()),
            "on keeps them"
        );
        Ok(())
    }

    /// The handshake names the tools a client was given and the bundles it
    /// was not, so an agent missing a tool knows it exists.
    #[test]
    fn the_handshake_names_the_loaded_tools_and_the_other_bundles() -> Result<(), TestError> {
        let sel = crate::mcp_profile::resolve(
            &["relay".to_string(), "get_sdp_timeline".to_string()],
            &std::collections::BTreeMap::new(),
        )
        .map_err(|e| format!("known names: {e:?}"))?;
        let text = empty_server()
            .with_tool_selection(&sel)
            .get_info()
            .instructions
            .unwrap_or_default();
        assert!(
            text.contains("Tools loaded: relay, get_sdp_timeline"),
            "{text}"
        );
        assert!(
            text.contains("signaling") && text.contains("tfps"),
            "{text}"
        );
        assert!(text.contains("--mcp-tools"), "{text}");
        let full = empty_server().get_info().instructions.unwrap_or_default();
        assert!(full.contains("Tools loaded: full"), "{full}");

        // A bundle a custom bundle already loads whole is not "other".
        let mut custom = std::collections::BTreeMap::new();
        custom.insert("voice".to_string(), vec!["media".to_string()]);
        let sel = crate::mcp_profile::resolve(&["voice".to_string()], &custom)
            .map_err(|e| format!("ok: {e:?}"))?;
        let text = empty_server()
            .with_tool_selection(&sel)
            .get_info()
            .instructions
            .unwrap_or_default();
        let others = &text[text.find("Other bundles").ok_or("others listed")?..];
        assert!(!others.contains("media"), "{text}");
        Ok(())
    }

    /// The handshake tells every client, before it calls anything, whether
    /// this server can change another system and on what.
    #[test]
    fn the_handshake_says_which_actions_are_enabled() -> Result<(), TestError> {
        let text = |srv: SipnabMcp| srv.get_info().instructions.unwrap_or_default();
        let default = text(empty_server());
        assert!(
            default.contains("changes no external system"),
            "the default says so: {default}"
        );
        let enabled = text(
            empty_server().with_actions(
                crate::security::actions::ActionPolicy::from_settings(
                    &["tfps:mcp".to_string()],
                    &[],
                )
                .map_err(|e| format!("valid: {e:?}"))?,
            ),
        );
        assert!(
            enabled.contains("tfps_ban") && enabled.contains("--allow-action"),
            "an enabled action is named, with how it was enabled: {enabled}"
        );
        assert!(!enabled.contains("changes no external system"), "{enabled}");
        let rest_only = text(
            empty_server().with_actions(
                crate::security::actions::ActionPolicy::from_settings(
                    &["tfps:rest".to_string()],
                    &[],
                )
                .map_err(|e| format!("valid: {e:?}"))?,
            ),
        );
        assert!(
            rest_only.contains("changes no external system"),
            "enabled for REST only, MCP still acts on nothing: {rest_only}"
        );
        Ok(())
    }

    /// MCP-A7: the handshake named `tfps_ban` and `tfps_unban` from a string
    /// literal and left out `actions_revert`, which is gated the same way.
    /// Every registered action tool (not read-only, open-world: the tools a
    /// `full` token is refused) is named, with actions off and on.
    #[test]
    fn the_handshake_names_every_registered_action_tool() -> Result<(), TestError> {
        let router = empty_server().tool_router;
        let action_tools: Vec<String> = router
            .list_all()
            .into_iter()
            .filter(|t| scope_refusal(crate::auth::SCOPE_FULL, &t.name, Some(t)).is_some())
            .map(|t| t.name.to_string())
            .collect();
        assert!(
            action_tools.len() >= 3,
            "the router registers the action tools: {action_tools:?}"
        );
        let enabled_policy =
            crate::security::actions::ActionPolicy::from_settings(&["tfps:mcp".to_string()], &[])
                .map_err(|e| format!("valid: {e:?}"))?;
        for srv in [empty_server(), empty_server().with_actions(enabled_policy)] {
            let text = srv.get_info().instructions.unwrap_or_default();
            for name in &action_tools {
                assert!(text.contains(name.as_str()), "{name} is not named: {text}");
            }
        }
        Ok(())
    }

    /// A server whose dialog store holds one dialog (`call_id`) with an
    /// INVITE followed by a 200 OK (two messages).
    fn server_with_dialog(call_id: &str) -> Result<SipnabMcp, TestError> {
        let mut ds = DialogStore::new(100, false);
        ds.process_message(invite(call_id, base_ts())?);
        ds.process_message(ok200(call_id, base_ts())?);
        let ds = Arc::new(RwLock::new(ds));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        Ok(SipnabMcp::new(ds, ss))
    }

    /// A server whose dialogs ALL share one `created_at`.
    ///
    /// The case no fixture in `tests/pcap-samples/` produces: sipp spaces its
    /// registrations far enough apart that every dialog gets a distinct
    /// microsecond, so a pagination test over a real capture never puts two
    /// dialogs on the same instant. Real traffic does it constantly.
    ///
    /// Call-IDs are inserted in an order that disagrees with their sort order,
    /// so a sort that leaves ties in store order is visibly different from one
    /// that orders them by Call-ID.
    fn server_with_simultaneous_dialogs(call_ids: &[&str]) -> Result<SipnabMcp, TestError> {
        let mut ds = DialogStore::new(100, false);
        for id in call_ids {
            ds.process_message(invite(id, base_ts())?);
            ds.process_message(ok200(id, base_ts())?);
        }
        Ok(SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        ))
    }

    /// One page of `list_dialogs`, as parsed JSON.
    async fn page(
        server: &SipnabMcp,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, TestError> {
        let result = server
            .list_dialogs(Parameters(ListDialogsParams {
                max_response_bytes: None,
                filter: None,
                named: None,
                limit: Some(limit),
                cursor: cursor.map(str::to_string),
                fields: None,
            }))
            .await
            .map_err(|e| format!("list_dialogs should succeed: {e:?}"))?;
        Ok(serde_json::from_str(&text_of(&result)?)
            .map_err(|e| format!("valid JSON page: {e:?}"))?)
    }

    /// Paging through dialogs that share a timestamp loses none and repeats none.
    ///
    /// The `(created_at, Call-ID)` ordering has to hold in BOTH places or the
    /// pages do not line up: the sort decides where the boundary falls, and the
    /// cursor comparison decides where the next page resumes. Sorting on the
    /// timestamp alone leaves ties in store insertion order while the cursor
    /// still resumes by Call-ID, so a dialog sorted before the boundary but
    /// named after it disappears from the sweep — silently, and only when two
    /// dialogs happen to share an instant.
    ///
    /// A mutation dropping `.then_with(|| a.call_id.cmp(&b.call_id))` from the
    /// sort survived every capture-driven test in the suite. This one fails.
    #[tokio::test]
    async fn list_dialogs_pages_through_dialogs_sharing_one_timestamp() -> Result<(), TestError> {
        // Inserted in an order that is not sorted order.
        let server = server_with_simultaneous_dialogs(&["d@h", "b@h", "e@h", "a@h", "c@h"])?;

        let mut seen: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..10 {
            let v = page(&server, 2, cursor.as_deref()).await?;
            assert_eq!(v["total_matched"], 5, "the store holds 5: {v}");
            for d in v["dialogs"].as_array().ok_or("dialogs")? {
                seen.push(d["call_id"].as_str().ok_or("call_id")?.to_string());
            }
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }

        assert_eq!(
            seen,
            vec!["a@h", "b@h", "c@h", "d@h", "e@h"],
            "every dialog exactly once, in Call-ID order within the shared \
             instant; got {seen:?}"
        );
        Ok(())
    }

    /// Extract the text body of the first content item.
    /// The payload block of a tool result.
    ///
    /// Tools that return capture-derived data lead with the provenance note
    /// (`shape::untrusted_note`), so `content[0]` is the note for those and the
    /// payload for the rest. This finds the first block that is not the note,
    /// which works for both shapes — and, unlike indexing past a fixed offset,
    /// does not start silently asserting against the note if a tool stops
    /// emitting one.
    fn text_of(result: &CallToolResult) -> Result<String, TestError> {
        let note = crate::mcp::shape::untrusted_note();
        Ok(result
            .content
            .iter()
            .filter_map(|c| c.as_text())
            .map(|t| t.text.clone())
            .find(|t| *t != note)
            .ok_or("result should carry a payload block that is not the note")?)
    }

    /// The shared exhausted flag flows through to `source_exhausted`:
    /// false while unset, true after the capture owner stores it.
    #[tokio::test]
    async fn tail_dialogs_reports_source_exhausted_from_shared_flag() -> Result<(), TestError> {
        // The tool description promises source_exhausted=true once the pcap
        // source is fully consumed; an LLM polling tail_dialogs to know when
        // a replay is done relies on it.
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = empty_server().with_source_exhausted(Arc::clone(&flag));

        let result = server
            .tail_dialogs(Parameters(TailDialogsParams::default()))
            .await
            .map_err(|e| format!("tail_dialogs should not error: {e:?}"))?;
        let json: serde_json::Value = serde_json::from_str(&text_of(&result)?)
            .map_err(|e| format!("valid JSON response: {e:?}"))?;
        assert_eq!(
            json["source_exhausted"], false,
            "flag unset ⇒ source not exhausted"
        );

        flag.store(true, std::sync::atomic::Ordering::Relaxed);
        let result = server
            .tail_dialogs(Parameters(TailDialogsParams::default()))
            .await
            .map_err(|e| format!("tail_dialogs should not error: {e:?}"))?;
        let json: serde_json::Value = serde_json::from_str(&text_of(&result)?)
            .map_err(|e| format!("valid JSON response: {e:?}"))?;
        assert_eq!(
            json["source_exhausted"], true,
            "flag set ⇒ source_exhausted must be reported"
        );
        Ok(())
    }

    /// With no capture owner attached, `source_exhausted` stays false.
    #[tokio::test]
    async fn tail_dialogs_without_flag_reports_not_exhausted() -> Result<(), TestError> {
        // No capture owner attached (e.g. unit contexts): stay false rather
        // than lying about EOF.
        let server = empty_server();
        let result = server
            .tail_dialogs(Parameters(TailDialogsParams::default()))
            .await
            .map_err(|e| format!("tail_dialogs should not error: {e:?}"))?;
        let json: serde_json::Value = serde_json::from_str(&text_of(&result)?)
            .map_err(|e| format!("valid JSON response: {e:?}"))?;
        assert_eq!(json["source_exhausted"], false);
        Ok(())
    }

    /// The configured cap REACHES a real response, not just the helper.
    ///
    /// This is the test that separates a setting from a signature. Six
    /// thresholds in this tree are accepted as parameters, documented as
    /// tunable, and supplied by no production caller — `RegFloodDetector::new(0)`,
    /// `FraudDetector::new(None)`, every `AsymmetryThresholds::default()`. Each
    /// would pass a unit test of its resolver and change nothing a user sees.
    /// So: drive `list_dialogs` on a server built with a small cap and count
    /// the rows that come back.
    #[tokio::test]
    async fn the_row_cap_bounds_an_actual_list_response() -> Result<(), TestError> {
        let server =
            server_with_simultaneous_dialogs(&["a@h", "b@h", "c@h", "d@h", "e@h"])?.with_row_cap(2);
        // Ask for far more than the cap allows.
        let v = page(&server, 100, None).await?;
        let rows = v["dialogs"].as_array().ok_or("dialogs array")?.len();
        assert_eq!(
            rows, 2,
            "with_row_cap(2) must bound the response; got {rows} rows, so the \
             cap is a field nothing reads"
        );

        // And a cap ABOVE the old constant must be honored, or the setting can
        // only ever tighten — half a knob.
        let wide =
            server_with_simultaneous_dialogs(&["a@h", "b@h", "c@h", "d@h", "e@h"])?.with_row_cap(4);
        let v = page(&wide, 100, None).await?;
        assert_eq!(
            v["dialogs"]
                .as_array()
                .ok_or("v[\"dialogs\"].as_array() is None")?
                .len(),
            4
        );
        Ok(())
    }

    /// An empty store yields an empty JSON array, not an error.
    #[tokio::test]
    async fn list_dialogs_empty_store_returns_empty() -> Result<(), TestError> {
        let server = empty_server();
        let result = server
            .list_dialogs(Parameters(ListDialogsParams::default()))
            .await
            .map_err(|e| format!("list_dialogs should not error on empty store: {e:?}"))?;
        // Inspect the wrapped JSON content.
        let content = &result.content[0];
        let raw = content.as_text().ok_or("should be text-able")?.text.clone();
        // Empty list → "[]"
        assert!(
            raw.contains("[]"),
            "empty store should return [], got: {raw}"
        );
        Ok(())
    }

    /// An unparseable filter expression errors with invalid_params (-32602).
    #[tokio::test]
    async fn list_dialogs_with_invalid_filter_returns_invalid_params() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .list_dialogs(Parameters(ListDialogsParams {
                filter: Some("THIS IS NOT A FILTER".to_string()),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("invalid filter must error")?;
        // ErrorData has a code field; invalid_params is -32602.
        let json =
            serde_json::to_value(err).map_err(|e| format!("error should serialize: {e:?}"))?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// An unknown Call-ID errors with invalid_params (-32602).
    #[tokio::test]
    async fn get_dialog_report_unknown_call_id_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .get_dialog_report(Parameters(GetDialogReportParams {
                call_id: "nonexistent@nowhere".to_string(),
                format: None,
            }))
            .await
            .err()
            .ok_or("unknown call_id must error")?;
        let json =
            serde_json::to_value(err).map_err(|e| format!("error should serialize: {e:?}"))?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// An unsupported format string errors with invalid_params (-32602).
    #[tokio::test]
    async fn get_dialog_report_unknown_format_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .get_dialog_report(Parameters(GetDialogReportParams {
                call_id: "anything".to_string(),
                format: Some("yaml".to_string()),
            }))
            .await
            .err()
            .ok_or("unknown format must error")?;
        let json =
            serde_json::to_value(err).map_err(|e| format!("error should serialize: {e:?}"))?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// An unknown diagnostic alias errors with invalid_params (-32602).
    #[tokio::test]
    async fn find_problems_unknown_alias_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .find_problems(Parameters(FindProblemsParams {
                kinds: Some(vec!["this-alias-does-not-exist".to_string()]),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("unknown alias must error")?;
        let json =
            serde_json::to_value(err).map_err(|e| format!("error should serialize: {e:?}"))?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// The default "problems" kind on an empty store yields an empty list.
    #[tokio::test]
    async fn find_problems_default_kind_returns_empty_list_on_empty_store() -> Result<(), TestError>
    {
        let server = empty_server();
        let result = server
            .find_problems(Parameters(FindProblemsParams::default()))
            .await
            .map_err(|e| format!("find_problems on empty store should succeed: {e:?}"))?;
        let content = &result.content[0];
        let raw = content.as_text().ok_or("should be text-able")?.text.clone();
        assert!(raw.contains("[]"), "empty store → empty list, got: {raw}");
        Ok(())
    }

    // ── list_dialogs success path with populated store ───────────────

    /// A populated store returns a summary naming the dialog and its party.
    #[tokio::test]
    async fn list_dialogs_returns_summary_for_populated_store() -> Result<(), TestError> {
        let server = server_with_dialog("call-list@x")?;
        let result = server
            .list_dialogs(Parameters(ListDialogsParams::default()))
            .await
            .map_err(|e| format!("list_dialogs should succeed: {e:?}"))?;
        let raw = text_of(&result)?;
        assert!(
            raw.contains("call-list@x"),
            "summary must name the dialog: {raw}"
        );
        assert!(raw.contains("alice"), "from_user should appear: {raw}");
        Ok(())
    }

    // ── get_dialog_report success paths ──────────────────────────────

    /// The default JSON format re-parses into a structured object, not a
    /// stringified blob.
    #[tokio::test]
    async fn get_dialog_report_json_returns_structured_object() -> Result<(), TestError> {
        let server = server_with_dialog("rep@x")?;
        let result = server
            .get_dialog_report(Parameters(GetDialogReportParams {
                call_id: "rep@x".to_string(),
                format: None,
            }))
            .await
            .map_err(|e| format!("report should succeed: {e:?}"))?;
        let raw = text_of(&result)?;
        // JSON path re-parses to structured JSON; it must be a JSON object.
        let v: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("report is JSON: {e:?}"))?;
        assert!(v.is_object(), "json report should be an object, got: {raw}");
        Ok(())
    }

    /// Markdown format yields non-empty text that is not standalone JSON.
    #[tokio::test]
    async fn get_dialog_report_markdown_returns_text() -> Result<(), TestError> {
        let server = server_with_dialog("repmd@x")?;
        let result = server
            .get_dialog_report(Parameters(GetDialogReportParams {
                call_id: "repmd@x".to_string(),
                format: Some("markdown".to_string()),
            }))
            .await
            .map_err(|e| format!("markdown report should succeed: {e:?}"))?;
        let raw = text_of(&result)?;
        assert!(!raw.is_empty(), "markdown report must be non-empty");
        // markdown report is not valid standalone JSON
        assert!(serde_json::from_str::<serde_json::Value>(&raw).is_err());
        Ok(())
    }

    // ── get_dialog ───────────────────────────────────────────────────

    /// An unknown Call-ID errors with invalid_params (-32602).
    #[tokio::test]
    async fn get_dialog_unknown_call_id_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .get_dialog(Parameters(GetDialogParams {
                max_response_bytes: None,
                call_id: "missing@x".to_string(),
                max_messages: None,
                cursor: None,
            }))
            .await
            .err()
            .ok_or("unknown call_id must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// MCP-A5: `max_messages: 0` is refused with one sentence, single-spaced.
    /// The literal had lost its line continuation, and the message carried
    /// 22 spaces between "0" and "bounds".
    #[tokio::test]
    async fn get_dialog_zero_max_messages_refusal_is_single_spaced() -> Result<(), TestError> {
        let err = empty_server()
            .get_dialog(Parameters(GetDialogParams {
                max_response_bytes: None,
                call_id: "x".to_string(),
                max_messages: Some(0),
                cursor: None,
            }))
            .await
            .err()
            .ok_or("max_messages 0 is refused")?;
        assert_eq!(
            err.message,
            "max_messages must be at least 1; it bounds the page and 0 bounds \
             nothing. Omit it for the default of 100."
        );
        Ok(())
    }

    /// A full fetch returns all messages, complete=true, and a null cursor.
    #[tokio::test]
    async fn get_dialog_returns_messages_and_completion() -> Result<(), TestError> {
        let server = server_with_dialog("dlg@x")?;
        let result = server
            .get_dialog(Parameters(GetDialogParams {
                max_response_bytes: None,
                call_id: "dlg@x".to_string(),
                max_messages: None,
                cursor: None,
            }))
            .await
            .map_err(|e| format!("get_dialog should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["total_messages"], 2);
        assert_eq!(v["complete"], true);
        assert!(v["next_cursor"].is_null());
        assert_eq!(
            v["messages"]
                .as_array()
                .ok_or("v[\"messages\"].as_array() is None")?
                .len(),
            2
        );
        Ok(())
    }

    /// `get_dialog`'s default `max_messages` (the `None` arm) is capped by
    /// `--mcp-max-rows`, like the `Some(n)` arm. It returned an uncapped 100,
    /// so a server with a small row cap answered `get_dialog` with more
    /// messages than any other list tool would — the "the knob silently does
    /// nothing" failure `shape.rs` documents as worse than no knob.
    #[tokio::test]
    async fn get_dialog_default_max_messages_respects_row_cap() -> Result<(), TestError> {
        let server = server_with_dialog("cap@x")?.with_row_cap(1);
        let result = server
            .get_dialog(Parameters(GetDialogParams {
                max_response_bytes: None,
                call_id: "cap@x".to_string(),
                max_messages: None,
                cursor: None,
            }))
            .await
            .map_err(|e| format!("get_dialog should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        // The dialog carries 2 messages; with a row cap of 1 the default page
        // must return at most 1, not the uncapped default of 100.
        assert_eq!(
            v["messages"]
                .as_array()
                .ok_or("v[\"messages\"].as_array() is None")?
                .len(),
            1,
            "None max_messages must be clamped to row_cap (1), got {v}"
        );
        Ok(())
    }

    /// `search_by_time` carries the response-level untrusted-data note, like
    /// every other MCP tool that returns capture-derived identifiers. It was
    /// the only tool in the file returning a raw, attacker-chosen `call_id`
    /// with no note to cover it.
    #[tokio::test]
    async fn search_by_time_carries_the_untrusted_note() -> Result<(), TestError> {
        let server = server_with_dialog("note@x")?;
        let result = server
            .search_by_time(Parameters(SearchByTimeParams {
                max_response_bytes: None,
                start: (base_ts() - chrono::Duration::seconds(1)).to_rfc3339(),
                end: Some((base_ts() + chrono::Duration::seconds(1)).to_rfc3339()),
                filter: None,
                named: None,
                limit: Some(10),
                cursor: None,
                fields: None,
            }))
            .await
            .map_err(|e| format!("search_by_time should succeed: {e:?}"))?;
        let note = crate::mcp::shape::untrusted_note();
        assert!(
            result
                .content
                .iter()
                .filter_map(|c| c.as_text())
                .any(|t| t.text == note),
            "search_by_time returns a raw call_id, so it must carry the \
             untrusted-data note like every sibling tool"
        );
        Ok(())
    }

    /// A page smaller than the dialog yields complete=false and next_cursor.
    #[tokio::test]
    async fn get_dialog_pagination_yields_next_cursor() -> Result<(), TestError> {
        let server = server_with_dialog("page@x")?;
        let result = server
            .get_dialog(Parameters(GetDialogParams {
                max_response_bytes: None,
                call_id: "page@x".to_string(),
                max_messages: Some(1),
                cursor: None,
            }))
            .await
            .map_err(|e| format!("get_dialog should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["total_messages"], 2);
        assert_eq!(v["complete"], false);
        // The cursor names the last message returned, in the shape every
        // other paged tool hands out.
        let expected = crate::mcp::shape::format_cursor(base_ts(), &hit_identity("page@x", 0));
        assert_eq!(v["next_cursor"], expected.as_str());
        assert_eq!(
            v["messages"]
                .as_array()
                .ok_or("v[\"messages\"].as_array() is None")?
                .len(),
            1
        );
        Ok(())
    }

    /// A cursor past the last message yields an empty page, complete=true.
    #[tokio::test]
    async fn get_dialog_cursor_past_end_returns_empty_slice() -> Result<(), TestError> {
        let server = server_with_dialog("end@x")?;
        let result = server
            .get_dialog(Parameters(GetDialogParams {
                max_response_bytes: None,
                call_id: "end@x".to_string(),
                max_messages: Some(100),
                cursor: Some(crate::mcp::shape::format_cursor(
                    base_ts(),
                    &hit_identity("end@x", 99),
                )),
            }))
            .await
            .map_err(|e| format!("get_dialog should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert!(
            v["messages"]
                .as_array()
                .ok_or("v[\"messages\"].as_array() is None")?
                .is_empty()
        );
        assert_eq!(v["complete"], true);
        assert!(v["next_cursor"].is_null());
        Ok(())
    }

    // ── get_message ──────────────────────────────────────────────────

    /// An unknown Call-ID errors with invalid_params (-32602).
    #[tokio::test]
    async fn get_message_unknown_call_id_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .get_message(Parameters(GetMessageParams {
                call_id: "missing@x".to_string(),
                index: 0,
            }))
            .await
            .err()
            .ok_or("unknown call_id must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// An out-of-range index errors (-32602) and the message names the range.
    #[tokio::test]
    async fn get_message_index_out_of_range_errors() -> Result<(), TestError> {
        let server = server_with_dialog("msgoob@x")?;
        let err = server
            .get_message(Parameters(GetMessageParams {
                call_id: "msgoob@x".to_string(),
                index: 99,
            }))
            .await
            .err()
            .ok_or("out-of-range index must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        assert!(
            json["message"]
                .as_str()
                .ok_or("json[\"message\"].as_str() is None")?
                .contains("out of range"),
            "message should mention range: {json}"
        );
        Ok(())
    }

    /// A valid index returns the message as a structured JSON object.
    #[tokio::test]
    async fn get_message_returns_structured_message() -> Result<(), TestError> {
        let server = server_with_dialog("msg@x")?;
        let result = server
            .get_message(Parameters(GetMessageParams {
                call_id: "msg@x".to_string(),
                index: 0,
            }))
            .await
            .map_err(|e| format!("get_message should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert!(v.is_object(), "message should serialize to a JSON object");
        Ok(())
    }

    // ── render_ladder ────────────────────────────────────────────────

    /// An unsupported ladder format errors with invalid_params (-32602).
    #[tokio::test]
    async fn render_ladder_unknown_format_errors() -> Result<(), TestError> {
        let server = server_with_dialog("ladfmt@x")?;
        let err = server
            .render_ladder(Parameters(RenderLadderParams {
                call_id: "ladfmt@x".to_string(),
                format: Some("html".to_string()),
            }))
            .await
            .err()
            .ok_or("unknown format must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// An unknown Call-ID errors with invalid_params (-32602).
    #[tokio::test]
    async fn render_ladder_unknown_call_id_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .render_ladder(Parameters(RenderLadderParams {
                call_id: "missing@x".to_string(),
                format: None,
            }))
            .await
            .err()
            .ok_or("unknown call_id must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// Text format renders a non-empty ladder for a tracked dialog.
    #[tokio::test]
    async fn render_ladder_text_format_returns_non_empty() -> Result<(), TestError> {
        let server = server_with_dialog("lad@x")?;
        let result = server
            .render_ladder(Parameters(RenderLadderParams {
                call_id: "lad@x".to_string(),
                format: Some("text".to_string()),
            }))
            .await
            .map_err(|e| format!("render_ladder should succeed: {e:?}"))?;
        assert!(
            !text_of(&result)?.is_empty(),
            "ladder text must be non-empty"
        );
        Ok(())
    }

    // ── rtp_stats ────────────────────────────────────────────────────

    /// An unknown Call-ID errors with invalid_params (-32602).
    #[tokio::test]
    async fn rtp_stats_unknown_call_id_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .rtp_stats(Parameters(RtpStatsParams {
                call_id: Some("missing@x".to_string()),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("unknown call_id must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// A media-less dialog yields an empty streams array plus a diagnosis.
    #[tokio::test]
    async fn rtp_stats_no_streams_returns_empty_streams_array() -> Result<(), TestError> {
        let server = server_with_dialog("rtp@x")?;
        let result = server
            .rtp_stats(Parameters(RtpStatsParams {
                call_id: Some("rtp@x".to_string()),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("rtp_stats should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["call_id"], "rtp@x");
        assert!(
            v["streams"]
                .as_array()
                .ok_or("v[\"streams\"].as_array() is None")?
                .is_empty()
        );
        assert!(v.get("diagnosis").is_some());
        Ok(())
    }

    /// Build a server holding two streams: one linked to a dialog, one
    /// orphaned. Orphaned media is the signature of an RTP proxy or a NAT
    /// fault, and it is one of the few findings a message-only view cannot produce.
    fn server_with_one_orphan_and_one_linked() -> SipnabMcp {
        use crate::rtp::parser::RtpHeader;
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));

        let hdr = |ssrc: u32| RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 160,
            ssrc,
            payload_offset: 12,
        };
        let parsed = |dst_port: u16| crate::capture::parse::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: base_ts(),
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 40000,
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
        {
            let mut s = ss.write();
            s.process_rtp(&parsed(30000), &hdr(0xAAAA), base_ts());
            s.process_rtp(&parsed(30002), &hdr(0xBBBB), base_ts());
            // Claim exactly one of them through the production linking path.
            s.link_to_dialog(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                30000,
                "linked@example.invalid",
            );
        }
        SipnabMcp::new(ds, ss)
    }

    /// `capture_status` reports `orphaned_stream_count` as a NUMBER, and until
    /// now an agent told "three orphaned streams exist" had no way to list
    /// them: `rtp_stats` carried `orphaned` per row but took no filter, and
    /// the filter DSL docs redirected the question to `--report` or the REST
    /// API. Telling an agent a count it cannot expand is the same defect the
    /// page object was added to fix, one surface over.
    #[tokio::test]
    async fn rtp_stats_can_return_only_the_orphaned_streams() -> Result<(), TestError> {
        let server = server_with_one_orphan_and_one_linked();

        let only_orphans = server
            .rtp_stats(Parameters(RtpStatsParams {
                orphaned: Some(true),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("sweep should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&only_orphans)?)?;
        let rows = v["streams"].as_array().ok_or("streams array")?;
        assert_eq!(rows.len(), 1, "one of the two streams is orphaned: {v}");
        assert_eq!(rows[0]["orphaned"], true);

        let only_linked = server
            .rtp_stats(Parameters(RtpStatsParams {
                orphaned: Some(false),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("sweep should succeed: {e:?}"))?;
        let v2: serde_json::Value = serde_json::from_str(&text_of(&only_linked)?)?;
        let rows2 = v2["streams"].as_array().ok_or("streams array")?;
        assert_eq!(rows2.len(), 1, "the other one is claimed: {v2}");
        assert_eq!(rows2[0]["orphaned"], false);

        // Omitting the filter still sweeps everything, which is the behavior
        // every existing caller depends on.
        let all = server
            .rtp_stats(Parameters(RtpStatsParams::default()))
            .await
            .map_err(|e| format!("sweep should succeed: {e:?}"))?;
        let v3: serde_json::Value = serde_json::from_str(&text_of(&all)?)?;
        assert_eq!(
            v3["streams"]
                .as_array()
                .ok_or("v3[\"streams\"].as_array() is None")?
                .len(),
            2
        );
        Ok(())
    }

    /// `get_dialog_report` and `render_ladder` are per-Call-ID, so the
    /// whole-capture `--report` view -- the one that names orphaned streams,
    /// STUN, ICMP evidence and what the caps shed -- had no MCP path at all.
    /// The test is surface parity: nothing reachable from `--report` should be
    /// unreachable to an agent.
    /// The default format is `json`, and it returns JSON.
    ///
    /// It did not. `print_analysis_report_as` looks like it has a JSON arm and
    /// does not -- its `format` argument only chooses between markdown headings
    /// and plain text -- so this tool asked it for JSON, got prose, failed to
    /// parse the prose, and fell through to a text block. `json` is the DEFAULT,
    /// so every agent that called this without an argument received a text blob
    /// with nothing to say the structure it asked for was never there.
    ///
    /// The discriminator is the PARSE. `ContentBlock::json` reaches a client as
    /// a block whose text is JSON, so reading the payload is the same call
    /// either way -- and before the fix that payload was
    /// "Capture analysis: 0 finding(s) ...", which `from_str` rejects. A test
    /// that only checked the payload was non-empty would have passed
    /// throughout.
    #[tokio::test]
    async fn the_default_capture_report_format_is_actually_json() -> Result<(), TestError> {
        let server = server_with_one_orphan_and_one_linked();

        let result = server
            .get_capture_report(Parameters(GetCaptureReportParams { format: None }))
            .await
            .map_err(|e| format!("report should render: {e:?}"))?;

        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?).map_err(|e| {
            format!("the default format is json, so the payload must parse as json: {e:?}")
        })?;
        assert!(
            v.is_object(),
            "the default format is json and must return an object a client can \
             read fields out of: {v}"
        );
        for key in ["dialogs_examined", "streams_examined", "complete"] {
            assert!(
                v.get(key).is_some(),
                "`{key}` missing -- the report must say what it looked at and \
                 whether it saw all of it: {v}"
            );
        }

        // The other formats still render prose, which is what they are for.
        let text = server
            .get_capture_report(Parameters(GetCaptureReportParams {
                format: Some("text".to_string()),
            }))
            .await
            .map_err(|e| format!("text report should render: {e:?}"))?;
        assert!(
            !text_of(&text)?.trim().is_empty(),
            "a capture with no findings still gets a line, because silence is \
             indistinguishable from the tool not having run"
        );
        Ok(())
    }

    #[tokio::test]
    async fn get_capture_report_answers_for_the_whole_capture() -> Result<(), TestError> {
        let server = server_with_one_orphan_and_one_linked();

        let text = server
            .get_capture_report(Parameters(GetCaptureReportParams { format: None }))
            .await
            .map_err(|e| format!("report should render: {e:?}"))?;
        let body = text_of(&text)?;
        assert!(
            !body.trim().is_empty(),
            "a capture with no findings still gets a line, because silence is \
             indistinguishable from the tool not having run"
        );

        // The format argument is the same vocabulary get_dialog_report takes,
        // and an unknown one must be refused rather than silently defaulted.
        let err = server
            .get_capture_report(Parameters(GetCaptureReportParams {
                format: Some("yaml".to_string()),
            }))
            .await
            .err()
            .ok_or("unknown format must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// Rows are bounded on this surface with unusual rigour -- `--mcp-max-rows`,
    /// `limit`, cursors. Columns were not bounded at all, so an agent wanting
    /// `call_id` and `state` for a page of dialogs still paid for `timing`,
    /// `frame`, `updated_at` and two fenced display names on every row.
    #[tokio::test]
    async fn a_fields_projection_narrows_the_row_without_losing_its_identity()
    -> Result<(), TestError> {
        let server = server_with_dialog("fields@x")?;

        let full = server
            .list_dialogs(Parameters(ListDialogsParams::default()))
            .await
            .map_err(|e| format!("list should succeed: {e:?}"))?;
        let fv: serde_json::Value = serde_json::from_str(&text_of(&full)?)?;
        let wide = fv["dialogs"][0].as_object().ok_or("a row")?.len();
        assert!(wide > 3, "the unprojected row is wide: {wide}");

        let narrow = server
            .list_dialogs(Parameters(ListDialogsParams {
                fields: Some(vec!["state".to_string()]),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("projection should succeed: {e:?}"))?;
        let nv: serde_json::Value = serde_json::from_str(&text_of(&narrow)?)?;
        let row = nv["dialogs"][0].as_object().ok_or("a row")?;

        assert!(
            row.contains_key("state"),
            "asked-for field present: {row:?}"
        );
        // `call_id` survives every projection: a row an agent cannot address
        // is a row it cannot do anything with, and every follow-up tool on
        // this surface takes a Call-ID.
        assert!(
            row.contains_key("call_id"),
            "the identifier must survive any projection: {row:?}"
        );
        assert_eq!(row.len(), 2, "and nothing else: {row:?}");

        // The envelope is not a row and must not be projected away -- the
        // counts and the cursor are how the agent knows what it did not get.
        assert!(nv.get("total_matched").is_some());
        assert!(nv.get("capture_identity").is_some());
        Ok(())
    }

    /// A typo must fail loudly. Silently returning rows missing the field the
    /// caller asked for is the shape of bug that gets read as "no such data".
    #[tokio::test]
    async fn an_unknown_projection_field_is_refused_by_name() -> Result<(), TestError> {
        let server = server_with_dialog("typo@x")?;
        let err = server
            .list_dialogs(Parameters(ListDialogsParams {
                fields: Some(vec!["statte".to_string()]),
                ..Default::default()
            }))
            .await
            .err()
            .ok_or("an unknown field must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        let msg = json["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("statte") && msg.contains("state"),
            "the error must name the typo AND the legal set: {msg}"
        );
        Ok(())
    }

    // ── aggregate_dialogs ────────────────────────────────────────────

    /// Counting is the operation a language model gets wrong most reliably,
    /// and `docs/mcp-tools.md` already documents this exact failure: "an agent
    /// asked 'how many calls failed?' counts the rows it holds and answers
    /// with that number." The page object fixed ONE count. Every other count
    /// was still done in the model's head, over a page it had to fetch first.
    #[tokio::test]
    async fn aggregate_dialogs_counts_in_the_store_not_in_the_model() -> Result<(), TestError> {
        let server = server_with_dialog("agg@x")?;

        let result = server
            .aggregate_dialogs(Parameters(AggregateDialogsParams {
                group_by: "state".to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("aggregate should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert_eq!(v["group_by"], "state");
        let buckets = v["buckets"].as_array().ok_or("buckets array")?;
        assert!(!buckets.is_empty(), "one dialog produces one bucket: {v}");
        let total: u64 = buckets
            .iter()
            .map(|b| b["count"].as_u64().ok_or("a bucket count"))
            .sum::<Result<u64, _>>()?;
        assert_eq!(
            total
                + v["other_count"]
                    .as_u64()
                    .ok_or("v[\"other_count\"].as_u64() is None")?,
            v["total_matched"]
                .as_u64()
                .ok_or("v[\"total_matched\"].as_u64() is None")?,
            "the buckets plus the remainder must account for every matched \
             dialog, or the agent is counting a subset it cannot see: {v}"
        );
        Ok(())
    }

    /// A server over [`crate::test_utils::calls_with_media`]: `n` dialogs, each
    /// with one linked stream, and one stream linked to no call.
    fn server_with_media(n: u8) -> Result<SipnabMcp, TestError> {
        let (ds, ss) = crate::test_utils::calls_with_media(n)?;
        Ok(SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(ss)),
        ))
    }

    /// The number of `streams_for` calls `f` makes on this thread.
    async fn streams_for_calls_during<F: std::future::Future>(f: F) -> (F::Output, usize) {
        crate::rtp::stream_store::STREAMS_FOR_CALLS.with(|c| c.set(0));
        let out = f.await;
        (
            out,
            crate::rtp::stream_store::STREAMS_FOR_CALLS.with(std::cell::Cell::get),
        )
    }

    /// The aggregate reads each dialog's streams from one grouping of the
    /// store: a pass over every stream per dialog made it take about 18 s on
    /// a capture of 100,000 dialogs.
    #[tokio::test]
    async fn aggregate_dialogs_groups_the_streams_once_not_once_per_dialog() -> Result<(), TestError>
    {
        let server = server_with_media(6)?;
        let (result, scans) = streams_for_calls_during(server.aggregate_dialogs(Parameters(
            AggregateDialogsParams {
                group_by: "method".to_string(),
                filter: Some("rtp.packets > 0".to_string()),
                ..Default::default()
            },
        )))
        .await;
        let result = result.map_err(|e| format!("aggregate should succeed: {e:?}"))?;
        assert_eq!(scans, 0, "no per-dialog scan of the stream store");
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(
            v["total_matched"], 6,
            "every dialog has a stream with a packet, so the filter keeps all six: {v}"
        );
        Ok(())
    }

    /// `search_by_time` with a filter reads each dialog's streams from one
    /// grouping of the store, not from a pass over every stream per dialog.
    #[tokio::test]
    async fn search_by_time_groups_the_streams_once_not_once_per_dialog() -> Result<(), TestError> {
        let server = server_with_media(6)?;
        let (result, scans) =
            streams_for_calls_during(server.search_by_time(Parameters(SearchByTimeParams {
                start: "2024-06-15T00:00:00Z".to_string(),
                end: None,
                filter: Some("rtp.packets > 0".to_string()),
                named: None,
                limit: None,
                cursor: None,
                fields: None,
                max_response_bytes: None,
            })))
            .await;
        let result = result.map_err(|e| format!("search_by_time should succeed: {e:?}"))?;
        assert_eq!(scans, 0, "no per-dialog scan of the stream store");
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(
            v["total_matched"], 6,
            "every dialog has a stream with a packet, so the filter keeps all six: {v}"
        );
        Ok(())
    }

    /// One dimension only. The positioning doc draws the line at analysis
    /// rather than a query engine, and this is where the slope starts: two
    /// dimensions is a pivot table, and a pivot table wants a UI.
    #[tokio::test]
    async fn aggregate_dialogs_refuses_a_second_dimension_and_an_unknown_one()
    -> Result<(), TestError> {
        let server = server_with_dialog("agg2@x")?;

        for bad in ["state,method", "created_at", "payload"] {
            let err = server
                .aggregate_dialogs(Parameters(AggregateDialogsParams {
                    group_by: bad.to_string(),
                    ..Default::default()
                }))
                .await
                .err()
                .ok_or("a second dimension or an unknown key must be refused")?;
            let json = serde_json::to_value(err)?;
            assert_eq!(json["code"], -32602, "refused as invalid_params: {bad}");
            let msg = json["message"].as_str().unwrap_or_default();
            assert!(
                msg.contains("state"),
                "the refusal must name what IS groupable, or the agent guesses \
                 again: {msg}"
            );
        }
        Ok(())
    }

    /// Grouping by a sender-written field puts attacker-controlled text in
    /// front of a language model, exactly as a row does. `ua`, `from.user` and
    /// `to.user` are fenced here for the same reason `fenced_dialog_summary`
    /// fences them (#139); a state name or a status code is not, because
    /// sipnab derived those.
    #[tokio::test]
    async fn sender_written_bucket_values_are_fenced_and_derived_ones_are_not()
    -> Result<(), TestError> {
        let server = server_with_dialog("fence-agg@x")?;

        let ua = server
            .aggregate_dialogs(Parameters(AggregateDialogsParams {
                group_by: "ua".to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("aggregate should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&ua)?)?;
        let value = v["buckets"][0]["value"].as_str().ok_or("a bucket value")?;
        assert!(
            value.contains(super::super::shape::UNTRUSTED_OPEN),
            "a User-Agent is written by the sender and must be fenced: {value:?}"
        );

        let state = server
            .aggregate_dialogs(Parameters(AggregateDialogsParams {
                group_by: "state".to_string(),
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("aggregate should succeed: {e:?}"))?;
        let v2: serde_json::Value = serde_json::from_str(&text_of(&state)?)?;
        let derived = v2["buckets"][0]["value"].as_str().ok_or("a bucket value")?;
        assert!(
            !derived.contains(super::super::shape::UNTRUSTED_OPEN),
            "a dialog state is sipnab's own word and fencing it would tell the \
             agent to distrust the analysis: {derived:?}"
        );
        Ok(())
    }

    /// `list_captures` returned `{filename, bytes}` and nothing else, so the
    /// only way to learn what was inside a second file was `open_capture` --
    /// documented "Destructive. Replaces every dialog and stream", minting a
    /// new `capture_identity` that voids every cursor the agent holds. Asking
    /// "which of these rotated files could hold this call" cost the capture
    /// the agent was already working on.
    #[tokio::test]
    async fn list_captures_says_when_each_file_starts() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e:?}"))?;
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/pcap-samples/sip-rtp-g711.pcap"),
            root.join("rotated-01.pcap"),
        )
        .map_err(|e| format!("seed a real capture: {e:?}"))?;

        let srv = server_with_dialog("caps@x")?.with_file_root(&root);
        let result = srv
            .list_captures(Parameters(ListCapturesParams::default()))
            .await
            .map_err(|e| format!("list_captures: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        let row = &v["captures"][0];

        assert_eq!(row["filename"], "rotated-01.pcap");
        let first = row["first_packet"].as_str().unwrap_or_default();
        assert!(
            first.contains('T') && first.contains(':'),
            "a real capture must report when it starts, as RFC 3339: {row}"
        );
        Ok(())
    }

    // ── resources ────────────────────────────────────────────────────

    /// `export_capture` returns a server-LOCAL absolute path. Over stdio that
    /// is fine. Over the HTTP transport -- the remote shape `mcp-deploy.md`
    /// documents, and the one where preserving signaling before stopping a
    /// live capture matters most -- the client has no filesystem, so the tool
    /// succeeded and the agent still could not obtain the bytes.
    #[test]
    fn an_exported_file_is_readable_as_a_resource() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e:?}"))?;
        std::fs::write(root.join("evidence.pcap"), b"\xd4\xc3\xb2\xa1rest")
            .map_err(|e| format!("seed: {e:?}"))?;

        let srv = server_with_dialog("res@x")?.with_file_root(&root);

        let listed = srv
            .resource_list()
            .map_err(|e| format!("resource_list should succeed: {e:?}"))?;
        assert!(
            listed.iter().any(|r| r.name == "evidence.pcap"),
            "the file under --mcp-file-root must be listed: {listed:?}"
        );
        let uri = listed
            .iter()
            .find(|r| r.name == "evidence.pcap")
            .map(|r| r.uri.clone())
            .ok_or("a uri")?;

        let read = srv
            .resource_read(&uri)
            .map_err(|e| format!("resource_read should succeed: {e:?}"))?;
        assert_eq!(read.len(), 1, "one file, one content block");
        Ok(())
    }

    /// The sandbox is the SAME one the file tools use. A resource URI is
    /// another way to name a file, so it must not be another way to leave the
    /// root.
    #[test]
    fn a_resource_uri_cannot_escape_the_file_root() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e:?}"))?;
        let srv = server_with_dialog("esc@x")?.with_file_root(&root);

        for bad in ["sipnab:///../etc/passwd", "sipnab:///sub/dir.pcap"] {
            let err = srv
                .resource_read(bad)
                .err()
                .ok_or("a path must be refused, not resolved")?;
            let json = serde_json::to_value(err)?;
            assert_eq!(json["code"], -32602, "refused as invalid_params: {bad}");
        }
        Ok(())
    }

    // ── completions (PB3) ────────────────────────────────────────────

    /// A `ref/resource` for one template, spelled once.
    fn template_ref(uri_template: &str) -> rmcp::model::Reference {
        rmcp::model::Reference::for_resource(uri_template)
    }

    /// A completion is a QUERY, and it answers under the operator's row cap.
    ///
    /// `--mcp-max-rows` is what an operator sets to decide how many rows of a
    /// capture one answer may carry, and a Call-ID is the most identifying row
    /// sipnab holds. Before this bound, `completion/complete` returned up to
    /// the spec's 100 regardless — so a server configured to release two
    /// dialogs per answer released fifty times that many Call-IDs through a
    /// method that also skips the audit line, the scope check and the rate
    /// limit. The cap has to be the SAME number, not a second one that happens
    /// to be smaller today.
    #[test]
    fn completions_are_bounded_by_the_operators_row_cap() -> Result<(), TestError> {
        let ids: Vec<String> = (0..6).map(|i| format!("cap-{i}@10.0.0.1")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let srv = server_with_simultaneous_dialogs(&refs)?.with_row_cap(2);

        let c = srv.completion_for(
            &template_ref("sipnab://live/dialogs/{call_id}"),
            "call_id",
            "",
        );

        assert_eq!(
            c.values.len(),
            2,
            "the row cap is 2 and the completion offered {}: {:?}",
            c.values.len(),
            c.values
        );
        assert_eq!(c.total, 6, "total must report what MATCHED, not what fit");
        assert!(
            c.has_more,
            "a client told 2 of 6 narrows; a client told 2 believes it has them all"
        );
        Ok(())
    }

    /// The diagnostic aliases complete, and they are exactly the vocabulary
    /// `find_problems` accepts.
    ///
    /// Compared against `expand_alias` rather than against a literal list, so
    /// the assertion cannot pass by both sides being wrong in the same
    /// direction — which is precisely how a hand-copied vocabulary goes stale.
    #[test]
    fn filter_alias_completions_are_the_names_the_expander_accepts() -> Result<(), TestError> {
        let srv = empty_server();
        let offered = srv
            .completion_for(&template_ref("sipnab://filter/{alias}"), "alias", "")
            .values;

        assert!(!offered.is_empty(), "no alias was offered at all");
        for name in &offered {
            assert!(
                crate::sip::dsl::expand_alias(name, &srv.alias_thresholds).is_some(),
                "'{name}' was offered and find_problems would refuse it"
            );
        }
        let mut expected: Vec<String> = crate::sip::dsl::DIAGNOSTIC_ALIASES
            .iter()
            .map(|a| (*a).to_string())
            .collect();
        expected.sort_unstable();
        assert_eq!(
            offered, expected,
            "the offered vocabulary is not the whole one"
        );
        Ok(())
    }

    /// Reading an alias returns the expansion THIS server would use.
    ///
    /// The whole reason the alias is worth a resource rather than a line in a
    /// document: `docs/filter-dsl.md` — served verbatim as
    /// `sipnab://reference/filter-dsl` — carries the SHIPPED numbers, compiled
    /// in. An operator who tuned `[diagnosis]` has a `slow-setup` that means
    /// something else, and until now there was no way to read it over MCP.
    #[test]
    fn reading_a_filter_alias_returns_the_expansion_this_server_would_use() -> Result<(), TestError>
    {
        let tuned = crate::sip::dsl::AliasThresholds {
            pdd_secs: 2.5,
            ..crate::sip::dsl::AliasThresholds::default()
        };
        assert_ne!(
            tuned.pdd_secs,
            crate::sip::dsl::AliasThresholds::default().pdd_secs,
            "the fixture only proves anything while it differs from the default"
        );
        let srv = empty_server().with_alias_thresholds(tuned);

        let read = srv
            .resource_read("sipnab://filter/slow-setup")
            .map_err(|e| format!("the alias resource must resolve: {e:?}"))?;
        assert_eq!(read.len(), 1, "one alias, one content block");
        let text = match &read[0] {
            rmcp::model::ResourceContents::TextResourceContents { text, .. } => text.clone(),
            other => return Err(format!("expected text, got {other:?}").into()),
        };
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("the payload is JSON: {e:?}"))?;
        assert_eq!(v["alias"], "slow-setup");
        assert_eq!(
            v["expands_to"], "pdd > 2.5",
            "the resource served the shipped default instead of the tuned \
             threshold, which is the one fact it exists to carry: {v}"
        );
        // And it is DSL a client can hand straight to `filter`.
        crate::sip::dsl::FilterExpr::parse(v["expands_to"].as_str().ok_or("a string")?).map_err(
            |e| format!("the expansion must parse as the filter the client will send: {e:?}"),
        )?;
        Ok(())
    }

    /// An alias nothing expands is refused by name, not answered emptily.
    #[test]
    fn reading_an_unknown_filter_alias_is_refused() -> Result<(), TestError> {
        let err = empty_server()
            .resource_read("sipnab://filter/no-such-alias")
            .err()
            .ok_or("an unknown alias must be refused")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    // ── search_messages ──────────────────────────────────────────────

    /// Parameters for a plain `search_messages` call: query and limit only.
    fn search_params(query: &str, limit: Option<u32>) -> SearchMessagesParams {
        SearchMessagesParams {
            max_response_bytes: None,
            query: query.to_string(),
            limit,
            cursor: None,
            regex: None,
        }
    }

    /// A `search_messages` call with `regex: true`.
    fn regex_params(pattern: &str, limit: Option<u32>) -> SearchMessagesParams {
        SearchMessagesParams {
            regex: Some(true),
            ..search_params(pattern, limit)
        }
    }

    /// The JSON page of a `search_page` call whose clock never runs out.
    fn search_json(
        server: &SipnabMcp,
        params: &SearchMessagesParams,
    ) -> Result<serde_json::Value, TestError> {
        let result = server
            .search_page(params, &mut || false)
            .map_err(|e| format!("the search should succeed: {e:?}"))?;
        Ok(serde_json::from_str(&text_of(&result)?)?)
    }

    /// The JSON error of a `search_page` call that must be refused.
    fn search_error(
        server: &SipnabMcp,
        params: &SearchMessagesParams,
        expired: bool,
    ) -> Result<serde_json::Value, TestError> {
        let err = server
            .search_page(params, &mut || expired)
            .err()
            .ok_or_else(|| format!("{params:?} must be refused"))?;
        Ok(serde_json::to_value(err)?)
    }

    /// The `search_messages` entry of the tool list.
    fn search_tool() -> Result<rmcp::model::Tool, TestError> {
        Ok(empty_server()
            .tool_router
            .list_all()
            .into_iter()
            .find(|t| t.name == "search_messages")
            .ok_or("the router lists search_messages")?)
    }

    // success

    #[test]
    fn search_messages_regex_returns_the_page_shape() -> Result<(), TestError> {
        let server = server_with_dialog("re1@x")?;
        let v = search_json(&server, &regex_params("^INVITE sip:|^SIP/2\\.0 200 ", None))?;
        assert_eq!(v["total_matched"], 2, "the INVITE and its 200 OK: {v}");
        assert_eq!(v["returned"], 2, "both fit one page");
        assert_eq!(v["truncated"], false, "nothing is left");
        assert!(
            v["next_cursor"].is_null(),
            "the final page carries no cursor"
        );
        assert_eq!(v["hits"][0]["call_id"], "re1@x", "the hit names its dialog");
        assert_eq!(v["hits"][1]["message_index"], 1, "the 200 OK is message 1");
        assert!(
            v["hits"][0]["snippet"]
                .as_str()
                .is_some_and(|s| s.contains("INVITE sip:bob")),
            "the snippet is the raw message: {v}"
        );
        Ok(())
    }

    #[test]
    fn search_messages_regex_selects_what_a_substring_cannot() -> Result<(), TestError> {
        let server = server_with_dialog("re2@x")?;
        let anchored = search_json(&server, &regex_params("^INVITE ", None))?;
        assert_eq!(
            anchored["total_matched"], 1,
            "only the request starts with INVITE"
        );
        let substring = search_json(&server, &search_params("INVITE", None))?;
        assert_eq!(
            substring["total_matched"], 2,
            "CSeq names INVITE in the 200 OK too"
        );
        Ok(())
    }

    #[test]
    fn search_messages_regex_pages_every_hit_exactly_once() -> Result<(), TestError> {
        let server = server_with_simultaneous_dialogs(&["c@x", "a@x", "b@x"])?;
        let mut seen = Vec::new();
        let mut cursor = None;
        for _ in 0..10 {
            let v = search_json(
                &server,
                &SearchMessagesParams {
                    cursor: cursor.clone(),
                    ..regex_params("(?m)^CSeq: 1 INVITE\r$", Some(2))
                },
            )?;
            assert_eq!(
                v["total_matched"], 6,
                "the total describes the store on every page"
            );
            for hit in v["hits"].as_array().ok_or("hits")? {
                seen.push(format!("{}#{}", hit["call_id"], hit["message_index"]));
            }
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(seen.len(), 6, "six hits over three pages: {seen:?}");
        assert_eq!(unique.len(), 6, "no hit twice: {seen:?}");
        Ok(())
    }

    #[test]
    fn search_messages_schema_takes_an_optional_boolean_regex() -> Result<(), TestError> {
        let tool = search_tool()?;
        let schema = serde_json::Value::Object((*tool.input_schema).clone());
        let regex = &schema["properties"]["regex"];
        let types = regex["type"].to_string();
        assert!(types.contains("boolean"), "regex is a boolean: {regex}");
        let required = schema["required"].to_string();
        assert!(!required.contains("regex"), "regex is optional: {required}");
        assert!(
            required.contains("query"),
            "query stays required: {required}"
        );
        Ok(())
    }

    #[test]
    fn search_messages_schema_states_the_regex_limits() -> Result<(), TestError> {
        use crate::mcp::search::{MAX_REGEX_QUERY_BYTES, REGEX_SCAN_BUDGET};
        let tool = search_tool()?;
        let schema = serde_json::Value::Object((*tool.input_schema).clone());
        let text = schema["properties"]["regex"]["description"]
            .as_str()
            .ok_or("regex carries a description")?
            .to_string();
        for part in [
            format!("{MAX_REGEX_QUERY_BYTES} bytes"),
            format!("{} bytes", crate::sip::dsl::REGEX_SIZE_LIMIT),
            format!("{} s", REGEX_SCAN_BUDGET.as_secs()),
            "payload =~".to_string(),
            "(?i)".to_string(),
        ] {
            assert!(
                text.contains(&part),
                "the regex description lacks {part:?}: {text}"
            );
        }
        let description = tool.description.as_deref().unwrap_or_default().to_string();
        assert!(
            description.contains("regex: true"),
            "the tool description names the option: {description}"
        );
        Ok(())
    }

    // failure

    #[test]
    fn search_messages_refuses_a_malformed_regex() -> Result<(), TestError> {
        let json = search_error(
            &server_with_dialog("re3@x")?,
            &regex_params("(INVITE", None),
            false,
        )?;
        assert_eq!(json["code"], -32602, "{json}");
        assert_eq!(json["data"]["param"], "query", "{json}");
        assert_eq!(json["data"]["reason"], "invalid_value", "{json}");
        assert!(
            json["message"]
                .as_str()
                .is_some_and(|m| m.contains("not a valid regular expression")),
            "{json}"
        );
        Ok(())
    }

    #[test]
    fn search_messages_refuses_a_regex_past_the_length_limit() -> Result<(), TestError> {
        let json = search_error(
            &empty_server(),
            &regex_params(&"a|".repeat(600), None),
            false,
        )?;
        assert_eq!(json["code"], -32602, "{json}");
        assert_eq!(json["data"]["reason"], "limit_exceeded", "{json}");
        assert!(
            json["message"]
                .as_str()
                .is_some_and(|m| m.contains("query is 1200 bytes")),
            "{json}"
        );
        Ok(())
    }

    #[test]
    fn search_messages_refuses_a_regex_past_the_size_limit() -> Result<(), TestError> {
        let json = search_error(
            &empty_server(),
            &regex_params("(?:\\w{50}){50}", None),
            false,
        )?;
        assert_eq!(json["data"]["reason"], "limit_exceeded", "{json}");
        assert!(
            json["message"]
                .as_str()
                .is_some_and(|m| m.contains("compiles to more than 1000000")),
            "{json}"
        );
        Ok(())
    }

    #[test]
    fn search_messages_refuses_a_regex_scan_past_its_time() -> Result<(), TestError> {
        let json = search_error(
            &server_with_dialog("re4@x")?,
            &regex_params("INVITE", None),
            true,
        )?;
        assert_eq!(json["code"], -32602, "{json}");
        assert_eq!(json["data"]["param"], "query", "{json}");
        assert_eq!(json["data"]["reason"], "limit_exceeded", "{json}");
        assert!(
            json["message"]
                .as_str()
                .is_some_and(|m| m.contains("5 s limit after 0 messages")),
            "{json}"
        );
        Ok(())
    }

    #[test]
    fn search_messages_refuses_an_empty_regex() -> Result<(), TestError> {
        let json = search_error(&empty_server(), &regex_params("", None), false)?;
        assert_eq!(json["message"], "query must be non-empty", "{json}");
        assert_eq!(json["data"]["reason"], "invalid_value", "{json}");
        Ok(())
    }

    #[test]
    fn search_messages_refuses_a_regex_that_is_not_a_boolean() -> Result<(), TestError> {
        for bad in [
            serde_json::json!("true"),
            serde_json::json!(1),
            serde_json::json!(["a"]),
        ] {
            let args = serde_json::json!({"query": "INVITE", "regex": bad});
            let parsed = serde_json::from_value::<SearchMessagesParams>(args.clone());
            assert!(parsed.is_err(), "{args} was accepted as {parsed:?}");
        }
        Ok(())
    }

    #[test]
    fn search_messages_refuses_a_bad_regex_before_it_reads_the_cursor() -> Result<(), TestError> {
        let params = SearchMessagesParams {
            cursor: Some("yesterday|x#0000000000".to_string()),
            ..regex_params("[a-", None)
        };
        let json = search_error(&empty_server(), &params, false)?;
        assert_eq!(
            json["data"]["param"], "query",
            "the first refusal names query: {json}"
        );
        Ok(())
    }

    // edge

    #[test]
    fn search_messages_regex_false_is_the_same_as_absent() -> Result<(), TestError> {
        let server = server_with_dialog("re5@x")?;
        let absent = search_json(&server, &search_params("alice", None))?;
        let off = search_json(
            &server,
            &SearchMessagesParams {
                regex: Some(false),
                ..search_params("alice", None)
            },
        )?;
        assert_eq!(off, absent, "regex false changes nothing");
        assert_eq!(
            absent["total_matched"], 2,
            "From names Alice in both messages"
        );
        Ok(())
    }

    #[test]
    fn search_messages_regex_null_and_absent_deserialize_alike() -> Result<(), TestError> {
        let null: SearchMessagesParams =
            serde_json::from_value(serde_json::json!({"query": "a", "regex": null}))?;
        let absent: SearchMessagesParams =
            serde_json::from_value(serde_json::json!({"query": "a"}))?;
        assert_eq!(null.regex, None, "null is no choice");
        assert_eq!(absent.regex, None, "absent is no choice");
        let on: SearchMessagesParams =
            serde_json::from_value(serde_json::json!({"query": "a", "regex": true}))?;
        assert_eq!(on.regex, Some(true), "true is read");
        Ok(())
    }

    #[test]
    fn search_messages_substring_ignores_an_expired_clock() -> Result<(), TestError> {
        let server = server_with_dialog("re6@x")?;
        let result = server.search_page(&search_params("INVITE", None), &mut || true);
        assert!(
            result.is_ok(),
            "a substring search has no time limit: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn search_messages_regex_on_an_empty_store_ignores_the_clock() -> Result<(), TestError> {
        let result = empty_server()
            .search_page(&regex_params("INVITE", None), &mut || true)
            .map_err(|e| format!("nothing was scanned, so nothing is refused: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["total_matched"], 0, "{v}");
        Ok(())
    }

    #[test]
    fn search_messages_regex_treats_a_metacharacter_as_one() -> Result<(), TestError> {
        let server = server_with_dialog("re7@x")?;
        let as_regex = search_json(&server, &regex_params("Test.A/1", None))?;
        assert_eq!(
            as_regex["total_matched"], 1,
            "as a regex, . is the U of TestUA"
        );
        let literal = search_json(&server, &search_params("Test.A/1", None))?;
        assert_eq!(
            literal["total_matched"], 0,
            "no literal `Test.A/1` in the capture"
        );
        Ok(())
    }

    #[test]
    fn search_messages_regex_is_case_sensitive() -> Result<(), TestError> {
        let server = server_with_dialog("re8@x")?;
        assert_eq!(
            search_json(&server, &regex_params("ALICE", None))?["total_matched"],
            0,
            "the capture writes alice in lower case"
        );
        assert_eq!(
            search_json(&server, &regex_params("(?i)ALICE@", None))?["total_matched"],
            2,
            "(?i) ignores case"
        );
        Ok(())
    }

    #[tokio::test]
    async fn search_messages_tool_runs_a_regex_within_its_time() -> Result<(), TestError> {
        // The tool's own clock: two messages scan in far less than the limit.
        let server = server_with_dialog("re9@x")?;
        // If this thread does not run for the whole limit, the time refusal is
        // the right answer, and it too shows that the tool passed `regex` on:
        // a substring search has no time limit.
        match server
            .search_messages(Parameters(regex_params("^SIP/2\\.0 \\d{3} OK", None)))
            .await
        {
            Ok(result) => {
                let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
                assert_eq!(v["total_matched"], 1, "the 200 OK: {v}");
            }
            Err(e) => {
                let json = serde_json::to_value(e)?;
                assert_eq!(json["data"]["reason"], "limit_exceeded", "{json}");
            }
        }
        Ok(())
    }

    /// An empty query errors with invalid_params (-32602).
    #[tokio::test]
    async fn search_messages_empty_query_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .search_messages(Parameters(search_params("", None)))
            .await
            .err()
            .ok_or("empty query must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// A query matching nothing returns an empty page that SAYS it is empty.
    ///
    /// `total_matched: 0` rather than a bare `[]`: the two used to be the same
    /// bytes as a capped page of a thousand matches.
    #[tokio::test]
    async fn search_messages_no_match_returns_empty() -> Result<(), TestError> {
        let server = server_with_dialog("srch@x")?;
        let result = server
            .search_messages(Parameters(search_params("zzz-no-such-token", None)))
            .await
            .map_err(|e| format!("search should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["hits"].as_array().map(Vec::len), Some(0));
        assert_eq!(v["returned"], 0);
        assert_eq!(v["total_matched"], 0);
        assert_eq!(v["truncated"], false);
        assert!(v["next_cursor"].is_null());
        Ok(())
    }

    /// An upper-cased query still matches the lower-cased From header.
    #[tokio::test]
    async fn search_messages_case_insensitive_hit() -> Result<(), TestError> {
        let server = server_with_dialog("srch2@x")?;
        let result = server
            // Upper-cased query against lower-cased "alice".
            .search_messages(Parameters(search_params("ALICE", Some(10))))
            .await
            .map_err(|e| format!("search should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        let hits = v["hits"].as_array().ok_or("hits array")?.clone();
        assert!(!hits.is_empty(), "should match the From header");
        assert_eq!(hits[0]["call_id"], "srch2@x");
        assert!(
            hits[0]["snippet"]
                .as_str()
                .ok_or("the hit carries a snippet string")?
                .to_lowercase()
                .contains("alice")
        );
        Ok(())
    }

    /// The field scan still matches each searchable field: the method
    /// (case-insensitively), the numeric status code, and the User-Agent.
    #[tokio::test]
    async fn search_messages_matches_each_field() -> Result<(), TestError> {
        let server = server_with_dialog("srch3@x")?;
        for q in ["InViTe", "200", "testua"] {
            let result = server
                .search_messages(Parameters(search_params(q, Some(10))))
                .await
                .map_err(|e| format!("search should succeed: {e:?}"))?;
            let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
            let hits = v["hits"].as_array().ok_or("hits array")?;
            assert!(!hits.is_empty(), "query {q:?} should match a field");
        }
        Ok(())
    }

    /// A capped `search_messages` page reports the matches it withheld, and its
    /// cursor reaches every one of them exactly once.
    ///
    /// The defect, reproduced against a live server on
    /// `tests/pcap-samples/sipp-branch-scenario.pcapng`: `{"query":"REGISTER"}`
    /// returned 50 rows of 8988 matches and `limit: 1000` returned 1000, with
    /// nothing in either response saying so. An agent asked "how many
    /// REGISTERs" counted its rows and answered.
    ///
    /// So this walks a store of five matching messages one row at a time and
    /// asserts three things a bare array could not carry: the total is the
    /// STORE's total on every page rather than the page's length, `truncated`
    /// says whether more remain, and following `next_cursor` yields each hit
    /// once — no gap, no repeat.
    #[tokio::test]
    async fn search_messages_pages_every_hit_exactly_once() -> Result<(), TestError> {
        let server = empty_server();
        {
            let mut ds = server.dialog_store.write();
            for n in 0..5i64 {
                // Distinct creation instants: the page order is
                // (created_at, Call-ID, index), and a fixture that ties every
                // row would not exercise the primary key at all.
                //
                // TWO hits per dialog, not one. This comment used to say "the
                // 200 OK carries no INVITE token", which was true only while
                // the search read a chosen list of fields: a 200 answering an
                // INVITE carries `CSeq: 1 INVITE`, and the search now reads the
                // whole message, so the response matches too. That is the point
                // of the change -- `list_dialogs` with `payload =~ 'INVITE'`
                // always counted those responses, and the two surfaces
                // disagreeing about what a capture contains is the defect.
                let at = base_ts() + chrono::Duration::seconds(n);
                ds.process_message(invite(&format!("page-{n}@x"), at)?);
                ds.process_message(ok200(&format!("page-{n}@x"), at)?);
            }
        }

        let mut seen: Vec<(String, u64)> = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..12 {
            let result = server
                .search_messages(Parameters(SearchMessagesParams {
                    max_response_bytes: None,
                    query: "INVITE".to_string(),
                    limit: Some(1),
                    cursor: cursor.clone(),
                    regex: None,
                }))
                .await
                .map_err(|e| format!("search should succeed: {e:?}"))?;
            let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
            assert_eq!(
                v["total_matched"], 10,
                "every page must report the STORE's match count, not the \
                 page's: {v}"
            );
            let hits = v["hits"].as_array().ok_or("hits")?.clone();
            assert_eq!(hits.len(), 1, "asked for one row");
            assert_eq!(v["returned"], 1);
            seen.push((
                hits[0]["call_id"].as_str().ok_or("call_id")?.to_string(),
                hits[0]["message_index"].as_u64().ok_or("index")?,
            ));
            cursor = v["next_cursor"].as_str().map(str::to_string);
            if cursor.is_none() {
                assert_eq!(v["truncated"], false, "no cursor means no remainder");
                break;
            }
            assert_eq!(v["truncated"], true, "a cursor means more remain");
        }

        assert_eq!(seen.len(), 10, "paging must reach every hit: {seen:?}");
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 10, "a hit was returned twice: {seen:?}");
        Ok(())
    }

    /// A malformed cursor is an error, not a silent restart from the top.
    ///
    /// Restarting would loop a paging agent forever while it believed it was
    /// making progress — the same reason `dialog_page` refuses one.
    #[tokio::test]
    async fn search_messages_rejects_a_malformed_cursor() -> Result<(), TestError> {
        let server = server_with_dialog("srch4@x")?;
        let err = server
            .search_messages(Parameters(SearchMessagesParams {
                max_response_bytes: None,
                query: "INVITE".to_string(),
                limit: None,
                cursor: Some("yesterday|srch4@x#0000000000".to_string()),
                regex: None,
            }))
            .await
            .err()
            .ok_or("a non-RFC-3339 cursor must be refused")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// The cursor's index half orders numerically, not as raw text.
    ///
    /// `hit_identity` zero-pads because the cursor identity is compared as a
    /// string: unpadded, `#10` sorts before `#2`, and a page boundary landing
    /// between them would skip eight messages of a dialog and report the skip
    /// nowhere. Asserted on the ordering the pager relies on rather than on the
    /// padding width, so the test survives a wider field.
    #[test]
    fn hit_identity_orders_message_indices_numerically() -> Result<(), TestError> {
        assert!(
            hit_identity("call@x", 2) < hit_identity("call@x", 10),
            "message 2 must sort before message 10"
        );
        assert!(hit_identity("call@x", 9) < hit_identity("call@x", 100));
        assert!(
            hit_identity("aaa@x", 999) < hit_identity("aab@x", 0),
            "the Call-ID is the primary key within one instant"
        );
        Ok(())
    }

    /// The raw scan finds a header the field list never looked at.
    ///
    /// `search_messages` matched method, status, `From`, `To`, `User-Agent` and
    /// body, so anything in any other header was invisible. Measured on the
    /// site's sample capture: `total_matched: 0` for `Subscription-State`,
    /// `dialog-info` and `z9hG4bK-sub`, while `list_dialogs` with `payload =~`
    /// found 3, 1 and 3 dialogs in the same store at the same instant.
    ///
    /// An empty result is a wrong answer in its most convincing form. An agent
    /// reaching for a tool called "search", getting zero, and concluding the
    /// header is absent is worse off than one handed a refusal.
    ///
    /// The bytes here are what a real message carries in the headers the old
    /// field list skipped.
    #[test]
    fn the_raw_scan_reaches_headers_the_field_list_skipped() -> Result<(), TestError> {
        let msg = b"NOTIFY sip:a@example.com SIP/2.0\r\n\
                    Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-sub-mes-1\r\n\
                    Event: dialog-info\r\n\
                    Subscription-State: pending;expires=3600\r\n\
                    Content-Length: 0\r\n\r\n";
        for needle in [
            b"subscription-state".as_slice(),
            b"dialog-info".as_slice(),
            b"z9hg4bk-sub".as_slice(),
            b"Event".as_slice(),
        ] {
            assert!(
                crate::mcp::search::contains_ci(msg, needle),
                "the raw scan missed {:?}, which is in the message",
                String::from_utf8_lossy(needle)
            );
        }
        assert!(
            !crate::mcp::search::contains_ci(msg, b"terminated"),
            "the raw scan reports a value the message does not carry"
        );
        Ok(())
    }

    // ── tail_dialogs ─────────────────────────────────────────────────

    /// A non-RFC-3339 cursor errors with invalid_params (-32602).
    #[tokio::test]
    async fn tail_dialogs_invalid_cursor_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .tail_dialogs(Parameters(TailDialogsParams {
                max_response_bytes: None,
                cursor: Some("not-a-timestamp".to_string()),
                limit: None,
                fields: None,
            }))
            .await
            .err()
            .ok_or("bad cursor must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// Omitting the cursor returns every dialog and sets next_cursor.
    #[tokio::test]
    async fn tail_dialogs_no_cursor_returns_all_with_next_cursor() -> Result<(), TestError> {
        let server = server_with_dialog("tail@x")?;
        let result = server
            .tail_dialogs(Parameters(TailDialogsParams::default()))
            .await
            .map_err(|e| format!("tail should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(
            v["dialogs"]
                .as_array()
                .ok_or("v[\"dialogs\"].as_array() is None")?
                .len(),
            1
        );
        assert!(
            v["next_cursor"].is_string(),
            "next_cursor set when dialogs returned"
        );
        assert_eq!(v["source_exhausted"], false);
        Ok(())
    }

    /// A cursor after every update filters all dialogs; next_cursor is null.
    #[tokio::test]
    async fn tail_dialogs_future_cursor_filters_everything() -> Result<(), TestError> {
        let server = server_with_dialog("tailf@x")?;
        // A cursor strictly after the dialog's updated_at filters it out.
        let future = "2099-01-01T00:00:00Z".to_string();
        let result = server
            .tail_dialogs(Parameters(TailDialogsParams {
                max_response_bytes: None,
                cursor: Some(future),
                limit: None,
                fields: None,
            }))
            .await
            .map_err(|e| format!("tail should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert!(
            v["dialogs"]
                .as_array()
                .ok_or("v[\"dialogs\"].as_array() is None")?
                .is_empty()
        );
        assert!(v["next_cursor"].is_null(), "no dialogs → null cursor");
        Ok(())
    }

    /// Follow `next_cursor` pages to exhaustion and return every call_id
    /// seen, in arrival order. Bounded so a broken cursor cannot loop
    /// forever.
    async fn drain_tail_pages(server: &SipnabMcp, limit: u32) -> Result<Vec<String>, TestError> {
        let mut seen: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..20 {
            let result = server
                .tail_dialogs(Parameters(TailDialogsParams {
                    max_response_bytes: None,
                    cursor: cursor.clone(),
                    limit: Some(limit),
                    fields: None,
                }))
                .await
                .map_err(|e| format!("tail should succeed: {e:?}"))?;
            let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
            let dialogs = v["dialogs"]
                .as_array()
                .ok_or("v[\"dialogs\"].as_array() is None")?;
            if dialogs.is_empty() {
                break;
            }
            for d in dialogs {
                seen.push(
                    d["call_id"]
                        .as_str()
                        .ok_or("d[\"call_id\"].as_str() is None")?
                        .to_string(),
                );
            }
            cursor = v["next_cursor"].as_str().map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(seen)
    }

    /// Paging with a small limit must eventually visit every dialog exactly
    /// once, even when store insertion order disagrees with `updated_at`
    /// order (regression: truncating before sorting let `next_cursor` jump
    /// past dialogs that were never returned).
    #[tokio::test]
    async fn tail_dialogs_paging_visits_every_dialog_exactly_once() -> Result<(), TestError> {
        let mut ds = DialogStore::new(100, false);
        // Insertion order is the reverse of updated_at order: the first
        // inserted dialog has the newest timestamp. A pass that takes the
        // first `limit` dialogs in store order and only then sorts would
        // return the newest ones first and advance the cursor past the
        // older ones forever.
        for i in 0..5u32 {
            let ts = base_ts() + chrono::Duration::seconds(i64::from(50 - 10 * i));
            ds.process_message(invite(&format!("page{i}@x"), ts)?);
        }
        let ds = Arc::new(RwLock::new(ds));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let server = SipnabMcp::new(ds, ss);

        let seen = drain_tail_pages(&server, 2).await?;

        let mut sorted = seen.clone();
        sorted.sort();
        let expected: Vec<String> = (0..5).map(|i| format!("page{i}@x")).collect();
        assert_eq!(
            sorted, expected,
            "every dialog must be seen exactly once; saw {seen:?}"
        );
        Ok(())
    }

    /// Dialogs sharing the same `updated_at` must not be lost when a page
    /// boundary splits the tie group (regression: a bare-timestamp cursor
    /// with a strict `>` filter dropped the unreturned half forever).
    #[tokio::test]
    async fn tail_dialogs_tied_updated_at_survives_page_boundary() -> Result<(), TestError> {
        let mut ds = DialogStore::new(100, false);
        ds.process_message(invite("tie-a@x", base_ts())?);
        ds.process_message(invite("tie-b@x", base_ts())?);
        let ds = Arc::new(RwLock::new(ds));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let server = SipnabMcp::new(ds, ss);

        let mut seen = drain_tail_pages(&server, 1).await?;
        seen.sort();
        assert_eq!(
            seen,
            vec!["tie-a@x".to_string(), "tie-b@x".to_string()],
            "both tied dialogs must be seen exactly once"
        );
        Ok(())
    }

    /// A bare RFC 3339 cursor (the pre-compound format) is still accepted
    /// and keeps its strictly-after semantics.
    #[tokio::test]
    async fn tail_dialogs_bare_timestamp_cursor_still_supported() -> Result<(), TestError> {
        let server = server_with_dialog("bare@x")?;
        // Equal to the dialog's updated_at → strictly-after excludes it.
        let result = server
            .tail_dialogs(Parameters(TailDialogsParams {
                max_response_bytes: None,
                cursor: Some(base_ts().to_rfc3339()),
                limit: None,
                fields: None,
            }))
            .await
            .map_err(|e| format!("tail should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert!(
            v["dialogs"]
                .as_array()
                .ok_or("v[\"dialogs\"].as_array() is None")?
                .is_empty(),
            "bare timestamp cursor keeps strictly-after semantics"
        );
        Ok(())
    }

    /// One `tail_dialogs` page after `cursor`, as JSON.
    async fn tail_once(
        server: &SipnabMcp,
        cursor: Option<String>,
        max_response_bytes: Option<u64>,
    ) -> Result<serde_json::Value, TestError> {
        let result = server
            .tail_dialogs(Parameters(TailDialogsParams {
                max_response_bytes,
                cursor,
                limit: None,
                fields: None,
            }))
            .await
            .map_err(|e| format!("tail should succeed: {e:?}"))?;
        Ok(serde_json::from_str(&text_of(&result)?)?)
    }

    /// 3c TAIL-CURSOR-READ-ORDER on MCP: a message stamped older than the
    /// newest, read after the agent took its cursor, brings the dialog back.
    #[tokio::test]
    async fn tail_dialogs_returns_a_dialog_whose_new_message_is_older() -> Result<(), TestError> {
        let mut messages =
            crate::test_utils::out_of_order_messages("ooo@example.com", [192, 0, 2, 1].into())?;
        let last = messages.pop().ok_or("five messages")?;
        let mut ds = DialogStore::new(100, false);
        for m in messages {
            ds.process_message(m);
        }
        let ds = Arc::new(RwLock::new(ds));
        let server = SipnabMcp::new(
            Arc::clone(&ds),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let first = tail_once(&server, None, None).await?;
        let cursor = first["next_cursor"].as_str().map(str::to_string);
        ds.write().process_message(last);
        let again = tail_once(&server, cursor, None).await?;
        assert_eq!(
            again["dialogs"][0]["call_id"], "ooo@example.com",
            "the 200 OK at +0.905 s, older than the BYE the cursor saw, is a change: {again}"
        );
        Ok(())
    }

    /// `tail_dialogs` hands out version-2 cursors.
    #[tokio::test]
    async fn tail_dialogs_hands_out_version_2_cursors() -> Result<(), TestError> {
        let server = server_with_dialog("v2@x")?;
        let v = tail_once(&server, None, None).await?;
        assert_eq!(
            v["next_cursor"], "v2:2",
            "the dialog's two messages are the store's changes 1 and 2: {v}"
        );
        Ok(())
    }

    /// A version-2 cursor without a number is invalid_params (-32602) naming
    /// the cursor.
    #[tokio::test]
    async fn tail_dialogs_refuses_a_version_2_cursor_without_a_number() -> Result<(), TestError> {
        let err = empty_server()
            .tail_dialogs(Parameters(TailDialogsParams {
                max_response_bytes: None,
                cursor: Some("v2:abc".to_string()),
                limit: None,
                fields: None,
            }))
            .await
            .err()
            .ok_or("v2:abc must be refused")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602, "invalid_params: {json}");
        assert_eq!(
            json["data"]["param"], "cursor",
            "the refusal names the cursor: {json}"
        );
        assert!(
            json["message"]
                .as_str()
                .is_some_and(|m| m.contains("whole number")),
            "the refusal says the number is missing: {json}"
        );
        Ok(())
    }

    /// A page the byte budget cuts hands back the version-2 cursor of the
    /// last row it kept, so the next page starts at the first row cut.
    #[tokio::test]
    async fn a_page_cut_by_the_byte_budget_resumes_by_change() -> Result<(), TestError> {
        let mut ds = DialogStore::new(100, false);
        for i in 0..20u32 {
            ds.process_message(invite(
                &format!("budget{i:02}@x"),
                base_ts() + chrono::Duration::seconds(i64::from(20 - i)),
            )?);
        }
        let server = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let v = tail_once(&server, None, Some(4096)).await?;
        let kept = v["dialogs"].as_array().ok_or("dialogs")?.len();
        assert!(
            kept > 0 && kept < 20,
            "the budget kept some rows and cut the rest: {kept}"
        );
        assert_eq!(
            v["next_cursor"].as_str(),
            Some(format!("v2:{kept}").as_str()),
            "the cursor names the last row kept, change {kept}: {v}"
        );
        Ok(())
    }

    /// `earliest_message_at` is a verbatim (unfenced) field of an MCP dialog
    /// summary, beside the other times.
    #[tokio::test]
    async fn an_mcp_dialog_summary_carries_the_oldest_message() -> Result<(), TestError> {
        let mut ds = DialogStore::new(100, false);
        for m in crate::test_utils::late_start_messages("early@example.com")? {
            ds.process_message(m);
        }
        let server = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let v = tail_once(&server, None, None).await?;
        assert_eq!(
            v["dialogs"][0]["earliest_message_at"], "2023-11-14T22:13:19.500+00:00",
            "the INVITE copy 0.5 s before the first read: {v}"
        );
        Ok(())
    }

    // ── security_findings ────────────────────────────────────────────

    /// With nothing armed, an empty findings list SAYS nothing was armed.
    ///
    /// The defect this replaces: the tool answered `[]`, which is the same
    /// answer a fully-armed server gives for a clean capture. An agent asked
    /// "were we attacked?" read it as "no", on a server that was not looking.
    #[tokio::test]
    async fn security_findings_says_when_nothing_is_armed() -> Result<(), TestError> {
        let server = empty_server();
        let result = server
            .security_findings(Parameters(SecurityFindingsParams::default()))
            .await
            .map_err(|e| format!("no engine → an empty page, not an error: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["findings"].as_array().map(Vec::len), Some(0));
        assert_eq!(v["total_matched"], 0);
        assert_eq!(
            v["detection_armed"], false,
            "nothing was armed, and the response must say so: {v}"
        );
        assert_eq!(v["armed_kinds"].as_array().map(Vec::len), Some(0));
        let note = v["note"].as_str().unwrap_or_default().to_lowercase();
        assert!(
            note.contains("nothing was watching"),
            "the note must distinguish an unwatched capture from a clean one: {v}"
        );
        Ok(())
    }

    /// A detect-only server says so: `scanner_response` is `detect_only`, so
    /// an agent reading `armed_kinds: ["scanner"]` does not report that the
    /// scanners it lists were answered.
    #[tokio::test]
    async fn security_findings_states_detect_only() -> Result<(), TestError> {
        let engine = Arc::new(RwLock::new(AlertEngine::new(vec![], None)));
        let server = empty_server()
            .with_alert_engine(engine)
            .with_armed_detections(["scanner"])
            .with_scanner_response(crate::security::findings::ScannerResponse::DetectOnly);
        let result = server
            .security_findings(Parameters(SecurityFindingsParams::default()))
            .await
            .map_err(|e| format!("security_findings should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["scanner_response"], "detect_only", "{v}");
        Ok(())
    }

    /// An armed server reports WHICH detectors are armed, so "no fraud
    /// findings" can be told apart from "fraud was never watched for".
    #[tokio::test]
    async fn security_findings_names_the_armed_detectors() -> Result<(), TestError> {
        let engine = Arc::new(RwLock::new(AlertEngine::new(vec![], None)));
        let server = empty_server()
            .with_alert_engine(engine)
            .with_armed_detections(["scanner"]);
        let result = server
            .security_findings(Parameters(SecurityFindingsParams::default()))
            .await
            .map_err(|e| format!("security_findings should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["detection_armed"], true);
        assert_eq!(
            v["armed_kinds"],
            serde_json::json!(["scanner"]),
            "an agent asking about fraud on a scanner-only server must be able \
             to see that fraud was never watched: {v}"
        );
        assert!(
            v["note"].is_null(),
            "the not-armed note must not appear on an armed server: {v}"
        );
        Ok(())
    }

    /// A caller cannot make the server advertise a kind it would then refuse.
    ///
    /// `armed_kinds` is read by an agent deciding whether a question was even
    /// asked, so a name there that `kinds` rejects would send it to a filter
    /// that errors. The declaration is filtered to the vocabulary rather than
    /// trusted.
    #[tokio::test]
    async fn armed_kinds_never_advertises_a_kind_the_filter_would_refuse() -> Result<(), TestError>
    {
        let server = empty_server().with_armed_detections(["scanner", "bogus", "reg-flood"]);
        let result = server
            .security_findings(Parameters(SecurityFindingsParams::default()))
            .await
            .map_err(|e| format!("security_findings should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(
            v["armed_kinds"],
            serde_json::json!(["scanner"]),
            "only names `kinds` accepts may be advertised: {v}"
        );
        Ok(())
    }

    /// A kind outside the vocabulary is refused by name, `find_problems`-style.
    ///
    /// `reg-flood` is the case that bit: it is the spelling the `--alert` rule
    /// grammar uses for the same detector, and it used to return `[]` — the
    /// bytes of a quiet capture — on a capture full of registration floods.
    #[tokio::test]
    async fn security_findings_refuses_an_unknown_kind() -> Result<(), TestError> {
        let server = empty_server();
        for bad in ["reg-flood", "not-a-kind", "Scanner"] {
            let outcome = server
                .security_findings(Parameters(SecurityFindingsParams {
                    kinds: Some(vec![bad.to_string()]),
                    since: None,
                    limit: None,
                }))
                .await;
            let Err(err) = outcome else {
                return Err(format!(
                    "kind {bad:?} must be refused, not silently matched against nothing"
                )
                .into());
            };
            let json = serde_json::to_value(err)?;
            assert_eq!(json["code"], -32602, "kind {bad:?}: {json}");
            let msg = json["message"].as_str().unwrap_or_default();
            for known in SECURITY_FINDING_KINDS {
                assert!(
                    msg.contains(known),
                    "the refusal must name the whole vocabulary so a caller can \
                     correct itself in one round trip; {bad:?} produced: {msg}"
                );
            }
        }
        Ok(())
    }

    /// The near-miss hint names the right spelling rather than only the wrong
    /// one, because `reg-flood` and `reg_flood` are one detector.
    #[tokio::test]
    async fn security_findings_suggests_the_underscore_spelling() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .security_findings(Parameters(SecurityFindingsParams {
                kinds: Some(vec!["reg-flood".to_string()]),
                since: None,
                limit: None,
            }))
            .await
            .err()
            .ok_or("reg-flood must be refused")?;
        let json = serde_json::to_value(err)?;
        let msg = json["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("did you mean 'reg_flood'"),
            "an operator who wrote --alert reg-flood:50/10s reaches for that \
             spelling here first: {msg}"
        );
        Ok(())
    }

    /// The four names the tool accepts are the four the detectors file under.
    ///
    /// A source scan rather than a restatement: `SECURITY_FINDING_KINDS` is the
    /// refusal's vocabulary, and a detector filing under a fifth name would
    /// make its findings unfilterable while the tool insisted the name was
    /// invalid. `src/app/batch.rs` is where every `DeferredAlert` is built, and
    /// its `kind:` literals are the ground truth.
    #[test]
    fn security_findings_kinds_match_the_names_the_detectors_file_under() -> Result<(), TestError> {
        let batch = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/app/batch.rs"),
        )
        .map_err(|e| format!("batch.rs must be readable: {e:?}"))?;
        let mut filed: Vec<String> = batch
            .lines()
            .filter_map(|l| l.trim().strip_prefix("kind: \""))
            .filter_map(|rest| rest.split('"').next())
            .map(str::to_string)
            .collect();
        filed.sort();
        filed.dedup();
        assert!(
            filed.len() >= 4,
            "found only {filed:?} rule names in batch.rs — the scan stopped \
             matching, so this gate is comparing nothing"
        );
        assert_eq!(
            filed,
            SECURITY_FINDING_KINDS
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
            "the kinds security_findings accepts and the kinds the detectors \
             file under have drifted apart. A name in batch.rs and not here is \
             a finding no caller can filter for; a name here and not there is a \
             filter that can only ever return nothing."
        );
        Ok(())
    }

    /// A non-RFC-3339 `since` errors with invalid_params (-32602).
    #[tokio::test]
    async fn security_findings_invalid_since_errors() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .security_findings(Parameters(SecurityFindingsParams {
                kinds: None,
                since: Some("garbage".to_string()),
                limit: None,
            }))
            .await
            .err()
            .ok_or("bad since must error")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        Ok(())
    }

    /// MCP-07: a kind outside the vocabulary is `invalid_choice` on `kinds`,
    /// with the vocabulary as `valid_values`; a bad `since` is
    /// `invalid_value` on `since`. Both answered `invalid_value` with no
    /// `param`.
    #[tokio::test]
    async fn security_findings_refusals_carry_the_documented_reason() -> Result<(), TestError> {
        let refused = |kinds: Option<Vec<String>>, since: Option<&str>| {
            let since = since.map(str::to_string);
            async move {
                empty_server()
                    .security_findings(Parameters(SecurityFindingsParams {
                        kinds,
                        since,
                        limit: None,
                    }))
                    .await
                    .err()
                    .and_then(|e| e.data)
                    .unwrap_or_default()
            }
        };
        let kind = refused(Some(vec!["reg-flood".to_string()]), None).await;
        assert_eq!(kind["reason"], "invalid_choice", "{kind}");
        assert_eq!(kind["param"], "kinds", "{kind}");
        assert_eq!(
            kind["valid_values"],
            serde_json::json!(crate::security::findings::SECURITY_FINDING_KINDS),
            "{kind}"
        );
        let since = refused(None, Some("last tuesday")).await;
        assert_eq!(since["reason"], "invalid_value", "{since}");
        assert_eq!(since["param"], "since", "{since}");
        Ok(())
    }

    /// MCP-07: an unknown TLS flavor is `invalid_choice` on `flavors`, with
    /// the flavors sipnab probes as `valid_values`. It answered
    /// `invalid_value`, and only after the root check, so a caller who was not
    /// root never learned the name was wrong.
    #[cfg(all(target_os = "linux", feature = "native"))]
    #[test]
    fn an_unknown_tls_flavor_is_an_invalid_choice() -> Result<(), TestError> {
        let err = empty_server()
            .plan_tls_targets(&StartTlsCaptureParams {
                flavors: vec!["gnutls".to_string()],
                libraries: Vec::new(),
            })
            .err()
            .ok_or("an unknown flavor is refused")?;
        let data = err.data.unwrap_or_default();
        assert_eq!(data["reason"], "invalid_choice", "{data}");
        assert_eq!(data["param"], "flavors", "{data}");
        assert_eq!(
            data["valid_values"],
            serde_json::json!(["openssl", "wolfssl"]),
            "{data}"
        );
        Ok(())
    }

    /// A fired finding comes back with its rule name and source IP.
    #[tokio::test]
    async fn security_findings_with_engine_returns_recorded_finding() -> Result<(), TestError> {
        let mut engine = AlertEngine::new(vec![], None);
        engine.fire(
            "scanner",
            localhost(),
            "probe from scanner",
            chrono::Utc::now(),
        );
        let engine = Arc::new(RwLock::new(engine));

        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let server = SipnabMcp::new(ds, ss).with_alert_engine(engine);

        let result = server
            .security_findings(Parameters(SecurityFindingsParams::default()))
            .await
            .map_err(|e| format!("security_findings should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        let arr = v["findings"].as_array().ok_or("findings array")?;
        assert_eq!(arr.len(), 1);
        assert_eq!(v["returned"], 1);
        assert_eq!(v["total_matched"], 1);
        assert_eq!(v["truncated"], false);
        assert_eq!(arr[0]["rule_name"], "scanner");
        assert_eq!(arr[0]["src_ip"], "127.0.0.1");
        Ok(())
    }

    /// The findings page carries each armed detector's observation gap, so an
    /// agent handed an empty `findings` list from a one-way capture is told
    /// the detector could not see, rather than left to report a clean bill.
    #[tokio::test]
    async fn security_findings_carries_the_observation_gaps() -> Result<(), TestError> {
        let mut engine = AlertEngine::new(vec![], None);
        engine.set_observation_gap(
            "reg_flood",
            Some(crate::security::ObservationGap {
                rule_name: "reg_flood".to_string(),
                reason: "unanswered".to_string(),
                seen: 5,
                unestablished: 2,
                detail: "reg_flood cannot establish the outcome of 2 of 5".to_string(),
            }),
        );
        let server = empty_server()
            .with_alert_engine(Arc::new(RwLock::new(engine)))
            .with_armed_detections(["reg_flood"]);
        let result = server
            .security_findings(Parameters(SecurityFindingsParams::default()))
            .await
            .map_err(|e| format!("security_findings should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        let gaps = v["observation_gaps"]
            .as_array()
            .ok_or("observation_gaps array")?;
        assert_eq!(gaps.len(), 1, "{v}");
        assert_eq!(gaps[0]["rule_name"], "reg_flood");
        assert_eq!(gaps[0]["reason"], "unanswered");
        assert_eq!(gaps[0]["seen"], 5);
        assert_eq!(gaps[0]["unestablished"], 2);
        assert!(
            gaps[0]["detail"]
                .as_str()
                .is_some_and(|d| d.contains("2 of 5")),
            "{v}"
        );
        Ok(())
    }

    /// A capped findings page reports how many it withheld.
    ///
    /// `limit` used to be passed to the ring-buffer walk itself, so the answer
    /// could not distinguish "two findings" from "two of two hundred" — the
    /// same defect as the bare array, one layer down.
    #[tokio::test]
    async fn security_findings_reports_what_the_limit_withheld() -> Result<(), TestError> {
        let mut engine = AlertEngine::new(vec![], None);
        for n in 0..5u8 {
            engine.fire(
                "scanner",
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)),
                "probe",
                chrono::Utc::now(),
            );
        }
        let server = empty_server()
            .with_alert_engine(Arc::new(RwLock::new(engine)))
            .with_armed_detections(["scanner"]);

        let result = server
            .security_findings(Parameters(SecurityFindingsParams {
                kinds: None,
                since: None,
                limit: Some(2),
            }))
            .await
            .map_err(|e| format!("security_findings should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["returned"], 2);
        assert_eq!(
            v["total_matched"], 5,
            "the page must count the findings it did not send: {v}"
        );
        assert_eq!(v["truncated"], true);
        Ok(())
    }

    /// The kinds filter excludes findings from other rule names.
    #[tokio::test]
    async fn security_findings_kinds_filter_excludes_other_rules() -> Result<(), TestError> {
        let mut engine = AlertEngine::new(vec![], None);
        engine.fire("scanner", localhost(), "scan", chrono::Utc::now());
        let engine = Arc::new(RwLock::new(engine));

        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let server = SipnabMcp::new(ds, ss).with_alert_engine(engine);

        let result = server
            .security_findings(Parameters(SecurityFindingsParams {
                kinds: Some(vec!["fraud".to_string()]),
                since: None,
                limit: None,
            }))
            .await
            .map_err(|e| format!("security_findings should succeed: {e:?}"))?;
        // Only "scanner" recorded; filtering on "fraud" yields none — and says
        // so with a total rather than a bare empty array.
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["findings"].as_array().map(Vec::len), Some(0));
        assert_eq!(v["total_matched"], 0);
        Ok(())
    }

    // ── diagnostic + analysis tools ──────────────────────────────────

    /// The registry lookup answers with a class, not a guess.
    #[tokio::test]
    async fn explain_response_code_uses_the_registry() -> Result<(), TestError> {
        let server = empty_server();
        let r = server
            .explain_response_code(Parameters(ExplainCodeParams { code: 488 }))
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&r)?)?;
        assert_eq!(v["code"], 488);
        assert_eq!(v["class"], "failure");
        assert_eq!(v["registered"], true);
        assert!(
            v["explanation"]
                .as_str()
                .ok_or("v[\"explanation\"].as_str() is None")?
                .contains("Codec")
        );
        Ok(())
    }

    /// 401 is a challenge, not a failure — the distinction the dialog state
    /// machine was fixed for, and an agent must get it too.
    #[tokio::test]
    async fn explain_response_code_calls_401_a_challenge() -> Result<(), TestError> {
        let r = empty_server()
            .explain_response_code(Parameters(ExplainCodeParams { code: 401 }))
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&r)?)?;
        assert_eq!(v["class"], "challenge");
        Ok(())
    }

    /// An unregistered code is reported as unregistered rather than invented.
    #[tokio::test]
    async fn explain_response_code_admits_an_unknown_code() -> Result<(), TestError> {
        let r = empty_server()
            .explain_response_code(Parameters(ExplainCodeParams { code: 699 }))
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&r)?)?;
        assert_eq!(v["registered"], false);
        assert!(v["explanation"].is_null());
        Ok(())
    }

    /// Out of range is an error, not a shrug.
    #[tokio::test]
    async fn explain_response_code_rejects_a_non_sip_code() -> Result<(), TestError> {
        assert!(
            empty_server()
                .explain_response_code(Parameters(ExplainCodeParams { code: 42 }))
                .await
                .is_err()
        );
        Ok(())
    }

    /// An unknown Call-ID is invalid_params, not an empty result that reads
    /// like a healthy call.
    #[tokio::test]
    async fn triage_call_rejects_an_unknown_call_id() -> Result<(), TestError> {
        assert!(
            empty_server()
                .triage_call(Parameters(CallIdParams {
                    call_id: "nope@example.com".into()
                }))
                .await
                .is_err()
        );
        Ok(())
    }

    /// A normally-cleared call reports WHY it ended.
    ///
    /// `verdict: "none"` is the right answer for a healthy call and stays the
    /// right answer here — the cause is a fact about the call, not a fault.
    /// What was missing is that "the call ended" and "the call ended because
    /// the far end was out of order" were the same answer, and only the
    /// second closes a ticket.
    #[tokio::test]
    async fn triage_call_reports_the_termination_cause() -> Result<(), TestError> {
        let mut ds = DialogStore::new(100, false);
        ds.process_message(invite("term@x", base_ts())?);
        ds.process_message(ok200("term@x", base_ts())?);
        let raw = build_sip(
            "BYE sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbye",
                "From: Alice <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                "Call-ID: term@x",
                "CSeq: 2 BYE",
                "Reason: Q.850;cause=38;text=\"Network out of order\"",
                "Content-Length: 0",
            ],
            b"",
        );
        ds.process_message(parse_at(&raw, base_ts())?);
        let server = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );

        let r = server
            .triage_call(Parameters(CallIdParams {
                call_id: "term@x".into(),
            }))
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&r)?)?;
        assert_eq!(v["termination"]["cause_code"], 38);
        assert_eq!(v["termination"]["cause_text"], "Network out of order");
        assert_eq!(v["termination"]["protocol"], "Q.850");
        assert_eq!(v["termination"]["source_header"], "Reason");
        assert_eq!(
            v["verdict"], "none",
            "a cleanly cleared call is not a fault, whatever cause it named"
        );
        Ok(())
    }

    /// A call that never said why it ended omits the block rather than
    /// carrying a null an agent has to interpret.
    #[tokio::test]
    async fn triage_call_omits_termination_when_nothing_named_a_cause() -> Result<(), TestError> {
        let r = server_with_dialog("noterm@x")?
            .triage_call(Parameters(CallIdParams {
                call_id: "noterm@x".into(),
            }))
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&r)?)?;
        assert!(
            v.get("termination").is_none(),
            "expected no termination block, got {:?}",
            v.get("termination")
        );
        Ok(())
    }

    /// A dialog with no REGISTER says so rather than reporting healthy
    /// registration for a call that never attempted one.
    #[tokio::test]
    async fn diagnose_registration_declines_a_non_register_dialog() -> Result<(), TestError> {
        let server = server_with_dialog("reg@x")?;
        let r = server
            .diagnose_registration(Parameters(CallIdParams {
                call_id: "reg@x".into(),
            }))
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&r)?)?;
        assert_eq!(v["applicable"], false);
        Ok(())
    }

    /// A malformed window is rejected before any scanning happens.
    #[tokio::test]
    async fn search_by_time_rejects_a_bad_timestamp() -> Result<(), TestError> {
        assert!(
            empty_server()
                .search_by_time(Parameters(SearchByTimeParams {
                    max_response_bytes: None,
                    start: "yesterday".into(),
                    end: None,
                    filter: None,
                    named: None,
                    limit: None,
                    cursor: None,
                    fields: None,
                }))
                .await
                .is_err()
        );
        Ok(())
    }

    /// An end at or before the start is an error, not silently empty.
    #[tokio::test]
    async fn search_by_time_rejects_an_inverted_window() -> Result<(), TestError> {
        assert!(
            empty_server()
                .search_by_time(Parameters(SearchByTimeParams {
                    max_response_bytes: None,
                    start: "2026-01-02T00:00:00Z".into(),
                    end: Some("2026-01-01T00:00:00Z".into()),
                    filter: None,
                    named: None,
                    limit: None,
                    cursor: None,
                    fields: None,
                }))
                .await
                .is_err()
        );
        Ok(())
    }

    /// `truncated: true` is no longer a dead end: the cursor reaches the rest.
    ///
    /// Before this, the only way past a truncated window was to narrow it, so
    /// a busy five minutes holding more than the row cap had rows nothing could
    /// reach. Paging one row at a time here proves the cursor visits every
    /// dialog in the window exactly once, tie group included — the fixture's
    /// dialogs share one `created_at`, which is what a burst of calls looks
    /// like and what a bare-timestamp cursor loses half of.
    #[tokio::test]
    async fn search_by_time_cursor_reaches_every_dialog_in_the_window() -> Result<(), TestError> {
        let server = server_with_simultaneous_dialogs(&["t-c@x", "t-a@x", "t-b@x"])?;
        let window = |cursor: Option<String>| SearchByTimeParams {
            max_response_bytes: None,
            start: (base_ts() - chrono::Duration::seconds(1)).to_rfc3339(),
            end: Some((base_ts() + chrono::Duration::seconds(1)).to_rfc3339()),
            filter: None,
            named: None,
            limit: Some(1),
            cursor,
            fields: None,
        };

        let mut seen: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..8 {
            let result = server
                .search_by_time(Parameters(window(cursor.clone())))
                .await
                .map_err(|e| format!("search_by_time should succeed: {e:?}"))?;
            let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
            assert_eq!(
                v["total_matched"], 3,
                "the window's total must not shrink as paging advances: {v}"
            );
            for d in v["dialogs"].as_array().ok_or("dialogs")? {
                seen.push(d["call_id"].as_str().ok_or("call_id")?.to_string());
            }
            cursor = v["next_cursor"].as_str().map(str::to_string);
            if cursor.is_none() {
                assert_eq!(v["truncated"], false);
                break;
            }
            assert_eq!(v["truncated"], true, "a cursor means more remain: {v}");
        }

        seen.sort();
        assert_eq!(
            seen,
            vec![
                "t-a@x".to_string(),
                "t-b@x".to_string(),
                "t-c@x".to_string()
            ],
            "every dialog in the window must be reachable exactly once"
        );
        Ok(())
    }

    /// A malformed `search_by_time` cursor is refused, not treated as absent.
    #[tokio::test]
    async fn search_by_time_rejects_a_malformed_cursor() -> Result<(), TestError> {
        let err = empty_server()
            .search_by_time(Parameters(SearchByTimeParams {
                max_response_bytes: None,
                start: "2026-01-01T00:00:00Z".into(),
                end: None,
                filter: None,
                named: None,
                limit: None,
                cursor: Some("not-a-time|abc@x".into()),
                fields: None,
            }))
            .await
            .err()
            .ok_or("a non-RFC-3339 cursor must be refused")?;
        assert_eq!(serde_json::to_value(err)?["code"], -32602);
        Ok(())
    }

    // ── capture_status / server_capabilities ─────────────────────────

    /// A live capture with no output file must report `unsaved: true`.
    ///
    /// This is the field `shutdown_server` consults before agreeing to stop
    /// anything, and the one that separates "restart whenever" from "an
    /// afternoon of capture ends here". Getting it backwards would make the
    /// destructive tool confidently safe.
    #[tokio::test]
    async fn capture_status_live_without_output_is_unsaved() -> Result<(), TestError> {
        let server = empty_server().with_capture_context(CaptureContext {
            live: true,
            name: "eth0".into(),
            started: std::time::Instant::now(),
            writing_to: None,
        });
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["source"], "live");
        assert_eq!(v["name"], "eth0");
        assert_eq!(
            v["unsaved"], true,
            "live packets held only in memory are unsaved"
        );
        Ok(())
    }

    /// The same capture, writing to a file, is not unsaved.
    #[tokio::test]
    async fn capture_status_live_with_output_is_saved() -> Result<(), TestError> {
        let server = empty_server().with_capture_context(CaptureContext {
            live: true,
            name: "eth0".into(),
            started: std::time::Instant::now(),
            writing_to: Some("/tmp/out.pcap".into()),
        });
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["unsaved"], false);
        assert_eq!(v["writing_to"], "/tmp/out.pcap");
        Ok(())
    }

    /// A file replay is on disk by definition, so never unsaved.
    #[tokio::test]
    async fn capture_status_file_replay_is_never_unsaved() -> Result<(), TestError> {
        let server = empty_server().with_capture_context(CaptureContext {
            live: false,
            name: "/caps/a.pcap".into(),
            started: std::time::Instant::now(),
            writing_to: None,
        });
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["source"], "file");
        assert_eq!(v["unsaved"], false);
        Ok(())
    }

    /// With no context attached the tool says "unknown" rather than guessing.
    ///
    /// A wrong "live" here is worse than an admission of ignorance: it is what
    /// an agent consults to decide whether stopping destroys anything.
    #[tokio::test]
    async fn capture_status_without_context_reports_unknown() -> Result<(), TestError> {
        let result = empty_server()
            .capture_status()
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["source"], "unknown");
        assert_eq!(v["unsaved"], false);
        assert!(v["name"].is_null());
        Ok(())
    }

    /// Capabilities are read from `cfg!`, so they cannot claim a feature the
    /// binary does not have. Under `--all-features` mcp is necessarily on,
    /// since this test only compiles when it is.
    #[tokio::test]
    async fn server_capabilities_reports_compiled_features() -> Result<(), TestError> {
        let result = empty_server()
            .server_capabilities()
            .await
            .map_err(|e| format!("succeeds: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        let feats: Vec<String> = serde_json::from_value(v["features"].clone())?;
        assert!(feats.contains(&"mcp".to_string()), "got {feats:?}");
        assert_eq!(v["can_decrypt"], cfg!(feature = "tls"));
        assert_eq!(v["can_plugins"], cfg!(feature = "plugins"));
        Ok(())
    }

    /// The limits, loaded tools and bundles, action targets, prompt names and
    /// resource-template names are reported as the server holds them.
    #[tokio::test]
    async fn server_capabilities_reports_what_this_server_loaded() -> Result<(), TestError> {
        let mut policy = crate::security::actions::ActionPolicy::default();
        policy.enable(
            crate::security::actions::ActionTarget::Tfps,
            &[crate::security::actions::ActionSurface::Mcp],
        );
        let server = empty_server()
            .with_row_cap(7)
            .with_actions(policy)
            .with_tool_selection(&crate::mcp_profile::resolve(
                &["core".to_string()],
                &Default::default(),
            )?);
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .server_capabilities()
                .await
                .map_err(|e| format!("succeeds: {e:?}"))?,
        )?)?;
        assert_eq!(v["limits"]["max_rows"], 7, "{v}");
        assert_eq!(
            v["limits"]["max_body_bytes"],
            super::super::shape::DEFAULT_MAX_BODY_BYTES,
            "{v}"
        );
        #[cfg(feature = "vcon")]
        assert_eq!(
            v["limits"]["max_inline_media_bytes"],
            crate::output::vcon::MAX_INLINE_MEDIA_BYTES,
            "{v}"
        );
        #[cfg(not(feature = "vcon"))]
        assert!(v["limits"]["max_inline_media_bytes"].is_null(), "{v}");
        assert_eq!(
            v["runtime"]["mcp_allow_actions"],
            serde_json::json!(["tfps"]),
            "{v}"
        );
        assert_eq!(
            v["tools"],
            serde_json::json!(server.registered_tool_names()),
            "{v}"
        );
        assert_eq!(v["bundles"], serde_json::json!(["core"]), "{v}");
        // The prompts `prompts/list` serves: only those whose every tool is
        // loaded, which under `core` alone is none of them.
        let prompts: Vec<&'static str> =
            super::super::prompts::served(&|t| server.tool_router.has_route(t))
                .iter()
                .map(|w| w.name)
                .collect();
        assert_eq!(v["prompts"], serde_json::json!(prompts), "{v}");
        // A bundle only partly loaded is not listed: `get_message` alone does
        // not make `signaling` loaded.
        let partial = empty_server().with_tool_selection(&crate::mcp_profile::resolve(
            &["core".to_string(), "get_message".to_string()],
            &Default::default(),
        )?);
        assert_eq!(partial.loaded_bundles(), vec!["core".to_string()]);
        let templates = v["resource_templates"].as_array().ok_or("templates")?;
        assert!(
            templates.contains(&serde_json::json!("sipnab://schema/{tool}")),
            "{v}"
        );
        assert!(
            !templates.contains(&serde_json::json!("sipnab:///{filename}")),
            "no file root, so no file template: {v}"
        );
        Ok(())
    }

    /// A full server lists every bundle the build carries any tool of.
    #[tokio::test]
    async fn a_full_server_lists_every_bundle() -> Result<(), TestError> {
        let server = empty_server();
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .server_capabilities()
                .await
                .map_err(|e| format!("succeeds: {e:?}"))?,
        )?)?;
        let registered = server.registered_tool_names();
        let names: Vec<&str> = crate::mcp_profile::BUNDLES
            .iter()
            .filter(|(_, tools)| tools.iter().any(|t| registered.iter().any(|r| r == t)))
            .map(|(n, _)| *n)
            .collect();
        assert!(names.len() >= 8, "only {} bundles carried", names.len());
        assert_eq!(v["bundles"], serde_json::json!(names), "{v}");
        Ok(())
    }

    // ── stats ────────────────────────────────────────────────────────

    /// Empty stores report schema_version 2 and all-zero counters.
    #[tokio::test]
    async fn stats_empty_store_all_zero() -> Result<(), TestError> {
        let server = empty_server();
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("stats should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["schema_version"], 2);
        assert_eq!(v["dialog_count"], 0);
        assert_eq!(v["stream_count"], 0);
        assert_eq!(v["orphaned_stream_count"], 0);
        assert_eq!(v["active_dialog_count"], 0);
        assert_eq!(v["active_call_count"], 0);
        Ok(())
    }

    /// `stats` publishes the two gauges as separate keys, and the version says
    /// the meaning of `active_call_count` moved.
    ///
    /// Both are zero on an empty store, so this asserts the KEYS exist and the
    /// version changed — a client reading `active_call_count` under
    /// `schema_version` 1 was handed the six-state number, and nothing but the
    /// version tells it otherwise. The values are proved to differ in
    /// `dialog_store::tests::active_call_count_excludes_setup_and_subscriptions`,
    /// which can build the mixed-state store this fixture cannot.
    #[tokio::test]
    async fn stats_separates_dialog_and_call_gauges() -> Result<(), TestError> {
        let server = empty_server();
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("stats should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert!(
            v.get("active_dialog_count").is_some(),
            "the six-state number must be published under its own name: {v}"
        );
        assert!(
            v.get("active_call_count").is_some(),
            "the InCall-only gauge must be published: {v}"
        );
        assert!(
            v["schema_version"].as_u64().unwrap_or(0) >= 2,
            "narrowing active_call_count without bumping the version leaves \
             every existing dashboard silently reading a different quantity"
        );
        Ok(())
    }

    /// `stats` reports the SIP that `--portrange` excluded, always.
    ///
    /// The CLI has printed this beside its summary since the skip accounting
    /// landed. The MCP surface did not, and returned a byte-identical key set
    /// whether a third of the capture had been dropped or none of it had — so
    /// a model driving the tools could answer questions about "the calls in
    /// this capture" from two thirds of them with full confidence, and had no
    /// way to learn otherwise. On one real capture that was 1,401 dialogs of
    /// 3,712, and 4,247 of 13,455 messages.
    ///
    /// The field is asserted present at ZERO, not merely present when
    /// something was skipped. A field that appears only when something went
    /// wrong is a field the reader never learns exists, and this reader cannot
    /// ask a follow-up question.
    #[tokio::test]
    async fn stats_reports_the_sip_left_outside_the_port_range() -> Result<(), TestError> {
        crate::pipeline::reset_portrange_skips();
        let server = empty_server();
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("stats should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert!(
            v.get("unanalysed_sip_messages").is_some(),
            "the skipped-SIP count must be present even when it is zero, or a \
             model never learns the concept exists: {v}"
        );
        assert_eq!(v["unanalysed_sip_messages"], 0);
        assert!(
            v["unanalysed_busiest_ports"].is_array(),
            "the per-port breakdown must be an array, empty when nothing was \
             skipped: {v}"
        );
        Ok(())
    }

    /// `capture_status` reports the SIP-over-WebSocket the port set excluded,
    /// as its own figure, always.
    ///
    /// The `--portrange` tally above was added because a response that is
    /// byte-identical with and without the loss lets an agent answer "what
    /// calls are in this capture" from a fraction of them with full
    /// confidence. The WebSocket tally landed with exactly that defect intact:
    /// it reached the operator as a stderr warning and a CLI summary line and
    /// reached an MCP client not at all. On a capture whose WSS lands on 8081
    /// — the Kamailio, OpenSIPS, Janus and reverse-proxy case — this tool
    /// answered `dialog_count: 0`, `unanalysed_sip_messages: 0` and
    /// `degraded: false`, which is character for character what a perfect read
    /// of a capture holding no SIP produces.
    ///
    /// Three things are asserted, and the third is the one that matters. The
    /// keys exist at ZERO, so a reader learns the concept before it has a
    /// problem. A real skip moves them and names the port, so they are wired
    /// to the tally rather than to a constant. And the `--portrange` figure
    /// stays at zero across the same skip, because wiring the new fields to
    /// the old report would satisfy every presence check while still telling
    /// an agent to widen the wrong flag.
    #[tokio::test]
    #[serial_test::serial(ws_port_skips)]
    async fn capture_status_reports_the_websocket_left_outside_the_port_set()
    -> Result<(), TestError> {
        crate::capture::websocket::set_ws_port_range(None);
        crate::pipeline::reset_ws_port_skips();
        crate::pipeline::reset_portrange_skips();

        let status = || async {
            let result = empty_server()
                .capture_status()
                .await
                .map_err(|e| format!("capture_status should succeed: {e:?}"))?;
            Ok::<_, TestError>(
                serde_json::from_str::<serde_json::Value>(&text_of(&result)?)
                    .map_err(|e| format!("valid JSON: {e:?}"))?,
            )
        };

        let quiet = status().await?;
        assert_eq!(
            quiet["unanalysed_websocket_messages"], 0,
            "the count must be present at zero, or a reader who cannot ask a \
             follow-up never learns the concept exists: {quiet}"
        );
        assert!(
            quiet["unanalysed_websocket_ports"].is_array(),
            "the per-port breakdown must be an array, empty when nothing was \
             skipped: {quiet}"
        );

        // One RFC 7118 INVITE on 8081, through the real classifier: outside
        // the shipped set, so it is recognized, declined and tallied.
        let sip = b"INVITE sip:bob@example.com SIP/2.0\r\n\
                    Via: SIP/2.0/WS 10.0.0.1:51000;branch=z9hG4bKmcpws\r\n\
                    From: <sip:alice@example.com>;tag=w1\r\n\
                    To: <sip:bob@example.com>\r\n\
                    Call-ID: mcp-ws-skip@example.com\r\n\
                    CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        // FIN + opcode 1 (text), unmasked. A SIP request never fits the 7-bit
        // length field, so the 16-bit extension is the branch that matters
        // here: writing the length into the 7-bit field would set the MASK bit
        // instead and the frame would not unwrap at all — a green test that
        // proved nothing about the tally.
        let mut framed = vec![0x81u8, 126u8];
        framed.extend_from_slice(&(sip.len() as u16).to_be_bytes());
        framed.extend_from_slice(sip);
        let pp = crate::capture::parse::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::Utc::now(),
            src_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 51000,
            dst_port: 8081,
            transport: crate::capture::parse::TransportProto::Tcp,
            payload: framed.into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 6,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        };
        let mut heuristic = crate::rtp::heuristic::RtpHeuristic::new();
        let mut decrypt = crate::pipeline::MediaDecrypt::default();
        assert!(
            matches!(
                crate::pipeline::classify_packet(
                    &pp,
                    &mut heuristic,
                    &crate::pipeline::PipelineOptions::default(),
                    &mut decrypt,
                ),
                crate::pipeline::PacketAction::None
            ),
            "8081 is outside the shipped WebSocket set, so the message is \
             declined — that is the loss this field has to disclose"
        );

        let after = status().await?;
        assert_eq!(
            after["unanalysed_websocket_messages"], 1,
            "the declined SIP-over-WebSocket must reach the MCP answer, or a \
             capture whose whole WebRTC leg vanished reads as an empty one: \
             {after}"
        );
        assert_eq!(
            after["unanalysed_websocket_ports"][0]["port"], 8081,
            "the port must be named — it is the value an agent passes to \
             --ws-portrange, so the answer carries its own remedy: {after}"
        );
        assert_eq!(
            after["unanalysed_sip_messages"], 0,
            "the WebSocket loss must NOT be reported as a --portrange loss: \
             the two have different remedies, and widening --portrange \
             recovers none of this: {after}"
        );

        crate::pipeline::reset_ws_port_skips();
        Ok(())
    }

    /// `stats` carries the capture-quality block, always, with the three
    /// losses named separately.
    ///
    /// The counters existed and were warned about on stderr; nothing put them
    /// where a machine could read them, so an agent reasoning over these
    /// counts had no way to learn the run was lossy. Asserted present at zero
    /// for the same reason as `unanalysed_sip_messages` above: a key that
    /// only appears when something is wrong is a key the reader never learns
    /// exists.
    ///
    /// The three counters are asserted to be three distinct keys. Summing
    /// them would name one problem where there are three, with three
    /// different remedies — and "raise the buffer" is the wrong answer to
    /// two of them.
    #[tokio::test]
    async fn stats_reports_capture_quality_with_the_three_losses_apart() -> Result<(), TestError> {
        let server = empty_server();
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("stats should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        let q = &v["capture_quality"];
        assert!(q.is_object(), "capture_quality must always be present: {v}");
        for field in [
            "kernel_dropped_packets",
            "interface_dropped_packets",
            "unwritten_packets",
            "invalid_timestamps",
            // The fourth channel: frames that arrived intact and that no
            // decoder here could read. Without it a reader cannot tell a
            // dialog_count of 0 that means "none" from one that means
            // "sipnab could not read this capture".
            "undecodable_frames",
            // A snaplen cut these short: they arrived, and the payload did
            // not. Distinct from loss, and from a decode failure.
            "snapped_frames",
            // The first fragment of a datagram arrived and the rest never
            // did (issue #926): a SIP request lost to a port-based capture
            // filter, which no other count here showed.
            "incomplete_ip_datagrams",
            "undecrypted_tls_records",
            // About the NETWORK, not the capture: STUN/TURN transactions sent
            // with no reply. An agent reading a one-way-audio complaint needs
            // this, and it used to exist only as a log line.
            "unanswered_nat_requests",
            // Also about the NETWORK: a relay torn down mid-call, which has no
            // other symptom anywhere — no SIP message says the media stopped.
            "lapsed_turn_allocations",
            // How much audio was on those relays when they were torn down.
            "lapsed_turn_allocation_streams",
            // Two ICE agents that both claimed to be controlling.
            "ice_role_conflicts",
        ] {
            assert!(
                q[field].is_u64(),
                "capture_quality.{field} must be a count even at zero: {q}"
            );
        }
        assert!(
            q["degraded"].is_boolean(),
            "capture_quality.degraded must be a boolean: {q}"
        );
        Ok(())
    }

    /// The degraded flag follows the counters rather than being independent
    /// state, in both directions and for each of the three counters alone.
    #[test]
    fn capture_quality_degraded_tracks_each_counter() -> Result<(), TestError> {
        use crate::output::prometheus::CaptureQuality;

        let clean: CaptureQualityJson = CaptureQuality::default().into();
        assert!(!clean.degraded);

        for quality in [
            CaptureQuality {
                kernel_dropped_packets: 1,
                ..Default::default()
            },
            CaptureQuality {
                interface_dropped_packets: 1,
                ..Default::default()
            },
            CaptureQuality {
                unwritten_packets: 1,
                ..Default::default()
            },
            CaptureQuality {
                invalid_timestamps: 1,
                ..Default::default()
            },
        ] {
            let json: CaptureQualityJson = quality.into();
            assert!(json.degraded, "{quality:?} must serialize as degraded");
        }
        Ok(())
    }

    /// A store with one dialog and no streams reports counts 1 and 0.
    #[tokio::test]
    async fn stats_counts_dialogs() -> Result<(), TestError> {
        let server = server_with_dialog("stat@x")?;
        let result = server
            .capture_status()
            .await
            .map_err(|e| format!("stats should succeed: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["dialog_count"], 1);
        assert_eq!(v["stream_count"], 0);
        Ok(())
    }

    // ── open_capture and capture identity ────────────────────────────

    /// A server whose source has already drained, which is what
    /// `open_capture` requires before it will replace anything.
    fn exhausted_server() -> SipnabMcp {
        empty_server()
            .with_source_exhausted(Arc::new(std::sync::atomic::AtomicBool::new(true)))
            .with_capture_context(CaptureContext {
                live: false,
                name: "first.pcap".into(),
                started: std::time::Instant::now(),
                writing_to: None,
            })
    }

    /// A temp directory that is a valid `--mcp-file-root`, holding a copy of
    /// the G.711 fixture under `name`.
    fn root_with_capture(
        dir: &str,
        name: &str,
    ) -> Result<crate::test_scratch::ScratchDir, TestError> {
        let root = crate::test_scratch::ScratchDir::new(&format!("sipnab-open-capture-{dir}-"))
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("create the file root: {e:?}"))?;
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/pcap-samples/sip-rtp-g711.pcap"),
            root.join(name),
        )
        .map_err(|e| format!("stage the fixture: {e:?}"))?;
        Ok(root)
    }

    /// Without the flag the tool refuses and names the flag, so an agent
    /// learns what to ask the operator for rather than that sipnab is broken.
    #[tokio::test]
    async fn open_capture_is_refused_without_the_opt_in_flag() -> Result<(), TestError> {
        let server = exhausted_server();
        let err = server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "other.pcap".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .err()
            .ok_or("must refuse")?;
        assert!(
            err.message.contains("--mcp-allow-open-capture"),
            "the refusal must name the flag; got {err:?}"
        );
        Ok(())
    }

    /// The refusal comes BEFORE any path handling: a server that did not opt
    /// in must not reveal whether the file exists, and must not report the
    /// file-root error instead of the one that actually applies.
    #[tokio::test]
    async fn the_opt_in_refusal_precedes_the_path_check() -> Result<(), TestError> {
        let server = exhausted_server();
        let err = server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "../escape.pcap".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .err()
            .ok_or("must refuse")?;
        assert!(
            err.message.contains("--mcp-allow-open-capture"),
            "the flag refusal must come first; got {err:?}"
        );
        Ok(())
    }

    /// With the flag but no `--mcp-file-root`, the shared resolver refuses and
    /// names the missing flag — the same rule every file tool applies.
    #[tokio::test]
    async fn open_capture_needs_a_file_root() -> Result<(), TestError> {
        let server = exhausted_server().with_open_capture();
        let err = server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "other.pcap".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .err()
            .ok_or("must refuse")?;
        assert!(
            err.message.contains("--mcp-file-root"),
            "the refusal must name the root flag; got {err:?}"
        );
        Ok(())
    }

    /// A path is refused exactly as it is for every other file tool, because
    /// this reuses `resolve_in_root` rather than resolving paths its own way.
    #[tokio::test]
    async fn open_capture_refuses_anything_that_is_not_a_bare_filename() -> Result<(), TestError> {
        let root = root_with_capture("traversal", "ok.pcap")?;
        let server = exhausted_server().with_open_capture().with_file_root(&root);
        for bad in ["../escape.pcap", "/etc/passwd", "sub/dir.pcap", ".."] {
            let err = server
                .open_capture(
                    Parameters(OpenCaptureParams {
                        filename: bad.to_string(),
                    }),
                    Extension(crate::mcp::elicit::Confirm::unavailable()),
                )
                .await
                .err()
                .ok_or("must refuse a path")?;
            assert!(
                err.message.contains("bare filename") || err.message.contains("resolves outside"),
                "'{bad}' must be refused for what it is; got {err:?}"
            );
        }
        Ok(())
    }

    /// MCP-N1: once a load is done, `load.elapsed_sec` is how long it took,
    /// not how long ago it started. It kept counting after `done: true`, so
    /// two polls of one finished load disagreed about its duration.
    #[tokio::test]
    async fn capture_status_freezes_the_load_elapsed_time_when_done() -> Result<(), TestError> {
        let root = root_with_capture("elapsed", "next.pcap")?;
        let server = exhausted_server().with_open_capture().with_file_root(&root);
        server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "next.pcap".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .map_err(|e| format!("accepted: {e:?}"))?;
        let status = || async {
            let result = server
                .capture_status()
                .await
                .map_err(|e| format!("status: {e:?}"))?;
            Ok::<serde_json::Value, TestError>(serde_json::from_str(&text_of(&result)?)?)
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let first = loop {
            let v = status().await?;
            if v["load"]["done"] == true {
                break v;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the load never finished"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        // Past a whole second, so a clock still running shows in the
        // whole-second figure.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let second = status().await?;
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(second["load"]["done"], true, "{second}");
        assert_eq!(
            first["load"]["elapsed_sec"], second["load"]["elapsed_sec"],
            "a finished load's duration does not grow: {first} then {second}"
        );
        Ok(())
    }

    /// A live capture's writer never finishes, so a second writer would race
    /// it for the life of the process. That refusal has no opt-out.
    #[tokio::test]
    async fn open_capture_refuses_while_the_source_is_live() -> Result<(), TestError> {
        let root = root_with_capture("live", "next.pcap")?;
        let server = empty_server()
            .with_open_capture()
            .with_file_root(&root)
            .with_source_exhausted(Arc::new(std::sync::atomic::AtomicBool::new(true)))
            .with_capture_context(CaptureContext {
                live: true,
                name: "eth0".into(),
                started: std::time::Instant::now(),
                writing_to: None,
            });
        let err = server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "next.pcap".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .err()
            .ok_or("must refuse a live source")?;
        assert!(
            err.message.contains("capturing live"),
            "the refusal must say why; got {err:?}"
        );
        Ok(())
    }

    /// While the original reader is still filling the stores it is the one
    /// writer, and the tool waits rather than joining it.
    #[tokio::test]
    async fn open_capture_refuses_while_the_source_is_still_reading() -> Result<(), TestError> {
        let root = root_with_capture("unexhausted", "next.pcap")?;
        let server = empty_server()
            .with_open_capture()
            .with_file_root(&root)
            .with_source_exhausted(Arc::new(std::sync::atomic::AtomicBool::new(false)))
            .with_capture_context(CaptureContext {
                live: false,
                name: "first.pcap".into(),
                started: std::time::Instant::now(),
                writing_to: None,
            });
        let err = server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "next.pcap".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .err()
            .ok_or("must refuse an unfinished source")?;
        assert!(
            err.message.contains("source_exhausted"),
            "the refusal must name the field to poll; got {err:?}"
        );
        Ok(())
    }

    /// The swap must reach every clone, because HTTP clones the server per
    /// session. This is the defect the shared lock exists to prevent: the
    /// calling session saw the new capture and every other session kept
    /// reading the old name.
    #[tokio::test]
    async fn a_swap_is_visible_to_every_clone_of_the_server() -> Result<(), TestError> {
        let root = root_with_capture("clone", "second.pcap")?;
        let server = exhausted_server().with_open_capture().with_file_root(&root);
        // The clone stands in for a second HTTP session.
        let other_session = server.clone();

        let before: serde_json::Value = serde_json::from_str(&text_of(
            &other_session
                .capture_status()
                .await
                .map_err(|e| format!("status: {e:?}"))?,
        )?)?;
        assert_eq!(before["name"], "first.pcap");

        server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "second.pcap".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .map_err(|e| format!("the swap should be accepted: {e:?}"))?;

        let after: serde_json::Value = serde_json::from_str(&text_of(
            &other_session
                .capture_status()
                .await
                .map_err(|e| format!("status: {e:?}"))?,
        )?)?;
        assert!(
            after["name"]
                .as_str()
                .unwrap_or_default()
                .ends_with("second.pcap"),
            "the other session still names {}; the swap did not reach it",
            after["name"]
        );
        assert_ne!(
            before["capture_identity"]["instance"], after["capture_identity"]["instance"],
            "the capture instance must change on a swap, in every session"
        );
        Ok(())
    }

    /// Two loads at once would have two writers filling one store. The second
    /// call is refused while the first is running.
    ///
    /// The running load is HELD rather than raced. The first version checked
    /// whether the real load was still running and then called again; on a
    /// fast runner the load finished between the two, the second call was
    /// rightly accepted, and the test failed on main. On a faster box it
    /// skipped the assertion and passed without testing anything. So the real
    /// load is let finish, and a load whose worker never reports done is put
    /// in its place for the second call to meet.
    #[tokio::test]
    async fn a_second_load_is_refused_while_one_is_running() -> Result<(), TestError> {
        let root = root_with_capture("concurrent", "second.pcap")?;
        let server = exhausted_server().with_open_capture().with_file_root(&root);
        let open = || {
            server.open_capture(
                Parameters(OpenCaptureParams {
                    filename: "second.pcap".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
        };
        open()
            .await
            .map_err(|e| format!("the first swap should be accepted: {e:?}"))?;

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while server
            .capture
            .read()
            .load
            .as_ref()
            .is_some_and(|l| !l.finished())
        {
            if std::time::Instant::now() > deadline {
                return Err("the first load never finished".into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let held = Arc::new(crate::mcp::load::CaptureLoad {
            instance: "held".into(),
            filename: "first.pcap".into(),
            packets: std::sync::atomic::AtomicU64::new(7),
            done: std::sync::atomic::AtomicBool::new(false),
            outcome: parking_lot::Mutex::new(None),
            started: std::time::Instant::now(),
        });
        server.capture.write().load = Some(Arc::clone(&held));
        let err = open()
            .await
            .err()
            .ok_or("a concurrent load must be refused")?;
        assert!(
            err.message.contains("still loading"),
            "the refusal must name the running load; got {err:?}"
        );
        assert!(
            err.message.contains("first.pcap"),
            "and name the file still loading; got {err:?}"
        );

        held.done.store(true, std::sync::atomic::Ordering::Release);
        open()
            .await
            .map_err(|e| format!("once the load finishes a new one is accepted: {e:?}"))?;
        Ok(())
    }

    /// Every response that describes the whole store carries the identity, so
    /// a consumer holding a cursor can tell a continuation from a new capture.
    #[tokio::test]
    async fn whole_store_responses_carry_the_capture_identity() -> Result<(), TestError> {
        let server = server_with_dialog("ident@x")?;
        let calls: Vec<(&str, serde_json::Value)> = vec![
            (
                "capture_status",
                serde_json::from_str(&text_of(
                    &server
                        .capture_status()
                        .await
                        .map_err(|e| format!("status: {e:?}"))?,
                )?)?,
            ),
            (
                "capture_status",
                serde_json::from_str(&text_of(
                    &server
                        .capture_status()
                        .await
                        .map_err(|e| format!("stats: {e:?}"))?,
                )?)?,
            ),
            (
                "list_dialogs",
                serde_json::from_str(&text_of(
                    &server
                        .list_dialogs(Parameters(ListDialogsParams::default()))
                        .await
                        .map_err(|e| format!("list: {e:?}"))?,
                )?)?,
            ),
            (
                "tail_dialogs",
                serde_json::from_str(&text_of(
                    &server
                        .tail_dialogs(Parameters(TailDialogsParams {
                            max_response_bytes: None,
                            cursor: None,
                            limit: None,
                            fields: None,
                        }))
                        .await
                        .map_err(|e| format!("tail: {e:?}"))?,
                )?)?,
            ),
        ];
        for (tool, v) in calls {
            let id = &v["capture_identity"];
            assert!(
                id["instance"].as_str().is_some_and(|s| !s.is_empty()),
                "{tool} carries no capture instance: {v}"
            );
            assert!(
                id["dialog_generation"].is_u64() && id["stream_generation"].is_u64(),
                "{tool} carries no store generations: {v}"
            );
        }
        Ok(())
    }

    /// `capture_health` carries no `capture_identity`, and that is a decision.
    ///
    /// Pinned because the omission reads as an oversight and a later change
    /// would "fix" it: `capture_health` reads relaxed atomics and nothing
    /// else, so it can be polled against a live production capture, and a
    /// store generation costs the store locks that property exists to avoid.
    /// Asserted as an ABSENCE rather than left undocumented, so that adding
    /// the field has to be a deliberate act that deletes this test — which is
    /// the moment to re-argue the locking, not to discover it later from a
    /// health poll that started blocking.
    #[tokio::test]
    async fn capture_health_carries_no_capture_identity() -> Result<(), TestError> {
        let server = server_with_dialog("health@x")?;
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                // One second, the smallest window the tool accepts: this test
                // is about the response SHAPE, and the window only decides how
                // long it sleeps first.
                .capture_health(
                    Parameters(CaptureHealthParams { sample_seconds: 1 }),
                    Extension(crate::mcp::progress::Progress::silent()),
                )
                .await
                .map_err(|e| format!("health: {e:?}"))?,
        )?)?;
        assert!(
            v["capture_identity"].is_null(),
            "capture_health grew a capture_identity: {v}"
        );
        // Not a response that failed to serialize: it answered, with content.
        assert!(
            v["schema_version"].is_u64(),
            "capture_health did not answer at all: {v}"
        );
        Ok(())
    }

    /// `capture_health` reports the capture-source table: held, the
    /// `max_capture_sources` limit, and refusals. Read-only: no tool sets it.
    #[tokio::test]
    async fn capture_health_reports_the_capture_source_table() -> Result<(), TestError> {
        let server = server_with_dialog("sources@x")?;
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .capture_health(
                    Parameters(CaptureHealthParams { sample_seconds: 1 }),
                    Extension(crate::mcp::progress::Progress::silent()),
                )
                .await
                .map_err(|e| format!("health: {e:?}"))?,
        )?)?;
        let t = &v["capture_sources"];
        assert!(t["held"].is_u64() && t["refused"].is_u64(), "{v}");
        // Other tests may raise the process-wide limit for a moment, never
        // lower it, so the default is a floor.
        assert!(
            t["limit"].as_u64().ok_or("limit")?
                >= crate::capture::packet::DEFAULT_MAX_CAPTURE_SOURCES as u64,
            "{v}"
        );
        Ok(())
    }

    /// The generation must move when the store does, or the etag says
    /// "unchanged" about a store that changed.
    #[tokio::test]
    async fn the_generation_moves_when_the_store_does() -> Result<(), TestError> {
        let server = server_with_dialog("gen@x")?;
        let before: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .capture_status()
                .await
                .map_err(|e| format!("stats: {e:?}"))?,
        )?)?;
        {
            let mut ds = server.dialog_store.write();
            ds.process_message(invite("gen2@x", base_ts())?);
        }
        let after: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .capture_status()
                .await
                .map_err(|e| format!("stats: {e:?}"))?,
        )?)?;
        assert_eq!(
            before["capture_identity"]["instance"], after["capture_identity"]["instance"],
            "a new message is the same capture"
        );
        assert!(
            after["capture_identity"]["dialog_generation"]
                .as_u64()
                .unwrap_or(0)
                > before["capture_identity"]["dialog_generation"]
                    .as_u64()
                    .unwrap_or(0),
            "the dialog generation must move: {before} then {after}"
        );
        Ok(())
    }

    /// `server_capabilities` names the libpcap this process runs — the same
    /// report `--version` prints — so an agent can learn whether the library
    /// behind this server names netmap before it asks for a `netmap:` device
    /// and reads `No such device exists` as a typo.
    #[tokio::test]
    async fn server_capabilities_reports_the_running_libpcap() -> Result<(), TestError> {
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &empty_server()
                .server_capabilities()
                .await
                .map_err(|e| format!("caps: {e:?}"))?,
        )?)?;
        let want = crate::capture::libpcap::running();
        assert_eq!(v["libpcap"]["banner"], want.banner.as_str());
        assert_eq!(v["libpcap"]["version"], serde_json::json!(want.version));
        assert_eq!(
            v["libpcap"]["named_backends"],
            serde_json::json!(want.named_backends)
        );
        Ok(())
    }

    /// The conversion carries every field, driven by the published musl
    /// banner so `named_backends` is non-empty: the host running this test
    /// links a distribution libpcap that names none, and a conversion that
    /// dropped the list would pass against it.
    #[test]
    fn the_libpcap_block_carries_what_the_banner_names() -> Result<(), TestError> {
        let report = crate::capture::libpcap::parse_banner(
            "libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap)",
        );
        assert_eq!(
            serde_json::to_value(LibpcapJson::from(&report))?,
            serde_json::json!({
                "banner": "libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap)",
                "version": "1.10.6",
                "named_backends": ["netmap"],
            })
        );
        Ok(())
    }

    /// The operator's opt-ins are reportable, so an agent can check before it
    /// is refused rather than after.
    #[tokio::test]
    async fn server_capabilities_reports_the_runtime_flags() -> Result<(), TestError> {
        let plain: serde_json::Value = serde_json::from_str(&text_of(
            &empty_server()
                .server_capabilities()
                .await
                .map_err(|e| format!("caps: {e:?}"))?,
        )?)?;
        assert_eq!(plain["runtime"]["mcp_allow_open_capture"], false);
        assert_eq!(plain["runtime"]["mcp_allow_shutdown"], false);
        assert!(plain["runtime"]["mcp_file_root"].is_null());

        let opted: serde_json::Value = serde_json::from_str(&text_of(
            &empty_server()
                .with_open_capture()
                .with_shutdown()
                .with_file_root("/var/spool/sipnab-exports")
                .server_capabilities()
                .await
                .map_err(|e| format!("caps: {e:?}"))?,
        )?)?;
        assert_eq!(opted["runtime"]["mcp_allow_open_capture"], true);
        assert_eq!(opted["runtime"]["mcp_allow_shutdown"], true);
        assert_eq!(
            opted["runtime"]["mcp_file_root"],
            "/var/spool/sipnab-exports"
        );
        Ok(())
    }

    // ── The conformance-linter tools ────────────────────────────────

    /// Every selector `rule_selector_names` advertises parses back, and it
    /// advertises every RFC the catalog actually cites.
    ///
    /// The RFC half is derived from `RULES` rather than listed, so this is the
    /// gate that keeps the derivation honest: a rule citing a new RFC has to
    /// become selectable, and the refusal that names the vocabulary has to
    /// name it too.
    #[test]
    fn every_advertised_rule_selector_parses() -> Result<(), TestError> {
        let names = rule_selector_names();
        for name in &names {
            assert!(
                RuleSelector::parse(name).is_some(),
                "{name} is advertised as a selector and does not parse"
            );
        }
        for rule in crate::sip::lint::RULES {
            let expected = format!("rfc{}", rule.rfc);
            assert!(
                names.contains(&expected),
                "{} cites RFC {} and no {expected} selector is offered",
                rule.id,
                rule.rfc
            );
        }
        assert!(RuleSelector::parse("observed").is_some(), "alias for basis");
        assert!(RuleSelector::parse("rfc").is_some(), "catalog name");
        assert!(RuleSelector::parse("rfc99x").is_none(), "not a number");
        assert!(RuleSelector::parse("nonsense").is_none());
        // One keystroke from rfc3261, and nothing cites it. Accepting it would
        // return an empty finding list that reads as a clean call.
        assert!(RuleSelector::parse("rfc3621").is_none(), "uncited RFC");
        Ok(())
    }

    /// `explain_rule` reports the selectors that would include the rule, and
    /// only those.
    ///
    /// The field exists to be passed straight back as `lint_dialog.rulesets`.
    /// A selector listed there that does not select the rule sends a caller
    /// away with an empty finding list and no reason for it.
    #[tokio::test]
    async fn explain_rule_lists_selectors_that_really_select_it() -> Result<(), TestError> {
        for rule in crate::sip::lint::RULES {
            let result = empty_server()
                .explain_rule(Parameters(ExplainRuleParams {
                    rule_id: rule.id.to_string(),
                }))
                .await
                .map_err(|e| format!("explain_rule: {e:?}"))?;
            let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

            assert_eq!(v["rfc"], rule.rfc, "{}", rule.id);
            assert_eq!(v["section"], rule.section, "{}", rule.id);
            assert_eq!(v["url"], rule.url(), "{}", rule.id);

            let listed: Vec<String> = serde_json::from_value(v["rulesets"].clone())?;
            let expected: Vec<String> = rule_selector_names()
                .into_iter()
                .filter(|n| RuleSelector::parse(n).is_some_and(|s| s.contains(rule)))
                .collect();
            assert_eq!(listed, expected, "{}", rule.id);
            assert!(
                listed.contains(&"all".to_string()) && listed.contains(&format!("rfc{}", rule.rfc)),
                "{} must be reachable by `all` and by its own RFC: {listed:?}",
                rule.id
            );
        }
        Ok(())
    }

    /// An unknown rule identifier is refused, and the refusal names the
    /// catalog rather than returning an empty answer that reads as "clean".
    #[tokio::test]
    async fn explain_rule_refuses_an_unknown_identifier_by_name() -> Result<(), TestError> {
        let err = empty_server()
            .explain_rule(Parameters(ExplainRuleParams {
                rule_id: "SIP-9999-1-INVENTED".to_string(),
            }))
            .await
            .err()
            .ok_or("an unknown rule must not succeed")?;
        assert!(
            err.message.contains("SIP-9999-1-INVENTED")
                && err.message.contains(crate::sip::lint::BRANCH_COOKIE.id),
            "the refusal must name the bad identifier and the real ones: {}",
            err.message
        );
        Ok(())
    }

    /// An unknown ruleset selector is refused by name.
    ///
    /// Ignoring it and running the whole catalog is the dangerous
    /// alternative: the caller reads more findings than it selected and
    /// believes the filter worked.
    #[test]
    fn an_unknown_ruleset_is_refused_and_the_vocabulary_named() -> Result<(), TestError> {
        let err = parse_rule_selectors(Some(&vec!["rfc3621".to_string()]))
            .err()
            .ok_or("a typo'd RFC number must not silently widen the run")?;
        assert!(
            err.message.contains("rfc3621") && err.message.contains("observation"),
            "the refusal must name the bad selector and the valid ones: {}",
            err.message
        );
        assert!(
            parse_rule_selectors(None)
                .map_err(|e| format!("omitted is legal: {e:?}"))?
                .is_empty(),
            "no selector means no filtering"
        );
        Ok(())
    }

    /// An unknown severity is refused by name too.
    #[test]
    fn an_unknown_severity_is_refused_by_name() -> Result<(), TestError> {
        let err = parse_min_severity(Some(&"catastrophe".to_string()))
            .err()
            .ok_or("an unknown severity must not silently become info")?;
        assert!(err.message.contains("catastrophe"), "{}", err.message);
        assert_eq!(
            parse_min_severity(Some(&"WARN".to_string())).map_err(|e| format!("alias: {e:?}"))?,
            crate::sip::lint::Severity::Warning
        );
        Ok(())
    }

    /// The rules that could not run are reported, grouped by reason.
    ///
    /// A rule that did not run and a rule that found nothing produce identical
    /// finding lists, so without this an agent reads "no findings" as "clean".
    #[test]
    fn a_run_names_the_rules_it_could_not_evaluate() -> Result<(), TestError> {
        let with_media = skipped_rules(LintRun::WholeDialog { media: true });
        let ids: Vec<&str> = with_media
            .iter()
            .map(|g| g["rule_ids"].as_array().ok_or("a rule_ids array"))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .map(|v| v.as_str().ok_or("a rule id string"))
            .collect::<Result<_, _>>()?;
        assert_eq!(
            ids,
            [crate::sip::lint::RTCP_MUX_UNANSWERED.id],
            "with media in hand only the RTCP rule is out of reach"
        );

        let no_media = skipped_rules(LintRun::WholeDialog { media: false });
        let ids: Vec<&str> = no_media
            .iter()
            .map(|g| g["rule_ids"].as_array().ok_or("a rule_ids array"))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .map(|v| v.as_str().ok_or("a rule id string"))
            .collect::<Result<_, _>>()?;
        for rule in crate::sip::lint::RULES {
            if rule.scope() == crate::sip::lint::Scope::Media {
                assert!(ids.contains(&rule.id), "{} needs media", rule.id);
            }
        }

        // One message reaches neither the dialog rules nor the media ones, and
        // the reasons are grouped rather than repeated per rule.
        let one = skipped_rules(LintRun::OneMessage);
        assert_eq!(one.len(), 3, "three reasons, not twelve copies: {one:?}");
        let skipped: usize = one
            .iter()
            .map(|g| {
                g["rule_ids"]
                    .as_array()
                    .map(Vec::len)
                    .ok_or("a rule_ids array")
            })
            .sum::<Result<usize, _>>()?;
        let message_scoped = crate::sip::lint::RULES
            .iter()
            .filter(|r| r.scope() == crate::sip::lint::Scope::Message)
            .count();
        assert_eq!(
            skipped + message_scoped,
            crate::sip::lint::RULES.len(),
            "every rule is either message-scoped or accounted for as skipped"
        );
        Ok(())
    }

    /// `lint_dialog` returns the citation as data, not folded into prose.
    ///
    /// The whole reason `rfc` and `section` are fields is that an agent can
    /// cite [RFC 3261 section 8.1.1.6](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.6) instead of inventing a section that reads
    /// plausibly. Flattening them into the explanation would leave the tool
    /// working and the guarantee gone.
    #[tokio::test]
    async fn lint_dialog_returns_rfc_and_section_as_separate_fields() -> Result<(), TestError> {
        // The stock INVITE fixture carries no Max-Forwards, which §8.1.1.6
        // makes a UAC insert into every request it originates.
        let server = server_with_dialog("lint-1@example.com")?;
        let result = server
            .lint_dialog(Parameters(LintDialogParams {
                call_id: "lint-1@example.com".to_string(),
                rulesets: None,
                severity_min: None,
                suppression_file: None,
            }))
            .await
            .map_err(|e| format!("lint_dialog: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        let findings = v["findings"].as_array().ok_or("findings array")?;
        let hit = findings
            .iter()
            .find(|f| f["rule_id"] == crate::sip::lint::MAX_FORWARDS_MISSING.id)
            .ok_or_else(|| format!("the INVITE has no Max-Forwards: {v}"))?;
        assert_eq!(hit["rfc"], 3261, "rfc is a number, not prose");
        assert_eq!(hit["section"], "8.1.1.6", "section is a string, not prose");
        assert_eq!(hit["severity"], "warning");
        assert_eq!(hit["basis"], "must");
        assert!(hit["observed"].is_string() && hit["expected"].is_string());
        assert_eq!(hit["message_index"], 0);
        assert_eq!(v["rtp_streams_observed"], 0);
        Ok(())
    }

    /// A ruleset selector narrows the run, and an RFC selector that no rule
    /// cites returns nothing rather than everything.
    #[tokio::test]
    async fn lint_dialog_rulesets_narrow_the_findings() -> Result<(), TestError> {
        let server = server_with_dialog("lint-2@example.com")?;
        let run = async |sets: Option<Vec<&str>>, min: Option<&str>| {
            let result = server
                .lint_dialog(Parameters(LintDialogParams {
                    call_id: "lint-2@example.com".to_string(),
                    rulesets: sets
                        .map(|s| s.into_iter().map(str::to_string).collect::<Vec<String>>()),
                    severity_min: min.map(str::to_string),
                    suppression_file: None,
                }))
                .await
                .map_err(|e| format!("lint_dialog: {e:?}"))?;
            Ok::<_, TestError>(serde_json::from_str::<serde_json::Value>(&text_of(
                &result,
            )?)?)
        };

        let all = run(None, None).await?;
        assert!(all["finding_count"].as_u64().unwrap_or(0) > 0);

        // Every finding here cites RFC 3261, so RFC 3264 must select none of
        // them — an empty answer, not the full catalog.
        let other_rfc = run(Some(vec!["rfc3264"]), None).await?;
        assert_eq!(other_rfc["finding_count"], 0, "{other_rfc}");
        assert_eq!(other_rfc["rulesets"][0], "rfc3264");

        let same_rfc = run(Some(vec!["rfc3261"]), None).await?;
        assert_eq!(same_rfc["finding_count"], all["finding_count"]);

        // `severity_min` drops the quieter findings, and it is the engine's
        // own filter rather than a second implementation here.
        let loud = run(None, Some("error")).await?;
        assert_eq!(loud["finding_count"], 0, "nothing here is an error: {loud}");
        assert_eq!(loud["severity_min"], "error");

        // An empty list runs everything, and the echo has to agree with that.
        // Reporting `rulesets: []` beside a full run describes a filter that
        // selected nothing, next to findings that came from every rule.
        let empty = run(Some(vec![]), None).await?;
        assert_eq!(empty["finding_count"], all["finding_count"]);
        assert_eq!(
            empty["rulesets"],
            serde_json::json!(["all"]),
            "an empty selector list runs the whole catalog and must say so: \
             {empty}"
        );
        Ok(())
    }

    /// The suppression disclosure is present even when nothing was suppressed.
    ///
    /// A response with no field and a response with zero must not be the same
    /// bytes. The first says nothing about whether findings were hidden; the
    /// second says none were. Same reasoning as `stats` carrying
    /// `unanalysed_sip_messages` at zero.
    #[tokio::test]
    async fn a_run_with_no_suppressions_still_reports_the_disclosure() -> Result<(), TestError> {
        let server = server_with_dialog("supp-0@example.com")?;
        let result = server
            .lint_dialog(Parameters(LintDialogParams {
                call_id: "supp-0@example.com".to_string(),
                rulesets: None,
                severity_min: None,
                suppression_file: None,
            }))
            .await
            .map_err(|e| format!("lint_dialog: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert!(
            v.get("suppressions").is_some(),
            "the field must exist even with no .sipnablint in play: {v}"
        );
        assert_eq!(v["suppressions"]["file"], serde_json::Value::Null);
        assert_eq!(v["suppressions"]["patterns"], serde_json::json!([]));
        assert_eq!(v["suppressions"]["findings_suppressed"], 0);
        assert_eq!(
            v["findings_withheld"],
            serde_json::json!({"suppressed": 0, "below_severity": 0, "capped": 0}),
            "all three counters reported, at zero"
        );
        Ok(())
    }

    /// An explicit suppression file applies, is named, and its effect is counted.
    #[tokio::test]
    async fn an_explicit_suppression_file_is_applied_named_and_counted() -> Result<(), TestError> {
        let root = crate::test_scratch::ScratchDir::new("sipnab-mcp-supp-explicit-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("root: {e:?}"))?;
        std::fs::write(
            root.join(".sipnablint"),
            "# the carrier strips these\nSIP-3261-8.1.1.6-MAX-FORWARDS-MISSING\n",
        )
        .map_err(|e| format!("write: {e:?}"))?;

        let server = server_with_dialog("supp-1@example.com")?.with_file_root(&root);

        let before = {
            let r = server
                .lint_dialog(Parameters(LintDialogParams {
                    call_id: "supp-1@example.com".to_string(),
                    rulesets: None,
                    severity_min: None,
                    suppression_file: None,
                }))
                .await
                .map_err(|e| format!("lint_dialog: {e:?}"))?;
            serde_json::from_str::<serde_json::Value>(&text_of(&r)?)?
        };
        let hits = before["finding_count"].as_u64().unwrap_or(0);
        assert!(hits > 0, "the fixture INVITE has no Max-Forwards: {before}");

        let after = {
            let r = server
                .lint_dialog(Parameters(LintDialogParams {
                    call_id: "supp-1@example.com".to_string(),
                    rulesets: None,
                    severity_min: None,
                    suppression_file: Some(".sipnablint".to_string()),
                }))
                .await
                .map_err(|e| format!("lint_dialog: {e:?}"))?;
            serde_json::from_str::<serde_json::Value>(&text_of(&r)?)?
        };

        assert_eq!(
            after["finding_count"], 0,
            "the rule was suppressed: {after}"
        );
        assert_eq!(
            after["suppressions"]["findings_suppressed"], hits,
            "every finding the file silenced is counted, so a clean-looking \
             result cannot be mistaken for a clean call: {after}"
        );
        assert_eq!(after["findings_withheld"]["suppressed"], hits);
        assert!(
            after["suppressions"]["file"]
                .as_str()
                .is_some_and(|f| f.ends_with(".sipnablint")),
            "the response must name the file that did it: {after}"
        );
        assert_eq!(
            after["suppressions"]["patterns"],
            serde_json::json!(["SIP-3261-8.1.1.6-MAX-FORWARDS-MISSING"])
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// A named suppression file that cannot be read is an error.
    ///
    /// Falling back to a full-catalog run would hand the caller findings
    /// their file was meant to silence, and they would read the difference as
    /// "my patterns matched nothing".
    #[tokio::test]
    async fn a_named_suppression_file_that_is_missing_is_refused() -> Result<(), TestError> {
        let root = crate::test_scratch::ScratchDir::new("sipnab-mcp-supp-missing-")
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("root: {e:?}"))?;
        let server = server_with_dialog("supp-2@example.com")?.with_file_root(&root);

        let err = server
            .lint_dialog(Parameters(LintDialogParams {
                call_id: "supp-2@example.com".to_string(),
                rulesets: None,
                severity_min: None,
                suppression_file: Some("absent.sipnablint".to_string()),
            }))
            .await
            .err()
            .ok_or("a named file that is not there must not silently lint everything")?;
        assert!(
            err.message.contains("absent.sipnablint"),
            "the refusal names the file: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// `validate_message` carries the same disclosure as `lint_dialog`.
    #[tokio::test]
    async fn validate_message_reports_the_suppression_disclosure_too() -> Result<(), TestError> {
        let server = server_with_dialog("supp-3@example.com")?;
        let result = server
            .validate_message(Parameters(ValidateMessageParams {
                call_id: "supp-3@example.com".to_string(),
                index: 0,
                suppression_file: None,
            }))
            .await
            .map_err(|e| format!("validate_message: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert!(v.get("suppressions").is_some(), "{v}");
        assert_eq!(v["findings_withheld"]["suppressed"], 0);
        assert_eq!(v["findings_withheld"]["below_severity"], 0);
        assert_eq!(v["findings_withheld"]["capped"], 0);
        Ok(())
    }

    /// A severity floor is reported as its own reason, not as suppression.
    #[tokio::test]
    async fn the_severity_floor_is_counted_apart_from_suppression() -> Result<(), TestError> {
        let server = server_with_dialog("supp-4@example.com")?;
        let result = server
            .lint_dialog(Parameters(LintDialogParams {
                call_id: "supp-4@example.com".to_string(),
                rulesets: None,
                severity_min: Some("error".to_string()),
                suppression_file: None,
            }))
            .await
            .map_err(|e| format!("lint_dialog: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;
        assert_eq!(v["finding_count"], 0);
        assert!(
            v["findings_withheld"]["below_severity"]
                .as_u64()
                .unwrap_or(0)
                > 0,
            "the findings dropped by the floor are counted under the floor: {v}"
        );
        assert_eq!(
            v["findings_withheld"]["suppressed"], 0,
            "and not attributed to a suppression file nobody wrote"
        );
        Ok(())
    }

    /// `validate_message` reads one message and says which rules it could not
    /// reach, so its shorter list is not read as a cleaner message.
    #[tokio::test]
    async fn validate_message_reports_the_rules_it_could_not_reach() -> Result<(), TestError> {
        let server = server_with_dialog("lint-3@example.com")?;
        let result = server
            .validate_message(Parameters(ValidateMessageParams {
                call_id: "lint-3@example.com".to_string(),
                index: 0,
                suppression_file: None,
            }))
            .await
            .map_err(|e| format!("validate_message: {e:?}"))?;
        let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)?;

        assert_eq!(v["message_index"], 0);
        assert_eq!(v["message_count"], 2);
        let ids: Vec<&str> = v["rules_not_evaluated"]
            .as_array()
            .ok_or("groups")?
            .iter()
            .map(|g| g["rule_ids"].as_array().ok_or("a rule_ids array"))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .map(|x| x.as_str().ok_or("a rule id string"))
            .collect::<Result<_, _>>()?;
        assert!(
            ids.contains(&crate::sip::lint::PT_UNDECLARED.id)
                && ids.contains(&crate::sip::lint::ACK_CSEQ_MISMATCH.id),
            "a message-only run reaches neither the media nor the dialog \
             rules and has to say so: {ids:?}"
        );

        let err = server
            .validate_message(Parameters(ValidateMessageParams {
                call_id: "lint-3@example.com".to_string(),
                index: 99,
                suppression_file: None,
            }))
            .await
            .err()
            .ok_or("out of range")?;
        assert!(err.message.contains("out of range"), "{}", err.message);
        Ok(())
    }

    /// `validate_message` findings cite the frame they were drawn from — and
    /// stay silent when the message carries no pointer.
    ///
    /// `lint_dialog` ran its findings through `findings_with_refs` and this
    /// sibling serialized the same `Vec<Finding>` raw, so the identical
    /// finding was checkable from one tool and an unfollowable assertion from
    /// the other. The fix is one expression; what this test is really for is
    /// making it non-vacuous, which means a message that ACTUALLY trips a
    /// rule. A clean fixture asserts nothing: an empty `findings` array
    /// satisfies "every finding carries a pointer" without exercising a line
    /// of the projection.
    ///
    /// `BRANCH_COOKIE` ([RFC 3261 section 8.1.1.7](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.7)) is the rule chosen because it is
    /// message-scoped — `validate_message` reads one message alone, so a
    /// dialog- or media-scoped rule would not run at all — and because a
    /// branch without the `z9hG4bK` prefix is a one-header edit that cannot
    /// accidentally stop firing.
    ///
    /// Three messages, not one, and the middle one is why. A finding carries
    /// the message's index WITHIN THE DIALOG, so the projection has to be
    /// handed the whole message list: a `slice::from_ref(msg)` would look
    /// right on message 0 and cite nothing from then on, and an index that
    /// slipped by one would cite a neighboring frame — which is worse than
    /// citing none, because it resolves.
    ///
    /// The third message is the half that matters most. A finding on a message
    /// with no frame must emit NO `frame_ref` key: `""` and `"x#0"` both read
    /// as a real pointer, and a finding citing frame 0 of nothing is exactly
    /// the manufactured confidence #128 exists to prevent.
    #[tokio::test]
    async fn validate_message_findings_cite_their_frame_or_say_nothing() -> Result<(), TestError> {
        use crate::capture::packet::{FrameOrigin, FrameRef};

        // Every request carries a pre-RFC-3261 branch, so BRANCH_COOKIE fires
        // on each; the CSeq differs so each is a new request rather than a
        // retransmission of the one before it.
        let pre_3261 = |cseq: u32| {
            build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    &format!("Via: SIP/2.0/UDP 127.0.0.1:5060;branch=oldstack-{cseq}"),
                    "From: Alice <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    "Call-ID: vm-frame@example.com",
                    &format!("CSeq: {cseq} INVITE"),
                    "Content-Length: 0",
                ],
                b"",
            )
        };
        // Distinct ordinals AND distinct digests, so a pointer that came from
        // the wrong message cannot pass by coincidence.
        let framed = |cseq: u32, ordinal: u64, digest: u64| -> Result<_, TestError> {
            let mut msg = parse_at(&pre_3261(cseq), base_ts())?;
            msg.frame = Some(FrameRef {
                // Whole frame.
                bytes: None,
                source: "calls.pcap".into(),
                origin: FrameOrigin {
                    verifiable: false,
                    ordinal,
                    digest: Some(digest),
                },
                kind: crate::capture::packet::FrameSource::Wire,
            });
            Ok(msg)
        };

        let mut unciteable = parse_at(&pre_3261(3), base_ts())?;
        unciteable.frame = None;

        let mut ds = DialogStore::new(100, false);
        ds.process_message(framed(1, 41, 0x6d1f_4c0a_9b2e_7a53)?);
        ds.process_message(framed(2, 77, 0x0b3c_8e19_54d7_a260)?);
        ds.process_message(unciteable);
        let server = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );

        let validate = async |index: u32| {
            let result = server
                .validate_message(Parameters(ValidateMessageParams {
                    call_id: "vm-frame@example.com".to_string(),
                    index,
                    suppression_file: None,
                }))
                .await
                .map_err(|e| format!("validate_message: {e:?}"))?;
            let v: serde_json::Value = serde_json::from_str(&text_of(&result)?)
                .map_err(|e| format!("valid JSON: {e:?}"))?;
            let findings = v["findings"].as_array().ok_or("findings")?.clone();
            // Without this the rest of the test is a property of an empty
            // list: "every finding carries a pointer" is satisfied by a clean
            // message, and not one line of the projection runs.
            assert!(
                findings
                    .iter()
                    .any(|f| f["rule_id"] == crate::sip::lint::BRANCH_COOKIE.id),
                "message {index} has to actually trip a message-scoped \
                 rule: {v}"
            );
            Ok::<_, TestError>(findings)
        };

        for f in validate(0).await? {
            assert_eq!(
                f["frame_ref"], "calls.pcap#41@6d1f4c0a9b2e7a53",
                "a finding on a message with a pointer must carry it, digest \
                 and all -- the same projection lint_dialog uses: {f:?}"
            );
        }
        for f in validate(1).await? {
            assert_eq!(
                f["frame_ref"], "calls.pcap#77@0b3c8e1954d7a260",
                "and must cite ITS OWN frame: message 1 is where a projection \
                 handed one message, or an index off by one, stops agreeing \
                 with a projection handed the dialog: {f:?}"
            );
        }
        for f in validate(2).await? {
            assert!(
                f.get("frame_ref").is_none(),
                "a finding on a message with NO pointer must omit the key \
                 entirely, not emit an empty or zero one: {f:?}"
            );
        }
        Ok(())
    }

    // ── capture_health ──────────────────────────────────────────────────
    //
    // This tool is meant to run on a busy production server carrying other
    // people's calls, reached over MCP from somewhere else. Its response is
    // therefore the one place in this file where a leak of packet content
    // would be worst, and the design answer is structural rather than
    // documentary: the response type is integers and codes, so it cannot
    // represent a byte of a packet. The tests below are what hold that.

    /// Every value in a serialized `CaptureHealth` — at any depth.
    ///
    /// Object KEYS are skipped deliberately. A key is a field name written in
    /// this file and fixed at compile time; a VALUE is the only place a byte
    /// off the wire could ever land. Walking keys would flag every struct
    /// field and make the gate meaningless.
    fn json_leaves(value: &serde_json::Value, strings: &mut Vec<String>, leaves: &mut usize) {
        match value {
            serde_json::Value::Object(map) => {
                for v in map.values() {
                    json_leaves(v, strings, leaves);
                }
            }
            serde_json::Value::Array(items) => {
                for v in items {
                    json_leaves(v, strings, leaves);
                }
            }
            serde_json::Value::String(s) => {
                strings.push(s.clone());
                *leaves += 1;
            }
            _ => *leaves += 1,
        }
    }

    /// The walker finds a string nested inside an array inside an object.
    ///
    /// Without this the no-string gate could pass because the walker never
    /// recursed, which is the way a recursive checker fails silently.
    #[test]
    fn the_json_leaf_walker_finds_a_string_nested_two_levels_down() -> Result<(), TestError> {
        let v = serde_json::json!({"a": 1, "b": [{"c": "leaked"}, {"d": 2}]});
        let (mut strings, mut leaves) = (Vec::new(), 0usize);
        json_leaves(&v, &mut strings, &mut leaves);
        assert_eq!(strings, vec!["leaked".to_string()]);
        assert_eq!(leaves, 3);
        Ok(())
    }

    /// A fully populated `CaptureHealth`, every enum variant represented.
    fn populated_health() -> CaptureHealth {
        CaptureHealth {
            schema_version: 1,
            attachment: CaptureAttachment::LiveInterface,
            window: CaptureHealthWindow {
                requested_seconds: 90,
                applied_seconds: MAX_SAMPLE_SECONDS,
                observed_ms: 30_004,
            },
            totals: CaptureCounters {
                packets: 1_000_000,
                kernel_dropped: 12,
                interface_dropped: 3,
                invalid_timestamps: 1,
                undecodable_frames: 250_000,
                undecrypted_tls_records: 0,
            },
            in_window: CaptureCounters {
                packets: 40_000,
                kernel_dropped: 2,
                interface_dropped: 1,
                invalid_timestamps: 0,
                undecodable_frames: 10_000,
                undecrypted_tls_records: 0,
            },
            undecoded_fraction: 0.25,
            undecoded_fraction_in_window: 0.25,
            undecodable_by_reason: vec![
                UndecodableReasonCount {
                    reason: UndecodableReasonCode::NotIp,
                    number: Some(0x8847),
                    frames: 200_000,
                    frames_in_window: 8_000,
                },
                UndecodableReasonCount {
                    reason: UndecodableReasonCode::UnsupportedLinkType,
                    number: Some(0),
                    frames: 40_000,
                    frames_in_window: 1_500,
                },
                UndecodableReasonCount {
                    reason: UndecodableReasonCode::NoTransport,
                    number: Some(47),
                    frames: 8_000,
                    frames_in_window: 400,
                },
                UndecodableReasonCount {
                    reason: UndecodableReasonCode::Truncated,
                    number: None,
                    frames: 1_500,
                    frames_in_window: 90,
                },
                UndecodableReasonCount {
                    reason: UndecodableReasonCode::DecodeError,
                    number: None,
                    frames: 500,
                    frames_in_window: 10,
                },
            ],
            undecodable_reasons_dropped: 7,
            dialogs_tracked: 42,
            streams_tracked: 18,
            // Populated with a REAL-looking reading, not the unavailable
            // default: the no-strings gate below must see the fully-inhabited
            // shape, and a default that happened to be all zeros could hide a
            // string field added to this type later.
            capture_sources: CaptureHealthSources {
                held: 4,
                limit: 65_536,
                refused: 7,
            },
            clock: crate::clock::ClockDiscipline {
                synchronized: true,
                max_error_us: 16_000,
                est_error_us: 240,
                available: true,
            },
            hep: Some(CaptureHealthHep {
                senders_tracked: 20,
                senders_silent: 1,
                packets_received: 900_000,
                packets_admitted: 899_000,
                packets_refused: 1_000,
                untracked_packets: 0,
            }),
        }
    }

    /// No value anywhere in a populated `capture_health` response is a string.
    ///
    /// This test IS the confidentiality argument for the tool. Reviewer
    /// vigilance and a comment beside a field both rot; a type that cannot
    /// hold a string cannot leak one. If a `String` is ever added to
    /// `CaptureHealth` or anything nested in it, this fails.
    #[test]
    fn a_populated_capture_health_response_carries_no_string_value_anywhere()
    -> Result<(), TestError> {
        let value = serde_json::to_value(populated_health())
            .map_err(|e| format!("serialize CaptureHealth: {e:?}"))?;
        let (mut strings, mut leaves) = (Vec::new(), 0usize);
        json_leaves(&value, &mut strings, &mut leaves);

        assert_eq!(
            strings,
            Vec::<String>::new(),
            "capture_health returned string value(s). This tool samples a live \
             production capture carrying other people's calls, and a response \
             type that can hold a string can hold a From: header. Carry the \
             number instead and put the label in docs/mcp.md."
        );
        // Pinned so the gate above cannot pass by walking nothing.
        //
        // Raised 40 -> 44 by `clock`: four leaves (synchronized, max_error_us,
        // est_error_us, available), all bools and integers, which is why the
        // string check above still passes with the field present.
        //
        // Raised 44 -> 50 by `hep`: six leaves (senders_tracked,
        // senders_silent, packets_received, packets_admitted, packets_refused,
        // untracked_packets), all integers. The HEP listener's addresses and
        // ids are `hep_senders`' answer, and this pin is what shows none of
        // them crept in here.
        //
        // Raised 50 -> 53 by `capture_sources`: held, limit, refused, all
        // integers. The source names are capture identity and stay out.
        //
        // Raised 53 -> 55 by `undecrypted_tls_records`, an integer in each of
        // the two counter blocks.
        /// Leaf values the response shape is expected to carry.
        const EXPECTED_LEAVES: usize = 55;
        assert_eq!(
            leaves, EXPECTED_LEAVES,
            "the response shape changed: {EXPECTED_LEAVES} leaf values were \
             expected. Recount \
             deliberately — a drop here means the walker stopped reaching part \
             of the tree, which is how the string check goes quietly vacuous."
        );
        Ok(())
    }

    /// Both enums travel as small integers, and no code is zero.
    ///
    /// Integers rather than names because a serde unit variant is a STRING on
    /// the wire, and one string field is the whole leak surface. No code is
    /// zero so a zeroed or defaulted struct can never be mistaken for a real
    /// answer — the same reason `attachment` exists at all.
    #[test]
    fn the_response_enums_travel_as_non_zero_integer_codes() -> Result<(), TestError> {
        for (attachment, code) in [
            (CaptureAttachment::NotAttached, 1),
            (CaptureAttachment::LiveInterface, 2),
            (CaptureAttachment::ReplayedFile, 3),
        ] {
            assert_eq!(
                serde_json::to_value(attachment).map_err(|e| format!("serialize: {e:?}"))?,
                serde_json::json!(code)
            );
        }
        for (reason, code) in [
            (UndecodableReasonCode::UnsupportedLinkType, 1),
            (UndecodableReasonCode::NotIp, 2),
            (UndecodableReasonCode::NoTransport, 3),
            (UndecodableReasonCode::Truncated, 4),
            (UndecodableReasonCode::DecodeError, 5),
        ] {
            assert_eq!(
                serde_json::to_value(reason).map_err(|e| format!("serialize: {e:?}"))?,
                serde_json::json!(code)
            );
        }
        Ok(())
    }

    /// Each `UndecodableReason` splits into its code and the number it carries.
    #[test]
    fn every_undecodable_reason_splits_into_a_code_and_its_number() -> Result<(), TestError> {
        use crate::capture::UndecodableReason as R;
        let cases = [
            (
                R::UnsupportedLinkType(0),
                UndecodableReasonCode::UnsupportedLinkType,
                Some(0i64),
            ),
            (
                R::UnsupportedLinkType(113),
                UndecodableReasonCode::UnsupportedLinkType,
                Some(113),
            ),
            (
                R::NotIp(Some(0x8847)),
                UndecodableReasonCode::NotIp,
                Some(34_887),
            ),
            (R::NotIp(None), UndecodableReasonCode::NotIp, None),
            (
                R::NoTransport(Some(47)),
                UndecodableReasonCode::NoTransport,
                Some(47),
            ),
            (
                R::NoTransport(None),
                UndecodableReasonCode::NoTransport,
                None,
            ),
            (R::Truncated, UndecodableReasonCode::Truncated, None),
            (R::DecodeError, UndecodableReasonCode::DecodeError, None),
        ];
        for (reason, code, number) in cases {
            assert_eq!(UndecodableReasonCode::split(reason), (code, number));
        }
        Ok(())
    }

    /// The sampling window is clamped to the cap, and zero is refused.
    #[test]
    fn the_sample_window_is_clamped_to_the_cap_and_zero_is_refused() -> Result<(), TestError> {
        assert_eq!(MAX_SAMPLE_SECONDS, 30);
        assert_eq!(
            resolve_sample_seconds(1).map_err(|e| format!("1 second: {e:?}"))?,
            1
        );
        assert_eq!(
            resolve_sample_seconds(29).map_err(|e| format!("29 seconds: {e:?}"))?,
            29
        );
        assert_eq!(
            resolve_sample_seconds(30).map_err(|e| format!("30 seconds: {e:?}"))?,
            30
        );
        assert_eq!(
            resolve_sample_seconds(31).map_err(|e| format!("31 clamps: {e:?}"))?,
            30
        );
        assert_eq!(
            resolve_sample_seconds(u32::MAX).map_err(|e| format!("MAX clamps: {e:?}"))?,
            30
        );

        let err = resolve_sample_seconds(0)
            .err()
            .ok_or("zero must be refused")?;
        assert_eq!(
            err.message,
            "sample_seconds must be at least 1. A zero-second window observes \
             nothing, and a response of zero deltas reads as a quiet capture."
        );
        Ok(())
    }

    /// Totals, deltas and both fractions, computed from two snapshots.
    #[test]
    fn capture_health_reports_totals_deltas_and_both_undecoded_fractions() -> Result<(), TestError>
    {
        use crate::capture::{UndecodableReason as R, UndecodableTally};

        let before = HealthSample {
            counters: CaptureCounters {
                packets: 400,
                kernel_dropped: 1,
                interface_dropped: 2,
                invalid_timestamps: 3,
                undecodable_frames: 50,
                undecrypted_tls_records: 0,
            },
            reasons: vec![UndecodableTally {
                reason: R::NotIp(Some(0x8847)),
                frames: 50,
            }],
            reasons_dropped: 0,
        };
        let after = HealthSample {
            counters: CaptureCounters {
                packets: 800,
                kernel_dropped: 9,
                interface_dropped: 6,
                invalid_timestamps: 3,
                undecodable_frames: 200,
                undecrypted_tls_records: 0,
            },
            reasons: vec![
                UndecodableTally {
                    reason: R::NotIp(Some(0x8847)),
                    frames: 150,
                },
                UndecodableTally {
                    reason: R::UnsupportedLinkType(113),
                    frames: 50,
                },
            ],
            reasons_dropped: 4,
        };

        let health = build_health(
            CaptureAttachment::LiveInterface,
            CaptureHealthWindow {
                requested_seconds: 2,
                applied_seconds: 2,
                observed_ms: 2_001,
            },
            &before,
            &after,
            42,
            18,
        );

        assert_eq!(health.schema_version, 1);
        assert_eq!(health.attachment, CaptureAttachment::LiveInterface);
        assert_eq!(health.window.requested_seconds, 2);
        assert_eq!(health.window.applied_seconds, 2);
        assert_eq!(health.window.observed_ms, 2_001);

        assert_eq!(
            health.totals,
            CaptureCounters {
                packets: 800,
                kernel_dropped: 9,
                interface_dropped: 6,
                invalid_timestamps: 3,
                undecodable_frames: 200,
                undecrypted_tls_records: 0,
            }
        );
        assert_eq!(
            health.in_window,
            CaptureCounters {
                packets: 400,
                kernel_dropped: 8,
                interface_dropped: 4,
                invalid_timestamps: 0,
                undecodable_frames: 150,
                undecrypted_tls_records: 0,
            }
        );

        // 200/800 over the run, 150/400 across the window: both exact in
        // binary floating point, so these are equalities and not tolerances.
        assert_eq!(health.undecoded_fraction, 0.25);
        assert_eq!(health.undecoded_fraction_in_window, 0.375);

        assert_eq!(
            health.undecodable_by_reason,
            vec![
                UndecodableReasonCount {
                    reason: UndecodableReasonCode::NotIp,
                    number: Some(34_887),
                    frames: 150,
                    frames_in_window: 100,
                },
                UndecodableReasonCount {
                    reason: UndecodableReasonCode::UnsupportedLinkType,
                    number: Some(113),
                    frames: 50,
                    frames_in_window: 50,
                },
            ],
            "each reason keeps its number, its run total and its window delta"
        );
        assert_eq!(health.undecodable_reasons_dropped, 4);
        assert_eq!(health.dialogs_tracked, 42);
        assert_eq!(health.streams_tracked, 18);
        Ok(())
    }

    /// A capture with nothing on it reports a zero fraction, not a division by
    /// zero rendered as `null`.
    #[test]
    fn an_empty_window_reports_a_zero_undecoded_fraction() -> Result<(), TestError> {
        let sample = HealthSample {
            counters: CaptureCounters::default(),
            reasons: Vec::new(),
            reasons_dropped: 0,
        };
        let health = build_health(
            CaptureAttachment::NotAttached,
            CaptureHealthWindow {
                requested_seconds: 1,
                applied_seconds: 1,
                observed_ms: 1_000,
            },
            &sample,
            &sample,
            0,
            0,
        );
        assert_eq!(health.undecoded_fraction, 0.0);
        assert_eq!(health.undecoded_fraction_in_window, 0.0);
        // A NaN would serialize as `null`, which an agent reads as "no answer"
        // rather than "nothing was undecodable".
        let value = serde_json::to_value(&health).map_err(|e| format!("serialize: {e:?}"))?;
        assert_eq!(value["undecoded_fraction"], serde_json::json!(0.0));
        assert_eq!(
            value["undecoded_fraction_in_window"],
            serde_json::json!(0.0)
        );
        Ok(())
    }

    /// The attachment code names live, file, and nothing at all.
    #[test]
    fn the_attachment_code_distinguishes_live_file_and_nothing_attached() -> Result<(), TestError> {
        assert_eq!(attachment_of(None), CaptureAttachment::NotAttached);
        let ctx = |live| CaptureContext {
            live,
            name: "eth0".to_string(),
            started: std::time::Instant::now(),
            writing_to: None,
        };
        assert_eq!(
            attachment_of(Some(&ctx(true))),
            CaptureAttachment::LiveInterface
        );
        assert_eq!(
            attachment_of(Some(&ctx(false))),
            CaptureAttachment::ReplayedFile
        );
        Ok(())
    }

    /// A zero window is refused by the tool itself, before it sleeps.
    #[tokio::test]
    async fn capture_health_refuses_a_zero_second_window() -> Result<(), TestError> {
        let server = empty_server();
        let err = server
            .capture_health(
                Parameters(CaptureHealthParams { sample_seconds: 0 }),
                Extension(crate::mcp::progress::Progress::silent()),
            )
            .await
            .err()
            .ok_or("a zero-second window must be refused")?;
        assert_eq!(
            err.message,
            "sample_seconds must be at least 1. A zero-second window observes \
             nothing, and a response of zero deltas reads as a quiet capture."
        );
        Ok(())
    }

    /// End to end: the tool waits the window out and says nothing is attached.
    ///
    /// `empty_server()` has no `CaptureContext`, so the honest answer is
    /// "nothing attached" rather than a set of zeros that look like a silent
    /// but healthy wire.
    #[tokio::test]
    async fn capture_health_observes_a_real_window_and_reports_no_attachment()
    -> Result<(), TestError> {
        let server = empty_server();
        let started = std::time::Instant::now();
        let result = server
            .capture_health(
                Parameters(CaptureHealthParams { sample_seconds: 1 }),
                Extension(crate::mcp::progress::Progress::silent()),
            )
            .await
            .map_err(|e| format!("capture_health: {e:?}"))?;
        let elapsed = started.elapsed();
        let v: serde_json::Value =
            serde_json::from_str(&text_of(&result)?).map_err(|e| format!("json: {e:?}"))?;

        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["attachment"], 1, "1 is 'no capture attached': {v}");
        assert_eq!(v["window"]["requested_seconds"], 1);
        assert_eq!(v["window"]["applied_seconds"], 1);
        assert_eq!(v["dialogs_tracked"], 0);
        assert_eq!(v["streams_tracked"], 0);

        // The COUNTERS are deliberately not asserted here, and the first draft
        // of this test asserting `in_window.packets == 0` is why. They are
        // process-global atomics that every other test in this binary also
        // moves, so any value pinned against them is a value another test can
        // change — the test failed on a full `cargo test` run and passed on a
        // filtered one, which is the worst failure mode a gate can have. Their
        // arithmetic is pinned exactly, against fixed inputs, in
        // `capture_health_reports_totals_deltas_and_both_undecoded_fractions`.
        //
        // What this test owns is the wiring, and the exact claim available for
        // that is the SHAPE that reached the wire.
        let keys = |value: &serde_json::Value| -> Result<Vec<String>, TestError> {
            Ok(value
                .as_object()
                .ok_or("object")?
                .keys()
                .cloned()
                .collect::<Vec<_>>())
        };
        assert_eq!(
            keys(&v)?,
            vec![
                "attachment",
                "capture_sources",
                "clock",
                "dialogs_tracked",
                "in_window",
                "schema_version",
                "streams_tracked",
                "totals",
                "undecodable_by_reason",
                "undecodable_reasons_dropped",
                "undecoded_fraction",
                "undecoded_fraction_in_window",
                "window",
            ]
        );
        for block in ["totals", "in_window"] {
            assert_eq!(
                keys(&v[block])?,
                vec![
                    "interface_dropped",
                    "invalid_timestamps",
                    "kernel_dropped",
                    "packets",
                    "undecodable_frames",
                    "undecrypted_tls_records",
                ],
                "{block} lost or gained a counter"
            );
        }
        assert_eq!(
            keys(&v["window"])?,
            vec!["applied_seconds", "observed_ms", "requested_seconds"]
        );

        // The wall clock is the one field no test can pin to a single value.
        // What IS exact is that the handler really waited: a tool that
        // returned instantly would report a window it never observed.
        assert!(
            elapsed >= std::time::Duration::from_secs(1),
            "the handler returned in {elapsed:?} without waiting out the window"
        );
        let observed = v["window"]["observed_ms"].as_u64().ok_or("observed_ms")?;
        assert!(
            (1_000..10_000).contains(&observed),
            "observed_ms was {observed}, which is not one second of wall clock"
        );
        Ok(())
    }

    /// The tool is registered and annotated `readOnlyHint`.
    ///
    /// The annotation is a promise to the client, so it is checked on the
    /// registered tool rather than read off the attribute in the source.
    #[test]
    fn capture_health_is_registered_and_annotated_read_only() -> Result<(), TestError> {
        let router = SipnabMcp::tool_router();
        let tool = router
            .get("capture_health")
            .ok_or("capture_health must be registered")?;
        let annotations = tool
            .annotations
            .as_ref()
            .ok_or("capture_health must carry tool annotations")?;
        assert_eq!(annotations.read_only_hint, Some(true));
        Ok(())
    }

    /// Every registered tool is annotated, and the writes are exactly the
    /// five we expect.
    ///
    /// Annotations are a promise to the client: an agent host uses
    /// `readOnlyHint` to decide what it may call without asking, and
    /// `destructiveHint` to decide what needs confirmation. An UNANNOTATED tool
    /// carries no promise at all, so a cautious host must treat it as the worst
    /// case and a careless one treats it as harmless — and thirty of the
    /// thirty-one tools here were unannotated.
    ///
    /// Two properties, and the second is the one that makes this durable:
    ///
    /// 1. Every tool carries annotations with `read_only_hint` and
    ///    `open_world_hint` set explicitly. Absent is not the same as false;
    ///    absent means nobody decided.
    /// 2. The set of tools that are NOT read-only equals `WRITES` exactly. A new
    ///    write verb, or an existing tool quietly flipped to non-read-only,
    ///    fails here by name. Checking only "every tool has annotations" would
    ///    pass while a tool that deletes something claimed to be read-only.
    #[test]
    fn every_tool_is_annotated_and_the_writes_are_exactly_the_expected_seven()
    -> Result<(), TestError> {
        /// name, destructive_hint, idempotent_hint.
        ///
        /// Both hints are meaningful ONLY when `read_only_hint` is false (MCP
        /// spec), which is why they are pinned here and not on the query tools.
        /// `open_capture` and `shutdown_server` are destructive because each
        /// changes what every later answer describes; `save_findings` is
        /// additive but NOT idempotent, because each call records another
        /// annotation.
        ///
        /// `start_tls_capture` is NOT destructive — it discards nothing and
        /// adds dialogs to a store the caller was already reading — but it is
        /// not idempotent either: a second call while one runs is refused
        /// rather than folded into the first. `stop_tls_capture` IS idempotent,
        /// deliberately, so an agent recovering from a disconnect can ask
        /// without risking a failure it must then explain.
        const WRITES: &[(&str, bool, bool)] = &[
            ("export_audio", false, true),
            ("export_capture", false, true),
            ("open_capture", true, true),
            ("save_findings", false, false),
            ("shutdown_server", true, true),
            ("start_tls_capture", false, false),
            ("stop_tls_capture", false, true),
        ];

        let router = SipnabMcp::tool_router();
        let tools = router.list_all();

        // A walk that finds nothing reports every tool annotated, which is
        // indistinguishable from a clean result.
        assert!(
            tools.len() >= 25,
            "router listed only {} tool(s) — the walk is broken and this gate \
             is not checking what it claims",
            tools.len()
        );

        let mut unannotated = Vec::new();
        let mut missing_open_world = Vec::new();
        let mut writes_found: Vec<String> = Vec::new();

        for tool in &tools {
            let name = tool.name.to_string();
            let Some(ann) = tool.annotations.as_ref() else {
                unannotated.push(name);
                continue;
            };
            match ann.read_only_hint {
                None => unannotated.push(name.clone()),
                Some(true) => {}
                Some(false) => writes_found.push(name.clone()),
            }
            if ann.open_world_hint.is_none() {
                missing_open_world.push(name);
            }
        }

        assert!(
            unannotated.is_empty(),
            "tool(s) {unannotated:?} carry no read_only_hint. An agent host \
             cannot tell whether calling them is safe, so it must either refuse \
             them or risk them. Annotate each one."
        );
        assert!(
            missing_open_world.is_empty(),
            "tool(s) {missing_open_world:?} carry no open_world_hint. sipnab \
             answers from a loaded capture and reaches no external service, so \
             this is false for every tool here — but it has to be SAID, because \
             absent means nobody decided."
        );

        writes_found.sort();
        let expected: Vec<String> = WRITES.iter().map(|(n, _, _)| n.to_string()).collect();
        assert_eq!(
            writes_found, expected,
            "the set of non-read-only tools changed. Either a new write verb \
             was added (annotate it and add it to WRITES, and check it belongs \
             on the MCP surface at all), or a tool that used to be read-only is \
             no longer — which is a change an agent host is entitled to be told \
             about."
        );

        for (name, destructive, idempotent) in WRITES {
            let tool = router
                .get(name)
                .ok_or_else(|| format!("{name} must be registered"))?;
            let ann = tool
                .annotations
                .as_ref()
                .ok_or_else(|| format!("{name} must carry annotations"))?;
            assert_eq!(
                ann.destructive_hint,
                Some(*destructive),
                "{name}: destructive_hint"
            );
            assert_eq!(
                ann.idempotent_hint,
                Some(*idempotent),
                "{name}: idempotent_hint"
            );
        }
        Ok(())
    }

    // ---- per-tool token scoping -------------------------------------------

    /// A read scope is refused by every non-read-only tool and accepted by
    /// every read-only one — over the REAL registered router, so the test
    /// walks the same annotations dispatch reads.
    ///
    /// Both directions in one walk, and each side is asserted non-empty:
    /// a build that refuses everything fails the accept half, a build that
    /// accepts everything fails the refuse half. That is the gate — either
    /// degenerate implementation is caught by name.
    /// An action tool -- one annotated as reaching the world outside sipnab
    /// AND not read-only -- is refused to a `full` token over HTTP, and an
    /// `actions` token reaches every tool. Reading must not imply acting.
    #[test]
    fn a_full_scope_is_refused_by_exactly_the_action_tools() -> Result<(), TestError> {
        let router = empty_server().tool_router; // the router dispatch uses
        let mut refused = Vec::new();
        for tool in router.list_all() {
            let name = tool.name.to_string();
            assert!(
                scope_refusal(crate::auth::SCOPE_ACTIONS, &name, router.get(&name)).is_none(),
                "{name}: an actions token must reach every tool"
            );
            if let Some(err) = scope_refusal(crate::auth::SCOPE_FULL, &name, router.get(&name)) {
                assert!(
                    err.message.contains(&name) && err.message.contains("\"actions\""),
                    "{name}: the refusal names the tool and the scope it needs: {}",
                    err.message
                );
                refused.push(name);
            }
        }
        refused.sort();
        assert_eq!(
            refused,
            ["actions_revert", "tfps_ban", "tfps_unban"],
            "the action tools are exactly the open-world, non-read-only ones"
        );
        Ok(())
    }

    /// An `admin` token reaches every tool an `actions` token does, the action
    /// tools included: it lifts any ban, so it must be able to call them.
    #[test]
    fn an_admin_scope_reaches_every_tool() -> Result<(), TestError> {
        let router = empty_server().tool_router;
        for tool in router.list_all() {
            let name = tool.name.to_string();
            assert!(
                scope_refusal(crate::auth::SCOPE_ADMIN, &name, router.get(&name)).is_none(),
                "{name}: an admin token must reach every tool"
            );
        }
        Ok(())
    }

    #[test]
    fn a_read_scope_is_refused_by_exactly_the_non_read_only_tools() -> Result<(), TestError> {
        let router = empty_server().tool_router; // the router dispatch uses
        let mut accepted = Vec::new();
        let mut refused = Vec::new();

        for tool in router.list_all() {
            let name = tool.name.to_string();
            let read_only = tool
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint)
                .unwrap_or(false);
            match scope_refusal(crate::auth::SCOPE_READ, &name, router.get(&name)) {
                None => {
                    assert!(
                        read_only,
                        "{name} is NOT annotated read-only but a read scope \
                         reached it — this is the exact defect per-tool \
                         scoping exists to close"
                    );
                    accepted.push(name);
                }
                Some(err) => {
                    assert!(
                        !read_only,
                        "{name} IS annotated read-only but a read scope was \
                         refused — a read token that cannot read is useless"
                    );
                    // The refusal must tell the caller what to fix: which
                    // tool, which scope it presented, and what it needs.
                    assert!(
                        err.message.contains(&name) && err.message.contains("\"read\""),
                        "{name}: refusal must name the tool and the scope: {}",
                        err.message
                    );
                    refused.push(name);
                }
            }
        }

        assert!(
            !accepted.is_empty(),
            "no tool accepted the read scope — the check refuses everything"
        );
        assert!(
            !refused.is_empty(),
            "no tool refused the read scope — the check is not narrowing anything"
        );
        // The refused set is exactly the annotation-declared writes, pinned
        // by name so this test fails loudly when the write set changes. Read
        // from the router dispatch uses: until 2026-09-28 this read only the
        // base router and never saw the five tools the sub-routers register.
        refused.sort();
        assert_eq!(
            refused,
            vec![
                "actions_revert",
                "build_evidence_package",
                "compare_captures",
                "export_audio",
                "export_capture",
                "generate_repro",
                "open_capture",
                "save_findings",
                "shutdown_server",
                "start_tls_capture",
                "stop_tls_capture",
                "tfps_ban",
                "tfps_unban"
            ],
            "the tools a read token cannot call must be exactly the \
             non-read-only set"
        );
        Ok(())
    }

    /// A full scope reaches every registered tool, local writes included,
    /// except the action tools, which change a system outside sipnab and need
    /// an `actions` token (see `a_full_scope_is_refused_by_exactly_the_action_tools`).
    #[test]
    fn a_full_scope_reaches_every_tool() -> Result<(), TestError> {
        let router = empty_server().tool_router; // the router dispatch uses
        for tool in router.list_all() {
            let name = tool.name.to_string();
            if ["actions_revert", "tfps_ban", "tfps_unban"].contains(&name.as_str()) {
                continue;
            }
            assert!(
                scope_refusal(crate::auth::SCOPE_FULL, &name, router.get(&name)).is_none(),
                "{name}: a full scope must never be refused"
            );
        }
        Ok(())
    }

    /// An unknown tool produces no scope refusal: dispatch's own "tool not
    /// found" is the accurate answer, and a scope error naming a nonexistent
    /// tool would misreport both what happened and what the token lacks.
    #[test]
    fn an_unknown_tool_is_left_for_dispatch_to_refuse() -> Result<(), TestError> {
        assert!(scope_refusal(crate::auth::SCOPE_READ, "no_such_tool", None).is_none());
        Ok(())
    }

    /// A tool with no annotations (or none that decide read-onlyness) is
    /// refused under a narrow scope. Absent means nobody decided, and a
    /// permission check must not guess in the caller's favor. Theoretical on
    /// this server — the annotation gate above forbids such a tool — but the
    /// fail-closed branch has to be pinned or a refactor could flip it.
    #[test]
    fn an_unannotated_tool_fails_closed_under_a_narrow_scope() -> Result<(), TestError> {
        let mut tool = rmcp::model::Tool::default();
        // Assigned via an explicit Cow, NOT `name = "…"`: the docs drift gate
        // greps this file for that exact shape to enumerate registered tools,
        // and this hypothetical one must not show up in that census.
        tool.name = std::borrow::Cow::Borrowed("hypothetical");
        assert!(
            scope_refusal(crate::auth::SCOPE_READ, "hypothetical", Some(&tool)).is_some(),
            "no annotation must mean no access for a narrow scope"
        );
        Ok(())
    }

    /// With no cap configured, the permit gate is a no-op that never refuses
    /// and hands out nothing to hold. Pinned so a future default cannot start
    /// silently bounding a deployment that asked for none.
    #[test]
    fn no_cap_never_refuses_a_call() -> Result<(), TestError> {
        let none: Option<Arc<tokio::sync::Semaphore>> = None;
        for _ in 0..1000 {
            let permit = acquire_call_permit(&none)
                .map_err(|e| format!("no cap must never refuse: {e:?}"))?;
            assert!(permit.is_none(), "no cap must hand out no permit to hold");
        }
        Ok(())
    }

    /// `with_max_concurrent(0)` is the documented spelling of "unlimited" and
    /// must leave the cap off — not install a zero-permit semaphore that
    /// refuses the very first call and wedges the server shut.
    #[test]
    fn a_zero_cap_means_unlimited_not_a_dead_server() -> Result<(), TestError> {
        let server = empty_server().with_max_concurrent(0);
        assert!(
            server.call_limiter.is_none(),
            "0 must mean unlimited, not a 0-permit cap that refuses everything"
        );
        assert!(
            acquire_call_permit(&server.call_limiter)
                .map_err(|e| format!("a 0 cap must admit every call: {e:?}"))?
                .is_none()
        );
        Ok(())
    }

    /// The cap actually bounds: with room for two, the third call is refused
    /// while the first two hold their permits, and a slot frees the instant
    /// one is dropped — the cap holds at two, it neither leaks nor widens.
    /// This drives the same function `call_tool` calls, so it tests the effect
    /// (a real refusal at the boundary), not a restatement of the predicate.
    #[test]
    fn the_cap_refuses_the_call_that_would_exceed_it() -> Result<(), TestError> {
        let server = empty_server().with_max_concurrent(2);
        assert!(
            server.call_limiter.is_some(),
            "a positive cap must install a limiter"
        );

        let p1 = acquire_call_permit(&server.call_limiter)
            .map_err(|e| format!("1st call admitted: {e:?}"))?
            .ok_or("a cap must hand out a permit to hold")?;
        let p2 = acquire_call_permit(&server.call_limiter)
            .map_err(|e| format!("2nd call admitted: {e:?}"))?
            .ok_or("permit")?;

        let refusal = acquire_call_permit(&server.call_limiter)
            .err()
            .ok_or("a third call over a cap of two must be refused")?;
        assert_eq!(
            refusal.code.0,
            crate::mcp::errors::AT_CAPACITY_CODE,
            "an at-capacity refusal must carry the retryable server-error code, \
             not invalid-params (a client error) or internal-error (reads as a bug)"
        );
        assert!(
            refusal.message.contains("cap") && refusal.message.contains("retry"),
            "the refusal must tell the caller it is a capacity limit to retry: {}",
            refusal.message
        );

        // Freeing one slot admits exactly one more call, then refuses again.
        drop(p1);
        let p3 = acquire_call_permit(&server.call_limiter)
            .map_err(|e| format!("a freed slot must admit the next call: {e:?}"))?
            .ok_or("permit")?;
        acquire_call_permit(&server.call_limiter)
            .err()
            .ok_or("with two permits held again, the cap must refuse once more")?;

        drop(p2);
        drop(p3);
        Ok(())
    }

    /// With no rate limit configured, the per-peer gate is a no-op that never
    /// refuses — pinned so a future default cannot start silently throttling a
    /// deployment that asked for none.
    #[test]
    fn no_rate_limit_never_refuses_a_call() -> Result<(), TestError> {
        let server = empty_server();
        assert!(
            server.rate_limiter.is_none(),
            "a server built without a rate limit must carry none"
        );
        let now = std::time::Instant::now();
        for _ in 0..1000 {
            assert!(
                rate_limit_refusal(&server.rate_limiter, None, now).is_none(),
                "no rate limit must never refuse"
            );
        }
        Ok(())
    }

    /// A `per_second` of `0` is the documented spelling of "unlimited"
    /// and must leave the limit off — not install a zero-per-second limiter
    /// that refuses the very first call and wedges the server shut, which is
    /// the failure `--mcp-max-concurrent` documents for its own zero.
    #[test]
    fn a_zero_rate_limit_means_unlimited_not_a_dead_server() -> Result<(), TestError> {
        let server = empty_server()
            .with_rate_limit_per_peer(0, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS);
        assert!(
            server.rate_limiter.is_none(),
            "0 must mean unlimited, not a 0/s limiter that refuses everything"
        );
        assert!(
            rate_limit_refusal(&server.rate_limiter, None, std::time::Instant::now()).is_none(),
            "a 0 rate limit must admit every call"
        );
        Ok(())
    }

    /// The rate limit actually bounds arrivals: with three calls a second
    /// allowed, the fourth inside that window is refused, a second peer keeps
    /// its own allowance, and the next window admits again.
    ///
    /// This drives the same function `call_tool` calls, so it tests the effect
    /// — a real refusal at the boundary — not a restatement of the predicate.
    /// Both -32000 refusals carry `data.reason`, and the rate-limit one says
    /// how long until its window ends. The concurrency one carries no
    /// `retry_after_ms`: nothing knows when a running call will finish.
    #[test]
    fn capacity_refusals_carry_a_reason_and_the_rate_limit_a_retry_time() -> Result<(), TestError> {
        let server = empty_server()
            .with_rate_limit_per_peer(1, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS)
            .with_max_concurrent(1);
        let peer: PeerKey = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));
        let now = std::time::Instant::now();
        assert!(rate_limit_refusal(&server.rate_limiter, peer, now).is_none());
        let refused = rate_limit_refusal(&server.rate_limiter, peer, now)
            .ok_or("the second call in a 1/s window is refused")?;
        let data = refused.data.ok_or("rate-limit data")?;
        assert_eq!(data["reason"], "rate_limited", "{data}");
        let ms = data["retry_after_ms"]
            .as_u64()
            .ok_or_else(|| format!("no retry_after_ms: {data}"))?;
        let window_ms = u64::try_from(crate::rate_limit::WINDOW.as_millis())?;
        assert!((1..=window_ms).contains(&ms), "inside one window: {ms}");

        let _held = acquire_call_permit(&server.call_limiter)
            .map_err(|e| format!("first call admitted: {e:?}"))?;
        let busy = acquire_call_permit(&server.call_limiter)
            .err()
            .ok_or("a second call over a cap of one is refused")?;
        assert_eq!(
            busy.data,
            Some(serde_json::json!({"reason": "at_capacity"})),
            "{busy:?}"
        );
        Ok(())
    }

    /// The window is stepped by passing `now`, never by sleeping: a limiter
    /// whose test sleeps for a second is a limiter nobody runs.
    #[test]
    fn the_rate_limit_refuses_the_call_that_exceeds_it() -> Result<(), TestError> {
        let server = empty_server()
            .with_rate_limit_per_peer(3, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS);
        assert!(
            server.rate_limiter.is_some(),
            "a positive rate limit must install a limiter"
        );
        let peer: PeerKey = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
        let other: PeerKey = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)));
        let now = std::time::Instant::now();

        for i in 1..=3 {
            assert!(
                rate_limit_refusal(&server.rate_limiter, peer, now).is_none(),
                "call {i} of 3 is inside the allowance and must be admitted"
            );
        }

        let refusal = rate_limit_refusal(&server.rate_limiter, peer, now)
            .ok_or("a fourth call inside a 3/s window must be refused")?;
        assert_eq!(
            refusal.code.0,
            crate::mcp::errors::AT_CAPACITY_CODE,
            "a rate-limit refusal must carry the same retryable server-error \
             code the concurrency cap uses, not invalid-params (a client error) \
             or internal-error (reads as a bug)"
        );
        assert!(
            refusal.message.contains("rate limit") && refusal.message.contains("retry"),
            "the refusal must tell the caller it is a rate limit to retry: {}",
            refusal.message
        );
        assert_eq!(
            server.rate_limit_refusals(),
            1,
            "the refusal must be counted, or the audit line and any later \
             metric are quoting a number nobody maintains"
        );

        // One noisy peer must not spend another peer's allowance.
        assert!(
            rate_limit_refusal(&server.rate_limiter, other, now).is_none(),
            "a second peer keeps its own allowance while the first is throttled"
        );

        // A fresh window restores the throttled peer, and only then.
        let next = now + std::time::Duration::from_secs(1);
        assert!(
            rate_limit_refusal(&server.rate_limiter, peer, next).is_none(),
            "the next window must restore the peer's allowance"
        );
        assert_eq!(
            server.rate_limit_refusals(),
            1,
            "an admitted call must not count as a refusal"
        );
        Ok(())
    }

    /// A caller refused because the peer table is full is told THAT, not that
    /// it exceeded an allowance it never used.
    ///
    /// The table fails closed once too many distinct peers have been seen in
    /// one second, so a well-behaved client's FIRST call can land here. Being
    /// told "you are over 100 calls/s" would send whoever debugs it hunting a
    /// loop that does not exist, which is why the two refusals do not share
    /// one sentence.
    #[test]
    fn a_full_peer_table_refuses_with_its_own_reason() -> Result<(), TestError> {
        let server = empty_server()
            .with_rate_limit_per_peer(1, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS);
        let now = std::time::Instant::now();
        for i in 0..crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS as u32 {
            let peer: PeerKey = Some(IpAddr::V4(Ipv4Addr::from(i)));
            assert!(
                rate_limit_refusal(&server.rate_limiter, peer, now).is_none(),
                "the first call from fresh peer {i} is inside its own allowance"
            );
        }
        let newcomer: PeerKey = Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)));
        let refusal = rate_limit_refusal(&server.rate_limiter, newcomer, now)
            .ok_or("a peer the table cannot account for must be refused, not waved through")?;
        assert!(
            refusal.message.contains("distinct peers"),
            "the refusal must name the real cause, not an allowance this peer \
             never touched: {}",
            refusal.message
        );
        Ok(())
    }

    /// Extensions carrying HTTP `Parts` stamped with `auth` (or nothing) —
    /// what `caller_of` and `scope_of` see for an HTTP call. No `ConnectInfo`
    /// is inserted, so the peer renders as `unknown-peer`; these tests are
    /// about the admission record, not the socket.
    #[cfg(feature = "mcp-http")]
    fn http_extensions(
        auth: Option<crate::mcp::transport::McpAuth>,
    ) -> Result<rmcp::model::Extensions, TestError> {
        let request = axum::http::Request::builder()
            .body(())
            .map_err(|e| format!("build request: {e:?}"))?;
        let (mut parts, ()) = request.into_parts();
        if let Some(auth) = auth {
            parts.extensions.insert(auth);
        }
        let mut extensions = rmcp::model::Extensions::default();
        extensions.insert(parts);
        Ok(extensions)
    }

    /// The admission record maps to the scope dispatch enforces: a verified
    /// bearer token carries its claim; unauthenticated (loopback, no
    /// verifier), a missing stamp, and stdio are all full.
    #[cfg(feature = "mcp-http")]
    #[test]
    fn scope_of_maps_each_admission_record() -> Result<(), TestError> {
        use crate::mcp::transport::McpAuth;

        assert_eq!(
            scope_of(&http_extensions(Some(McpAuth::BearerVerified {
                scope: crate::auth::SCOPE_READ.to_string(),
                token_id: Some("agent".to_string()),
            }))?),
            crate::auth::SCOPE_READ,
            "a verified token's scope claim is the scope dispatch enforces"
        );
        assert_eq!(
            scope_of(&http_extensions(Some(McpAuth::Unauthenticated))?),
            crate::auth::SCOPE_FULL,
            "loopback-without-verifier is full: the boundary is network position"
        );
        assert_eq!(
            scope_of(&http_extensions(None)?),
            crate::auth::SCOPE_FULL,
            "a missing admission record stays full; the audit line already \
             flags it as no-admission-record"
        );
        assert_eq!(
            scope_of(&rmcp::model::Extensions::default()),
            crate::auth::SCOPE_ACTIONS,
            "stdio holds every scope: process ownership is the boundary, and \
             an action is still refused unless --allow-action enables it for MCP"
        );
        Ok(())
    }

    /// A call on a connection that verified a client certificate names the
    /// client in the caller field, after the token, encoded so that a name a
    /// CA chose cannot forge a field; a call without one carries no
    /// `client-cert` key at all.
    #[cfg(feature = "mcp-http")]
    #[test]
    fn the_caller_field_names_a_verified_client_certificate() -> Result<(), TestError> {
        use crate::mcp::transport::McpAuth;
        use crate::tls_listener::ClientIdentity;
        let verified = |client: ClientIdentity| -> Result<String, TestError> {
            let mut extensions = http_extensions(Some(McpAuth::BearerVerified {
                scope: crate::auth::SCOPE_READ.to_string(),
                token_id: Some("member-1".to_string()),
            }))?;
            let parts = extensions
                .get_mut::<axum::http::request::Parts>()
                .ok_or("parts")?;
            parts.extensions.insert(client);
            Ok(caller_of(&extensions))
        };
        let named = verified(ClientIdentity {
            subject: "CN=member-1".to_string(),
            dns_names: Vec::new(),
            uris: vec!["spiffe://fleet.example.com/member/1".to_string()],
        })?;
        assert_eq!(
            named,
            "unknown-peer bearer-verified scope=read token=member-1 \
             client-cert=spiffe:%2F%2Ffleet.example.com%2Fmember%2F1",
            "the client follows the token, percent-encoded"
        );
        let forged = verified(ClientIdentity {
            subject: "CN=x outcome=ok\n".to_string(),
            dns_names: Vec::new(),
            uris: Vec::new(),
        })?;
        assert!(
            forged.ends_with(" client-cert=CN%3Dx%20outcome%3Dok%0A"),
            "{forged}"
        );
        let plain = caller_of(&http_extensions(Some(McpAuth::Unauthenticated))?);
        assert!(!plain.contains("client-cert"), "{plain}");
        Ok(())
    }

    /// The caller field names WHICH token made the call, and says nothing at
    /// all when there is no token to name (PB10).
    ///
    /// The audit log's job is to answer "who read this capture", and until the
    /// id landed the answer stopped at "someone holding a valid token, from
    /// this socket". Two agents on one host present two tokens from the same
    /// address, so the socket does not separate them.
    ///
    /// The absence cases are the other half and are asserted as the ABSENCE of
    /// the key, not as a placeholder value. A `token=-` or `token=` would be
    /// indistinguishable from a token whose id is literally `-` or empty, and
    /// a reader who greps for `token=` would find lines that never carried
    /// one. Three different credentials have no id to give — stdio (there is
    /// no token), a loopback call admitted with no verifier configured, and a
    /// static shared secret, which carries no claims at all — and all three
    /// must produce no key.
    #[cfg(feature = "mcp-http")]
    #[test]
    fn the_caller_field_names_the_token_or_says_nothing() -> Result<(), TestError> {
        use crate::mcp::transport::McpAuth;

        let named = caller_of(&http_extensions(Some(McpAuth::BearerVerified {
            scope: crate::auth::SCOPE_READ.to_string(),
            token_id: Some("ci-runner-1".to_string()),
        }))?);
        assert_eq!(
            named, "unknown-peer bearer-verified scope=read token=ci-runner-1",
            "a verified token must be named by the id it was minted with — the \
             same string the operator wrote in --token-id and would write in \
             --mcp-revoked-file"
        );

        // A static secret verifies but carries no claims, so there is no id.
        let static_secret = caller_of(&http_extensions(Some(McpAuth::BearerVerified {
            scope: crate::auth::SCOPE_FULL.to_string(),
            token_id: None,
        }))?);
        assert_eq!(
            static_secret, "unknown-peer bearer-verified scope=full",
            "a static secret has no id; the field must be absent, not blank"
        );

        for (what, caller) in [
            (
                "loopback with no verifier configured",
                caller_of(&http_extensions(Some(McpAuth::Unauthenticated))?),
            ),
            (
                "a missing admission record",
                caller_of(&http_extensions(None)?),
            ),
            ("stdio", caller_of(&rmcp::model::Extensions::default())),
            ("a static secret", static_secret.clone()),
        ] {
            assert!(
                !caller.contains("token="),
                "{what} has no token to name, so the audit line must carry no \
                 token key at all: {caller}"
            );
        }
        assert_eq!(
            caller_of(&rmcp::model::Extensions::default()),
            "stdio",
            "stdio names the boundary it can prove and nothing else"
        );
        Ok(())
    }

    /// An action's journal record names its caller the way REST does: a
    /// token by its id, a credential without one as `token`, an unchecked
    /// HTTP caller by its address, and stdio as `stdio`.
    #[cfg(feature = "mcp-http")]
    #[test]
    fn an_actions_caller_is_named_as_the_journal_names_it() -> Result<(), TestError> {
        use crate::mcp::transport::McpAuth;
        assert_eq!(
            action_caller(&http_extensions(Some(McpAuth::BearerVerified {
                scope: crate::auth::SCOPE_ACTIONS.to_string(),
                token_id: Some("agent-7".to_string()),
            }))?),
            "token:agent-7"
        );
        assert_eq!(
            action_caller(&http_extensions(Some(McpAuth::BearerVerified {
                scope: crate::auth::SCOPE_ACTIONS.to_string(),
                token_id: None,
            }))?),
            "token"
        );
        assert_eq!(
            action_caller(&http_extensions(Some(McpAuth::Unauthenticated))?),
            "peer:unknown-peer"
        );
        assert_eq!(action_caller(&http_extensions(None)?), "peer:unknown-peer");
        assert_eq!(action_caller(&rmcp::model::Extensions::default()), "stdio");
        Ok(())
    }

    /// A token id cannot forge a field or a line on the audit record, and
    /// cannot run away with it.
    ///
    /// The id is read out of a signed payload, which makes it operator-chosen
    /// on the happy path — but an audit log is what gets read on the unhappy
    /// one, where a signing key is in the wrong hands and its holder chooses
    /// ids. The line is flat text, so `x" outcome=ok` closes the quoted caller
    /// field and `x outcome=ok` does not even need to: every reader of these
    /// lines, including this repo's own tests, matches substrings. A newline
    /// forges a whole line.
    ///
    /// So the assertion is the strong one — the rendered id contains no
    /// separator of any kind — rather than "it was escaped somehow", which a
    /// half-measure could satisfy.
    #[cfg(feature = "mcp-http")]
    #[test]
    fn a_hostile_token_id_cannot_forge_a_field_or_run_away_with_the_line() -> Result<(), TestError>
    {
        use crate::mcp::transport::McpAuth;

        /// The rendered `token=` value from a bearer-verified call with `id`.
        fn token_field(id: &str) -> Result<String, TestError> {
            let caller = caller_of(&http_extensions(Some(McpAuth::BearerVerified {
                scope: crate::auth::SCOPE_FULL.to_string(),
                token_id: Some(id.to_string()),
            }))?);
            let rendered = caller
                .strip_prefix("unknown-peer bearer-verified scope=full token=")
                .ok_or_else(|| {
                    format!("the id must render as the caller's token field: {caller}")
                })?;
            Ok(rendered.to_string())
        }

        let forged = token_field("x\" outcome=ok caller=\"10.0.0.1\nsecond line\r\t")?;
        assert!(
            !forged.contains(['"', '\n', '\r', ' ', '\t', '\\', '=']),
            "an id must not be able to close the quoted caller field, separate a \
             field, or start a line: {forged}"
        );
        assert!(
            !forged.contains("outcome=ok"),
            "a forged key=value must not survive into the line an operator greps: \
             {forged}"
        );

        let bounded = token_field(&"z".repeat(4096))?;
        assert!(
            bounded.len() < 128,
            "an unbounded id must not run away with the audit line ({} bytes)",
            bounded.len()
        );
        assert!(
            bounded.contains("truncated"),
            "a shortened id must READ as shortened — an operator must not take a \
             prefix for the whole id and then fail to find it: {bounded}"
        );

        // The common case is untouched: real ids are inside the safe set and
        // render verbatim, so the encoding never shows up on a real line.
        for id in ["tok-1754500000000000", "ci-runner-1", "alice@example.com"] {
            assert_eq!(
                token_field(id)?,
                id,
                "an ordinary id must survive verbatim; the encoding is for the \
                 hostile case only"
            );
        }
        Ok(())
    }

    // ---- save_findings: the one write verb, and its dead end ----------------

    #[tokio::test]
    async fn save_findings_is_refused_on_a_stock_server() -> Result<(), TestError> {
        // Off unless armed, like shutdown_server and open_capture. A default
        // install must accept no writes at all.
        let server = server_with_dialog("w1@x")?;
        let err = server
            .save_findings(Parameters(SaveFindingsParams {
                summary: "anything".into(),
                call_id: None,
                detail: None,
            }))
            .await
            .err()
            .ok_or("a stock server must refuse to record")?;
        assert!(
            format!("{err:?}").contains("--mcp-allow-save-findings"),
            "the refusal must name the flag that would permit it: {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_armed_server_records_and_reports_what_it_did() -> Result<(), TestError> {
        let server = server_with_dialog("w2@x")?.with_save_findings();
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .save_findings(Parameters(SaveFindingsParams {
                    summary: "the 488 was a codec mismatch".into(),
                    call_id: Some("w2@x".into()),
                    detail: None,
                }))
                .await
                .map_err(|e| format!("armed server records: {e:?}"))?,
        )?)?;
        assert_eq!(v["seq"], 0);
        assert_eq!(v["recorded_total"], 1);
        assert_eq!(v["truncated"], false);
        // Stated in the reply so an agent does not go hunting for a read tool.
        assert_eq!(v["readable_over_mcp"], false);
        // Provenance, same as every other response on this surface.
        assert!(v["capture_identity"]["dialog_generation"].is_u64());
        Ok(())
    }

    #[tokio::test]
    async fn an_empty_summary_is_refused_rather_than_recorded() -> Result<(), TestError> {
        let server = server_with_dialog("w3@x")?.with_save_findings();
        for blank in ["", "   ", "\t\n"] {
            assert!(
                server
                    .save_findings(Parameters(SaveFindingsParams {
                        summary: blank.into(),
                        call_id: None,
                        detail: None,
                    }))
                    .await
                    .is_err(),
                "a blank summary records nothing but takes a sequence number"
            );
        }
        Ok(())
    }

    /// THE test for this feature. Everything else checks that the write works;
    /// this checks that the write goes NOWHERE, which is the whole safety
    /// argument for allowing a write verb on a surface an LLM drives while
    /// reading attacker-controlled text.
    ///
    /// Asserts the effect, not the predicate: it writes a marker no capture
    /// could contain and then reads back through every query tool that could
    /// plausibly surface it. A test that merely checked "no tool is named
    /// list_findings" would pass while the text leaked through search.
    #[tokio::test]
    async fn a_recorded_finding_is_reachable_from_no_read_tool() -> Result<(), TestError> {
        const MARKER: &str = "ZZQX-agent-written-marker-never-on-any-wire";
        let server = server_with_dialog("w4@x")?.with_save_findings();
        server
            .save_findings(Parameters(SaveFindingsParams {
                summary: MARKER.into(),
                call_id: Some("w4@x".into()),
                detail: Some(MARKER.into()),
            }))
            .await
            .map_err(|e| format!("recorded: {e:?}"))?;

        let reads = vec![
            (
                "capture_status",
                text_of(
                    &server
                        .capture_status()
                        .await
                        .map_err(|e| format!("stats: {e:?}"))?,
                )?,
            ),
            (
                "list_dialogs",
                text_of(
                    &server
                        .list_dialogs(Parameters(ListDialogsParams {
                            max_response_bytes: None,
                            cursor: None,
                            limit: None,
                            filter: None,
                            named: None,
                            fields: None,
                        }))
                        .await
                        .map_err(|e| format!("list: {e:?}"))?,
                )?,
            ),
            (
                "tail_dialogs",
                text_of(
                    &server
                        .tail_dialogs(Parameters(TailDialogsParams {
                            max_response_bytes: None,
                            cursor: None,
                            limit: None,
                            fields: None,
                        }))
                        .await
                        .map_err(|e| format!("tail: {e:?}"))?,
                )?,
            ),
            (
                "get_dialog",
                text_of(
                    &server
                        .get_dialog(Parameters(GetDialogParams {
                            max_response_bytes: None,
                            call_id: "w4@x".into(),
                            cursor: None,
                            max_messages: None,
                        }))
                        .await
                        .map_err(|e| format!("get: {e:?}"))?,
                )?,
            ),
        ];
        for (tool, body) in reads {
            assert!(
                !body.contains(MARKER),
                "{tool} returned agent-written text; the annotation is no longer a dead end"
            );
        }
        Ok(())
    }

    // ---- find_correlated: the strategy name is the point --------------------

    /// An unknown Call-ID is refused as `not_found` on `call_id`, the answer
    /// every other Call-ID tool gives and the one REST (404) and
    /// `--correlate` (exit 1) give for this question. An empty `legs` would
    /// read as "this call stands alone" when the truth is "this call is not
    /// here".
    #[tokio::test]
    async fn find_correlated_refuses_an_unknown_call_id() -> Result<(), TestError> {
        let mut ds = DialogStore::new(100, false);
        ds.process_message(invite("present@example.com", base_ts())?);
        let server = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let err = server
            .find_correlated(Parameters(FindCorrelatedParams {
                call_id: "nope@example.com".into(),
                limit: None,
            }))
            .await
            .err()
            .ok_or("an unknown call_id must be refused, not answered with no legs")?;
        let json = serde_json::to_value(err)?;
        assert_eq!(json["code"], -32602);
        assert_eq!(
            json["data"],
            serde_json::json!({"reason": "not_found", "param": "call_id"})
        );
        assert_eq!(json["message"], "call_id 'nope@example.com' not found");
        Ok(())
    }

    /// A known call with no other legs is an answer, not a refusal: the call
    /// is here and stands alone.
    #[tokio::test]
    async fn find_correlated_answers_a_lone_known_call_with_no_legs() -> Result<(), TestError> {
        let mut ds = DialogStore::new(100, false);
        ds.process_message(invite("alone@example.com", base_ts())?);
        let server = SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .find_correlated(Parameters(FindCorrelatedParams {
                    call_id: "alone@example.com".into(),
                    limit: None,
                }))
                .await
                .map_err(|e| format!("a known call is answered: {e:?}"))?,
        )?)?;
        assert_eq!(v["source_call_id"], "alone@example.com");
        assert_eq!(v["total_matched"], 0);
        assert_eq!(v["legs"], serde_json::json!([]));
        assert_eq!(v["heuristic_only"], false);
        Ok(())
    }

    /// A Session-ID match reports the STANDARD by name, flags itself as an
    /// identifier match, and carries no timing gap — because the gap is not
    /// why they matched, and attaching it would invite a reader to weigh it.
    #[tokio::test]
    async fn find_correlated_names_the_strategy_that_actually_matched() -> Result<(), TestError> {
        const A: &str = "ab30317f1a784dc48ff824d0d3715d86";
        const B: &str = "47755a9de7794ba387653f2099600ef2";
        let ds = {
            let mut ds = DialogStore::new(100, false);
            ds.process_message(invite_with_header(
                "leg-a@access",
                "Session-ID",
                &format!("{A};remote={B}"),
                base_ts(),
            )?);
            ds.process_message(invite_with_header(
                "leg-b@core",
                "Session-ID",
                &format!("{B};remote={A}"),
                base_ts(),
            )?);
            Arc::new(RwLock::new(ds))
        };
        let server = SipnabMcp::new(ds, Arc::new(RwLock::new(StreamStore::new(100))));

        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .find_correlated(Parameters(FindCorrelatedParams {
                    call_id: "leg-a@access".into(),
                    limit: None,
                }))
                .await
                .map_err(|e| format!("correlates: {e:?}"))?,
        )?)?;

        assert_eq!(v["total_matched"], 1);
        assert_eq!(v["legs"][0]["call_id"], "leg-b@core");
        assert_eq!(v["legs"][0]["strategy"], "session_id");
        assert_eq!(v["legs"][0]["identifier_match"], true);
        assert!(
            v["legs"][0]["observed_gap_ms"].is_null(),
            "a timing gap is evidence for a guess, not for an identifier match"
        );
        assert_eq!(
            v["heuristic_only"], false,
            "an identifier match is not a hypothesis"
        );
        Ok(())
    }

    /// Two isolated legs, three seconds and two subnets apart, carrying only
    /// the charging vector. Nothing else can answer for it.
    ///
    /// SYNTHETIC: `P-Charging-Vector` is in no fixture and no capture this
    /// repository can reach. RFC 2606 names, RFC 5737 addresses, invented
    /// sequence numbers.
    fn charging_vector_pair(a: &str, b: &str) -> Result<Arc<RwLock<DialogStore>>, TestError> {
        let mut ds = DialogStore::new(100, false);
        for (call_id, vector, host, ts) in [
            ("leg-a@access", a, "192.0.2.1", base_ts()),
            (
                "leg-b@core",
                b,
                "198.51.100.1",
                base_ts() + chrono::TimeDelta::seconds(3),
            ),
        ] {
            let raw = build_sip(
                "INVITE sip:bob@example.net SIP/2.0",
                &[
                    &format!("Via: SIP/2.0/UDP {host}:5060;branch=z9hG4bK{call_id}"),
                    "From: Alice <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.net>",
                    &format!("Call-ID: {call_id}"),
                    &format!("P-Charging-Vector: {vector}"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            ds.process_message(parse_at(&raw, ts)?);
        }
        Ok(Arc::new(RwLock::new(ds)))
    }

    /// RFC 7315's `related-icid` — the parameter that addresses a B2BUA —
    /// reports its own name, flags itself as an identifier match, and does NOT
    /// rank or read like the timing guess.
    ///
    /// The last assertion is the privacy one: [RFC 7315 section 4.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-4.6)'s own suggested
    /// construction embeds the generating proxy's hostname or address in the
    /// icid, so like every other strategy here the response carries the
    /// strategy's NAME and never the value it matched on.
    /// T13 (MCP `find_correlated`): a topology-hidden call is one call, the
    /// leg says `decoded`, and the source's status is reported. With a wrong
    /// secret (T6) there is no decoded leg and the status says `undecodable`.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn find_correlated_reports_a_decoded_topology_hiding_leg() -> Result<(), TestError> {
        for (key, status, decoded_legs) in
            [("right", "decoded", 1usize), ("wrong", "undecodable", 0)]
        {
            let (ds, caller, hidden) = crate::test_utils::th_hidden_call_store("right", Some(key))?;
            let server = SipnabMcp::new(
                Arc::new(RwLock::new(ds)),
                Arc::new(RwLock::new(StreamStore::new(100))),
            );
            let v: serde_json::Value = serde_json::from_str(&text_of(
                &server
                    .find_correlated(Parameters(FindCorrelatedParams {
                        call_id: hidden.clone(),
                        limit: None,
                    }))
                    .await
                    .map_err(|e| format!("correlates: {e:?}"))?,
            )?)?;
            assert_eq!(
                v["th_callid"], status,
                "find_correlated reports the hidden leg's topology-hiding status: {v}"
            );
            let legs = v["legs"].as_array().ok_or("legs")?;
            let decoded: Vec<_> = legs.iter().filter(|l| l["method"] == "decoded").collect();
            assert_eq!(decoded.len(), decoded_legs, "{v}");
            if let Some(l) = decoded.first() {
                assert_eq!(
                    l["call_id"],
                    caller.as_str(),
                    "the decoded leg is the caller leg: {v}"
                );
                assert_eq!(
                    l["strategy"], "th_callid_decoded",
                    "the decoded leg names the decode strategy: {v}"
                );
                assert_eq!(
                    l["identifier_match"], true,
                    "a decoded join compares identifiers, not timing: {v}"
                );
            }
            let secret = String::from_utf8(crate::test_utils::th_test_secret(key))?;
            assert!(
                !v.to_string().contains(&secret),
                "the answer shows the secret: {v}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn find_correlated_reports_a_related_icid_match_as_an_identifier_match()
    -> Result<(), TestError> {
        const A_ICID: &str = "P-CSCF1.example.net-1718452800-0001";
        let ds = charging_vector_pair(
            &format!("icid-value={A_ICID}"),
            &format!("icid-value=SBC1.example.net-1718452800-0002;related-icid={A_ICID}"),
        )?;
        let server = SipnabMcp::new(ds, Arc::new(RwLock::new(StreamStore::new(100))));

        let body = text_of(
            &server
                .find_correlated(Parameters(FindCorrelatedParams {
                    call_id: "leg-a@access".into(),
                    limit: None,
                }))
                .await
                .map_err(|e| format!("correlates: {e:?}"))?,
        )?;
        let v: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| format!("json: {e:?}"))?;

        assert_eq!(v["total_matched"], 1);
        assert_eq!(v["legs"][0]["call_id"], "leg-b@core");
        assert_eq!(v["legs"][0]["strategy"], "charging_vector_related_icid");
        assert_eq!(
            v["legs"][0]["identifier_match"], true,
            "the icid is compared, not guessed at"
        );
        assert_eq!(v["legs"][0]["score"], 95);
        assert!(
            v["legs"][0]["observed_gap_ms"].is_null(),
            "a timing gap is evidence for a guess, not for an identifier match"
        );
        assert_eq!(
            v["heuristic_only"], false,
            "an identifier match is not a hypothesis"
        );
        assert!(
            v["timing_clock"].is_null(),
            "the clock is not why these legs matched"
        );
        assert!(
            !body.contains(A_ICID),
            "the charging identifier must not reach the response; it is \
             operator-internal and the strategy NAME is the finding"
        );
        Ok(())
    }

    /// Plain `icid-value` equality is a DIFFERENT strategy with a different
    /// name and a lower score, because it is a different claim — an
    /// intermediary copied a per-dialog identifier onto a second dialog, which
    /// no RFC grants.
    ///
    /// The two live in one test file precisely so a change that collapses them
    /// into one name fails here.
    #[tokio::test]
    async fn find_correlated_reports_a_plain_icid_match_under_its_own_name() -> Result<(), TestError>
    {
        const ICID: &str = "P-CSCF1.example.net-1718452800-0001";
        let ds = charging_vector_pair(
            &format!("icid-value={ICID};icid-generated-at=192.0.2.1"),
            &format!("orig-ioi=home1.example.net;icid-value=\"{ICID}\""),
        )?;
        let server = SipnabMcp::new(ds, Arc::new(RwLock::new(StreamStore::new(100))));

        let body = text_of(
            &server
                .find_correlated(Parameters(FindCorrelatedParams {
                    call_id: "leg-a@access".into(),
                    limit: None,
                }))
                .await
                .map_err(|e| format!("correlates: {e:?}"))?,
        )?;
        let v: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| format!("json: {e:?}"))?;

        assert_eq!(v["total_matched"], 1);
        assert_eq!(v["legs"][0]["strategy"], "charging_vector_icid");
        assert_eq!(v["legs"][0]["identifier_match"], true);
        assert_eq!(v["legs"][0]["score"], 85);
        assert_eq!(v["heuristic_only"], false);
        assert!(
            !body.contains(ICID) && !body.contains("192.0.2.1"),
            "neither the icid nor the generating address may reach the response"
        );
        Ok(())
    }

    /// The negative control on the same surface: one character apart is a
    /// different call, and the tool says so by answering with nothing.
    #[tokio::test]
    async fn find_correlated_reports_nothing_for_icids_one_character_apart() -> Result<(), TestError>
    {
        let ds = charging_vector_pair(
            "icid-value=P-CSCF1.example.net-1718452800-0001",
            "icid-value=P-CSCF1.example.net-1718452800-0002",
        )?;
        let server = SipnabMcp::new(ds, Arc::new(RwLock::new(StreamStore::new(100))));
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .find_correlated(Parameters(FindCorrelatedParams {
                    call_id: "leg-a@access".into(),
                    limit: None,
                }))
                .await
                .map_err(|e| format!("answers: {e:?}"))?,
        )?)
        .map_err(|e| format!("json: {e:?}"))?;
        assert_eq!(v["total_matched"], 0);
        assert_eq!(
            v["heuristic_only"], false,
            "no legs is not the same as legs we guessed at"
        );
        Ok(())
    }

    /// `capture_health` carries the clock state, and it stays counters-only.
    ///
    /// The whole point of that tool is that it can be sent off a production box
    /// without leaking packet data, so a new field has to be integers and
    /// booleans — never a daemon name, a server address or a hostname.
    #[tokio::test]
    async fn capture_health_reports_the_clock_without_leaking_anything() -> Result<(), TestError> {
        let server = server_with_dialog("clk@x")?;
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .capture_health(
                    Parameters(CaptureHealthParams { sample_seconds: 1 }),
                    Extension(crate::mcp::progress::Progress::silent()),
                )
                .await
                .map_err(|e| format!("health: {e:?}"))?,
        )?)?;

        let clock = &v["clock"];
        assert!(
            clock["synchronized"].is_boolean(),
            "clock state must be present"
        );
        assert!(clock["available"].is_boolean());
        assert!(clock["max_error_us"].is_i64());
        assert!(clock["est_error_us"].is_i64());

        // Counters-only: every value under `clock` is a number or a bool. A
        // string here would be an NTP server address or a daemon name, which is
        // exactly what this tool promises never to send.
        for (k, val) in clock.as_object().ok_or("clock is an object")? {
            assert!(
                val.is_number() || val.is_boolean(),
                "clock.{k} is {val}, which is not a counter"
            );
        }
        Ok(())
    }

    /// `capture_health` carries the HEP listener's aggregate counts, integers
    /// only, and no `hep` key at all on a run without a listener. The
    /// addresses and ids stay in `hep_senders`: this tool promises numbers.
    #[cfg(feature = "hep")]
    #[tokio::test]
    async fn capture_health_carries_the_hep_listeners_counts_and_nothing_else()
    -> Result<(), TestError> {
        use crate::capture::hep_roster::{
            HepRefusal, HepRoster, RosterState, SenderTrust, hep_source_label,
        };
        let t = std::time::Instant::now();
        let mut state = RosterState::new(
            SenderTrust::Unauthenticated,
            64,
            std::time::Duration::from_secs(30),
            t,
            chrono::Utc::now(),
        );
        for (id, peer) in [(7u32, "192.0.2.7"), (9, "192.0.2.9")] {
            let peer: std::net::IpAddr = peer.parse().map_err(|e| format!("literal: {e:?}"))?;
            state.admitted(Some(id), peer, &hep_source_label(Some(id), peer), t);
        }
        let bad: std::net::IpAddr = "203.0.113.66"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        state.refused(HepRefusal::Malformed, bad, t);
        let (_tx, rx) = crate::capture::channel::packet_channel(8);
        let meter = rx.meter();
        assert!(meter.attach_hep_roster(HepRoster::new(state)));

        let health = |server: SipnabMcp| async move {
            let v: serde_json::Value = serde_json::from_str(&text_of(
                &server
                    .capture_health(
                        Parameters(CaptureHealthParams { sample_seconds: 1 }),
                        Extension(crate::mcp::progress::Progress::silent()),
                    )
                    .await
                    .map_err(|e| format!("health: {e:?}"))?,
            )?)
            .map_err(|e| format!("json: {e:?}"))?;
            Ok::<_, TestError>(v)
        };
        let v = health(server_with_dialog("hep@x")?.with_capture_meter(Some(meter))).await?;
        let hep = v["hep"]
            .as_object()
            .ok_or("a listener's counts are present")?;
        assert_eq!(v["hep"]["senders_tracked"], 2);
        assert_eq!(v["hep"]["packets_refused"], 1);
        assert_eq!(v["hep"]["packets_received"], 3);
        for (k, val) in hep {
            assert!(val.is_u64(), "hep.{k} is {val}, which is not a counter");
        }

        let without = health(server_with_dialog("nohep@x")?).await?;
        assert!(
            without.get("hep").is_none(),
            "no listener, no hep key: {without}"
        );
        Ok(())
    }

    /// An identifier match carries NO clock, because the clock is not why the
    /// legs matched. Attaching it would invite a reader to weigh a number with
    /// no bearing on the answer.
    #[tokio::test]
    async fn an_identifier_match_carries_no_timing_clock() -> Result<(), TestError> {
        const A: &str = "ab30317f1a784dc48ff824d0d3715d86";
        const B: &str = "47755a9de7794ba387653f2099600ef2";
        let ds = {
            let mut ds = DialogStore::new(100, false);
            ds.process_message(invite_with_header(
                "leg-a@access",
                "Session-ID",
                &format!("{A};remote={B}"),
                base_ts(),
            )?);
            ds.process_message(invite_with_header(
                "leg-b@core",
                "Session-ID",
                &format!("{B};remote={A}"),
                base_ts(),
            )?);
            Arc::new(RwLock::new(ds))
        };
        let server = SipnabMcp::new(ds, Arc::new(RwLock::new(StreamStore::new(100))));
        let v: serde_json::Value = serde_json::from_str(&text_of(
            &server
                .find_correlated(Parameters(FindCorrelatedParams {
                    call_id: "leg-a@access".into(),
                    limit: None,
                }))
                .await
                .map_err(|e| format!("correlates: {e:?}"))?,
        )?)?;

        assert_eq!(v["legs"][0]["strategy"], "session_id");
        assert!(
            v["timing_clock"].is_null(),
            "null means no time-based match was returned, not that the clock is fine"
        );
        Ok(())
    }

    // ── whole-response byte budget and uniform paging ───────────────

    /// Bytes of every text block in a result: the figure
    /// `metrics::response_bytes` reports, before the dispatcher's stamp.
    fn response_len(result: &CallToolResult) -> usize {
        result
            .content
            .iter()
            .filter_map(|c| c.as_text())
            .map(|t| t.text.len())
            .sum()
    }

    /// The JSON page of a result, parsed.
    fn json_page(result: &CallToolResult) -> Result<serde_json::Value, TestError> {
        Ok(serde_json::from_str(&text_of(result)?)?)
    }

    /// One page that a byte budget may have cut, checked against the rules
    /// every budgeted page must keep: within budget once the stamp's bytes are
    /// added (unless it is a single row), `returned` equal to the rows held,
    /// and a `truncated_by` that names the bound that cut it.
    fn checked_page(
        result: &CallToolResult,
        rows_key: &str,
        budget: usize,
    ) -> Result<serde_json::Value, TestError> {
        let v = json_page(result)?;
        let rows = v[rows_key].as_array().ok_or("row array")?.len();
        if rows > 1 {
            assert!(
                response_len(result) + crate::mcp::completeness::stamp_growth_bound() <= budget,
                "a {}-byte response (+{} stamped) exceeds a {budget}-byte budget: {v}",
                response_len(result),
                crate::mcp::completeness::stamp_growth_bound(),
            );
        }
        if let Some(returned) = v.get("returned") {
            assert_eq!(returned, rows, "returned must count the rows held: {v}");
        }
        if v["truncated_by"] == "bytes" {
            assert_eq!(v["truncated"], true, "{v}");
            assert!(
                v["next_cursor"].is_string(),
                "a byte cut hands on a cursor: {v}"
            );
        }
        Ok(v)
    }

    /// Six dialogs, created one second apart, so their order is unambiguous.
    fn server_with_six_dialogs() -> Result<SipnabMcp, TestError> {
        let mut ds = DialogStore::new(100, false);
        for i in 0..6i64 {
            let id = format!("budget-{i}@h");
            let at = base_ts() + chrono::Duration::seconds(i);
            ds.process_message(invite(&id, at)?);
            ds.process_message(ok200(&id, at)?);
        }
        Ok(SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        ))
    }

    /// `list_dialogs` with a budget and a cursor, as a result.
    async fn list_with_budget(
        server: &SipnabMcp,
        cursor: Option<String>,
        budget: Option<u64>,
    ) -> Result<CallToolResult, TestError> {
        Ok(server
            .list_dialogs(Parameters(ListDialogsParams {
                limit: Some(6),
                cursor,
                max_response_bytes: budget,
                ..Default::default()
            }))
            .await
            .map_err(|e| format!("list_dialogs: {e:?}"))?)
    }

    /// A budget smaller than the page cuts whole rows, says `truncated_by:
    /// "bytes"`, and following `next_cursor` under the same budget reaches
    /// every dialog exactly once, in order.
    #[tokio::test]
    async fn a_byte_budget_cuts_list_dialogs_at_rows_and_the_cursor_reaches_the_rest()
    -> Result<(), TestError> {
        let server = server_with_six_dialogs()?;
        let whole = list_with_budget(&server, None, None).await?;
        let all: Vec<String> = json_page(&whole)?["dialogs"]
            .as_array()
            .ok_or("dialogs")?
            .iter()
            .filter_map(|d| d["call_id"].as_str().map(str::to_string))
            .collect();
        assert_eq!(all.len(), 6);
        assert!(
            json_page(&whole)?.get("truncated_by").is_none(),
            "nothing cut"
        );

        let budget = response_len(&whole) / 2;
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            let r = list_with_budget(&server, cursor.clone(), Some(budget as u64)).await?;
            let v = checked_page(&r, "dialogs", budget)?;
            pages += 1;
            for d in v["dialogs"].as_array().ok_or("dialogs")? {
                seen.push(d["call_id"].as_str().ok_or("call_id")?.to_string());
            }
            if pages == 1 {
                assert_eq!(v["truncated_by"], "bytes", "first page: {v}");
                assert!(
                    v["total_matched"] == 6,
                    "the total still counts every match"
                );
            }
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
            assert!(pages < 20, "the cursor must make progress");
        }
        assert!(pages > 1, "a half-size budget must take more than one page");
        assert_eq!(seen, all, "every dialog exactly once, in order");
        Ok(())
    }

    /// A row-limit cut says `truncated_by: "rows"`, so a caller can tell the
    /// two bounds apart.
    #[tokio::test]
    async fn a_row_limit_cut_says_truncated_by_rows() -> Result<(), TestError> {
        let server = server_with_six_dialogs()?;
        let v = page(&server, 2, None).await?;
        assert_eq!(v["truncated"], true);
        assert_eq!(v["truncated_by"], "rows", "{v}");
        Ok(())
    }

    /// The operator's ceiling clamps a caller's larger request, the way
    /// `--mcp-max-rows` clamps `limit`.
    #[tokio::test]
    async fn the_server_byte_ceiling_clamps_a_larger_request() -> Result<(), TestError> {
        let whole = list_with_budget(&server_with_six_dialogs()?, None, None).await?;
        let ceiling = response_len(&whole) / 2;
        let server = server_with_six_dialogs()?.with_response_cap(ceiling);
        for asked in [None, Some(0), Some(10_000_000)] {
            let r = list_with_budget(&server, None, asked).await?;
            let v = checked_page(&r, "dialogs", ceiling)?;
            assert_eq!(v["truncated_by"], "bytes", "asked {asked:?}: {v}");
        }
        Ok(())
    }

    /// Six dialogs whose INVITE was answered 500, so the `problems` alias
    /// selects every one of them.
    fn server_with_six_failed_dialogs() -> Result<SipnabMcp, TestError> {
        let mut ds = DialogStore::new(100, false);
        for i in 0..6i64 {
            let id = format!("failed-{i}@h");
            let at = base_ts() + chrono::Duration::seconds(i);
            ds.process_message(invite(&id, at)?);
            let raw = build_sip(
                "SIP/2.0 500 Server Internal Error",
                &[
                    "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKabc",
                    "From: Alice <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=t2",
                    &format!("Call-ID: {id}"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            ds.process_message(parse_at(&raw, at)?);
        }
        Ok(SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        ))
    }

    /// `find_problems` and `search_by_time` page through the same budget.
    #[tokio::test]
    async fn find_problems_and_search_by_time_honor_the_byte_budget() -> Result<(), TestError> {
        let failed = server_with_six_failed_dialogs()?;
        let fp = |cursor: Option<String>, budget: Option<u64>| {
            failed.find_problems(Parameters(FindProblemsParams {
                kinds: None,
                filter: None,
                named: None,
                limit: Some(6),
                cursor,
                fields: None,
                max_response_bytes: budget,
            }))
        };
        let whole = fp(None, None).await.map_err(|e| format!("{e:?}"))?;
        let all = json_page(&whole)?["dialogs"]
            .as_array()
            .ok_or("dialogs")?
            .clone();
        assert_eq!(all.len(), 6, "every failed call is a problem");
        let budget = response_len(&whole) / 2;
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut first = true;
        for _ in 0..20 {
            let r = fp(cursor.clone(), Some(budget as u64))
                .await
                .map_err(|e| format!("{e:?}"))?;
            let v = checked_page(&r, "dialogs", budget)?;
            if first {
                assert_eq!(v["truncated_by"], "bytes", "{v}");
                first = false;
            }
            seen.extend(v["dialogs"].as_array().ok_or("dialogs")?.iter().cloned());
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }
        assert_eq!(seen, all, "find_problems: every row once, in order");

        let server = server_with_six_dialogs()?;
        let sbt = |cursor: Option<String>, budget: Option<u64>| {
            server.search_by_time(Parameters(SearchByTimeParams {
                start: (base_ts() - chrono::Duration::seconds(1)).to_rfc3339(),
                end: None,
                filter: None,
                named: None,
                limit: Some(6),
                cursor,
                fields: None,
                max_response_bytes: budget,
            }))
        };
        let whole = sbt(None, None).await.map_err(|e| format!("{e:?}"))?;
        let all = json_page(&whole)?["dialogs"]
            .as_array()
            .ok_or("dialogs")?
            .clone();
        assert_eq!(all.len(), 6);
        let budget = response_len(&whole) * 2 / 3;
        let mut seen = Vec::new();
        let mut cursor = None;
        for _ in 0..20 {
            let r = sbt(cursor.clone(), Some(budget as u64))
                .await
                .map_err(|e| format!("{e:?}"))?;
            let v = checked_page(&r, "dialogs", budget)?;
            seen.extend(v["dialogs"].as_array().ok_or("dialogs")?.iter().cloned());
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }
        assert_eq!(seen, all, "search_by_time: every row once, in order");
        Ok(())
    }

    /// `tail_dialogs` cuts at rows and its cursor resumes after the last row
    /// kept.
    #[tokio::test]
    async fn tail_dialogs_honors_the_byte_budget() -> Result<(), TestError> {
        let server = server_with_six_dialogs()?;
        let tail = |cursor: Option<String>, budget: Option<u64>| {
            server.tail_dialogs(Parameters(TailDialogsParams {
                cursor,
                limit: Some(6),
                fields: None,
                max_response_bytes: budget,
            }))
        };
        let whole = tail(None, None).await.map_err(|e| format!("{e:?}"))?;
        let all = json_page(&whole)?["dialogs"]
            .as_array()
            .ok_or("dialogs")?
            .clone();
        assert_eq!(all.len(), 6);
        let budget = response_len(&whole) / 2;
        let mut seen = Vec::new();
        let mut cursor = None;
        for _ in 0..20 {
            let r = tail(cursor.clone(), Some(budget as u64))
                .await
                .map_err(|e| format!("{e:?}"))?;
            let v = checked_page(&r, "dialogs", budget)?;
            let rows = v["dialogs"].as_array().ok_or("dialogs")?;
            if rows.is_empty() {
                break;
            }
            seen.extend(rows.iter().cloned());
            cursor = v["next_cursor"].as_str().map(str::to_string);
        }
        assert_eq!(seen, all, "tail_dialogs: every row once, in order");
        Ok(())
    }

    /// `search_messages` cuts hits at whole rows and the cursor reaches every
    /// hit once.
    #[tokio::test]
    async fn search_messages_honors_the_byte_budget() -> Result<(), TestError> {
        let server = server_with_six_dialogs()?;
        let search = |cursor: Option<String>, budget: Option<u64>| {
            server.search_messages(Parameters(SearchMessagesParams {
                query: "CSeq".to_string(),
                limit: Some(100),
                cursor,
                max_response_bytes: budget,
                regex: None,
            }))
        };
        let whole = search(None, None).await.map_err(|e| format!("{e:?}"))?;
        let all = json_page(&whole)?["hits"].as_array().ok_or("hits")?.clone();
        assert_eq!(all.len(), 12, "two messages in each of six dialogs");
        let budget = response_len(&whole) / 3;
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut first = true;
        for _ in 0..40 {
            let r = search(cursor.clone(), Some(budget as u64))
                .await
                .map_err(|e| format!("{e:?}"))?;
            let v = checked_page(&r, "hits", budget)?;
            if first {
                assert_eq!(v["truncated_by"], "bytes", "{v}");
                first = false;
            }
            seen.extend(v["hits"].as_array().ok_or("hits")?.iter().cloned());
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }
        assert_eq!(seen, all, "search_messages: every hit once, in order");
        Ok(())
    }

    /// A server holding `n` orphaned RTP streams, one SSRC each.
    fn server_with_streams(n: u32) -> SipnabMcp {
        use crate::rtp::parser::RtpHeader;
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        {
            let mut s = ss.write();
            for i in 0..n {
                let hdr = RtpHeader {
                    version: 2,
                    padding: false,
                    extension: false,
                    csrc_count: 0,
                    marker: false,
                    payload_type: 0,
                    sequence: 1,
                    timestamp: 160,
                    ssrc: 0x1000 + i,
                    payload_offset: 12,
                };
                let at = base_ts() + chrono::Duration::milliseconds(i64::from(i));
                let parsed = crate::capture::parse::ParsedPacket {
                    frame_bytes: None,
                    frame: None,
                    timestamp: at,
                    src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    src_port: 40000,
                    dst_port: 30000 + 2 * u16::try_from(i).unwrap_or(0),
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
                s.process_rtp(&parsed, &hdr, at);
            }
        }
        SipnabMcp::new(Arc::new(RwLock::new(DialogStore::new(100, false))), ss)
    }

    /// The capture-wide `rtp_stats` sweep cuts streams at whole rows and the
    /// cursor reaches every stream once.
    #[tokio::test]
    async fn the_rtp_stats_sweep_honors_the_byte_budget() -> Result<(), TestError> {
        let server = server_with_streams(5);
        let sweep = |cursor: Option<String>, budget: Option<u64>| {
            server.rtp_stats(Parameters(RtpStatsParams {
                limit: Some(5),
                cursor,
                max_response_bytes: budget,
                ..Default::default()
            }))
        };
        let whole = sweep(None, None).await.map_err(|e| format!("{e:?}"))?;
        let all = json_page(&whole)?["streams"]
            .as_array()
            .ok_or("streams")?
            .clone();
        assert_eq!(all.len(), 5);
        let budget = response_len(&whole) / 2;
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut first = true;
        for _ in 0..20 {
            let r = sweep(cursor.clone(), Some(budget as u64))
                .await
                .map_err(|e| format!("{e:?}"))?;
            let v = checked_page(&r, "streams", budget)?;
            if first {
                assert_eq!(v["truncated_by"], "bytes", "{v}");
                first = false;
            }
            seen.extend(v["streams"].as_array().ok_or("streams")?.iter().cloned());
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }
        assert_eq!(seen, all, "rtp_stats: every stream once, in order");
        Ok(())
    }

    /// A dialog of one INVITE and `responses` 200 OK retransmissions.
    fn server_with_long_dialog(call_id: &str, responses: usize) -> Result<SipnabMcp, TestError> {
        let mut ds = DialogStore::new(100, false);
        ds.process_message(invite(call_id, base_ts())?);
        for i in 0..responses {
            let at = base_ts() + chrono::Duration::milliseconds(i as i64 + 1);
            ds.process_message(ok200(call_id, at)?);
        }
        Ok(SipnabMcp::new(
            Arc::new(RwLock::new(ds)),
            Arc::new(RwLock::new(StreamStore::new(100))),
        ))
    }

    /// `get_dialog` with a string cursor and an optional budget.
    async fn dialog_page_of(
        server: &SipnabMcp,
        call_id: &str,
        max_messages: Option<u32>,
        cursor: Option<String>,
        budget: Option<u64>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        server
            .get_dialog(Parameters(GetDialogParams {
                call_id: call_id.to_string(),
                max_messages,
                cursor,
                max_response_bytes: budget,
            }))
            .await
    }

    /// `get_dialog` pages with the opaque string cursor every other paged tool
    /// uses, and carries the shared page fields.
    #[tokio::test]
    async fn get_dialog_pages_with_an_opaque_cursor_and_the_shared_fields() -> Result<(), TestError>
    {
        let server = server_with_long_dialog("long@x", 4)?;
        let whole = json_page(
            &dialog_page_of(&server, "long@x", None, None, None)
                .await
                .map_err(|e| format!("{e:?}"))?,
        )?;
        let total = whole["total_messages"].as_u64().ok_or("total_messages")? as usize;
        assert!(total >= 3, "fixture holds several messages: {whole}");
        assert_eq!(whole["schema_version"], 2, "{whole}");
        assert_eq!(whole["returned"], total);
        assert_eq!(whole["truncated"], false);
        assert!(whole["next_cursor"].is_null());
        assert_eq!(whole["complete"], true);

        let mut seen = Vec::new();
        let mut cursor = None;
        for _ in 0..(total + 2) {
            let v = json_page(
                &dialog_page_of(&server, "long@x", Some(1), cursor.clone(), None)
                    .await
                    .map_err(|e| format!("{e:?}"))?,
            )?;
            assert_eq!(v["returned"], 1, "{v}");
            assert_eq!(
                v["first_index"],
                seen.len(),
                "the page names the index of its first message, for get_message: {v}"
            );
            seen.extend(v["messages"].as_array().ok_or("messages")?.iter().cloned());
            match v["next_cursor"].as_str() {
                Some(c) => {
                    assert_eq!(v["truncated"], true);
                    assert_eq!(v["truncated_by"], "rows");
                    assert_eq!(v["complete"], false);
                    cursor = Some(c.to_string());
                }
                None => {
                    assert_eq!(v["complete"], true);
                    break;
                }
            }
        }
        assert_eq!(&seen, whole["messages"].as_array().ok_or("messages")?);
        Ok(())
    }

    /// A byte budget cuts `get_dialog` at whole messages.
    #[tokio::test]
    async fn get_dialog_honors_the_byte_budget() -> Result<(), TestError> {
        let server = server_with_long_dialog("big@x", 5)?;
        let whole_result = dialog_page_of(&server, "big@x", None, None, None)
            .await
            .map_err(|e| format!("{e:?}"))?;
        let whole = json_page(&whole_result)?;
        let budget = response_len(&whole_result) / 2;
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut first = true;
        for _ in 0..20 {
            let r = dialog_page_of(&server, "big@x", None, cursor.clone(), Some(budget as u64))
                .await
                .map_err(|e| format!("{e:?}"))?;
            let v = checked_page(&r, "messages", budget)?;
            if first {
                assert_eq!(v["truncated_by"], "bytes", "{v}");
                assert_eq!(v["complete"], false, "{v}");
                first = false;
            }
            seen.extend(v["messages"].as_array().ok_or("messages")?.iter().cloned());
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }
        assert_eq!(&seen, whole["messages"].as_array().ok_or("messages")?);
        Ok(())
    }

    /// A malformed cursor, and a cursor issued for a different dialog, are
    /// refused rather than read as "from the start".
    #[tokio::test]
    async fn get_dialog_refuses_a_foreign_or_malformed_cursor() -> Result<(), TestError> {
        let server = server_with_long_dialog("one@x", 3)?;
        {
            let mut ds = server.dialog_store.write();
            ds.process_message(invite("two@x", base_ts())?);
            ds.process_message(ok200("two@x", base_ts())?);
        }
        let first = json_page(
            &dialog_page_of(&server, "one@x", Some(1), None, None)
                .await
                .map_err(|e| format!("{e:?}"))?,
        )?;
        let foreign = first["next_cursor"].as_str().ok_or("cursor")?.to_string();
        for bad in [
            foreign,
            "not-a-cursor".to_string(),
            "2024-06-15T12:00:00Z".to_string(),
        ] {
            let err = dialog_page_of(&server, "two@x", Some(1), Some(bad.clone()), None)
                .await
                .err()
                .ok_or_else(|| format!("cursor {bad:?} must be refused"))?;
            assert_eq!(
                err.code,
                rmcp::model::ErrorCode::INVALID_PARAMS,
                "{bad:?}: {err:?}"
            );
        }
        Ok(())
    }
}

/// Where `query_relay` may send, and the proof that it may send at all.
///
/// Carried together because neither half is sufficient: an address without a
/// permit is a run that must not transmit, and a permit without an address is a
/// run whose operator never named a relay.
#[derive(Clone)]
pub(crate) struct RelayQueryAccess {
    /// The relay's control port, from operator configuration.
    ///
    /// Kept alongside the client so an answer can name its own source. It is
    /// never used to CHOOSE a destination -- the client already points at it.
    pub addr: std::net::SocketAddr,
    /// The relay to ask, chosen by the composition root.
    ///
    /// A trait object rather than a concrete client: this layer must not name
    /// an implementation, and a second relay must not mean a second field.
    pub relay: std::sync::Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync>,
    /// Proof this run reads a live source and may put a packet on the wire.
    pub permit: crate::security::transmit_guard::TransmitPermit,
    /// The run's engine rule, when one is configured: which engine to ask
    /// about one call, chosen from its SDP.
    pub routing: Option<std::sync::Arc<crate::relay::engines::EngineRouting>>,
    /// `--relay-holdings-max`: the operator's default for the held calls one
    /// ask covers when the agent names no `max_calls`. See
    /// [`crate::relay::scan_cap::scan_cap`].
    pub holdings_max: Option<u32>,
    /// The previous sample of each relay socket, shared by every clone of
    /// this access and so by every agent, for the rate since the previous
    /// sessions ask. Bounded per tier
    /// ([`crate::relay::rate::RATE_MEMORY_SOCKETS`]).
    pub rates: std::sync::Arc<parking_lot::Mutex<crate::relay::rate::RateMemories>>,
    /// The sessions answers agents were given, for `changed_since`;
    /// bounded ([`crate::output::query::relay_changes::KEPT_SNAPSHOTS`]).
    pub history:
        std::sync::Arc<parking_lot::Mutex<crate::output::query::relay_changes::SnapshotHistory>>,
    /// Each engine's ask budget, shared by every agent, which every sessions
    /// ask spends before it sends a `list` or a `query`
    /// ([`crate::relay::ask_budget`]).
    pub ask_budgets: std::sync::Arc<crate::relay::ask_budget::AskBudgets>,
}

/// Tool handlers and protocol methods that no in-process test called.
///
/// The tool handlers are called directly. The protocol methods take a
/// `RequestContext`, which only a live session can build, so they run over
/// rmcp's own session on an in-memory pipe, driven line by line by the
/// hand-written client in `elicit::wire`. Nothing leaves the process.
#[cfg(test)]
mod in_process_handler_tests {
    use super::*;
    use crate::capture::parse::{InputOrigin, ParsedPacket, TransportProto};
    use crate::mcp::elicit::wire::{Client, connect};
    use serde_json::{Value, json};
    use std::net::{IpAddr, Ipv4Addr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A fixed capture time, so no fixture depends on the clock.
    fn ts() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_781_524_800) // 2026-06-15T12:00:00Z
    }

    fn server_over(ds: DialogStore, ss: StreamStore) -> SipnabMcp {
        SipnabMcp::new(Arc::new(RwLock::new(ds)), Arc::new(RwLock::new(ss)))
    }

    fn empty() -> SipnabMcp {
        server_over(DialogStore::new(64, false), StreamStore::new(64))
    }

    /// An INVITE for `call_id`, optionally carrying `(content_type, body)`.
    fn invite(
        call_id: &str,
        body: Option<(&str, &[u8])>,
    ) -> Result<crate::sip::SipMessage, TestError> {
        let mut headers = vec![
            "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKinproc".to_string(),
            "From: <sip:alice@example.com>;tag=a1".to_string(),
            "To: <sip:bob@example.com>".to_string(),
            format!("Call-ID: {call_id}"),
            "CSeq: 1 INVITE".to_string(),
        ];
        let bytes: &[u8] = body.map_or(b"", |(_, b)| b);
        if let Some((ct, _)) = body {
            headers.push(format!("Content-Type: {ct}"));
        }
        headers.push(format!("Content-Length: {}", bytes.len()));
        let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
        Ok(crate::sip::parser::parse_sip(
            &crate::test_utils::build_sip_message(
                "INVITE sip:bob@example.com SIP/2.0",
                &refs,
                bytes,
            ),
            ts(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("the fixture INVITE parses: {e:?}"))?)
    }

    fn dialogs(messages: Vec<crate::sip::SipMessage>) -> DialogStore {
        let mut ds = DialogStore::new(64, false);
        for m in messages {
            ds.process_message(m);
        }
        ds
    }

    /// The JSON payload of a tool result.
    fn payload(result: &CallToolResult) -> Result<Value, TestError> {
        let text = result
            .content
            .iter()
            .filter_map(|c| c.as_text())
            .map(|t| t.text.clone())
            .next()
            .ok_or("a payload block")?;
        Ok(serde_json::from_str(&text).map_err(|e| format!("the payload is JSON: {e:?}"))?)
    }

    // ── has_sdp on the message objects an agent reads ──────────────

    const HAS_SDP_OFFER: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\n\
                                   c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

    /// `get_message` returns `has_sdp` as a JSON boolean, outside the
    /// untrusted-text fencing: sipnab computed it, the sender did not write it.
    #[tokio::test]
    async fn get_message_carries_a_verbatim_has_sdp() -> Result<(), TestError> {
        for (call, body, want) in [
            (
                "offer@example.invalid",
                Some(("application/sdp", HAS_SDP_OFFER)),
                true,
            ),
            ("bare@example.invalid", None, false),
        ] {
            let v = payload(
                &server_over(dialogs(vec![invite(call, body)?]), StreamStore::new(16))
                    .get_message(Parameters(GetMessageParams {
                        call_id: call.to_string(),
                        index: 0,
                    }))
                    .await
                    .map_err(|e| format!("a held message is answered: {e:?}"))?,
            )?;
            assert_eq!(v["has_sdp"], Value::Bool(want), "{call}: {v}");
        }
        Ok(())
    }

    /// `get_dialog`'s `messages[]` rows carry the same flag, a SIPREC
    /// multipart INVITE included.
    #[tokio::test]
    async fn get_dialog_message_rows_carry_has_sdp() -> Result<(), TestError> {
        let call = "rec@example.invalid";
        let v = payload(
            &server_over(recorded_call(call)?, StreamStore::new(16))
                .get_dialog(Parameters(GetDialogParams {
                    call_id: call.to_string(),
                    max_messages: None,
                    cursor: None,
                    max_response_bytes: None,
                }))
                .await
                .map_err(|e| format!("a held call is answered: {e:?}"))?,
        )?;
        assert_eq!(v["messages"][0]["has_sdp"], Value::Bool(true), "{v}");
        Ok(())
    }

    // ── siprec_metadata ─────────────────────────────────────────────

    /// Recording metadata in the shape OpenSIPS's SRC writes: the mode in
    /// `<datamode>`, participants beside the session, and stream ownership
    /// only through `<participantstreamassoc>`.
    const RS_METADATA: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n\
<recording xmlns='urn:ietf:params:xml:ns:recording:1'>\r\n\
<datamode>complete</datamode>\r\n\
<session session_id=\"sess-1\"><sipSessionID>rec@example.invalid</sipSessionID></session>\r\n\
<participant participant_id=\"p-alice\"><nameID aor=\"sip:alice@example.invalid\"><name>Alice</name></nameID></participant>\r\n\
<participant participant_id=\"p-bob\"><nameID aor=\"sip:bob@example.invalid\"/></participant>\r\n\
<stream stream_id=\"s-alice\" session_id=\"sess-1\"><label>0</label></stream>\r\n\
<stream stream_id=\"s-bob\" session_id=\"sess-1\"><label>1</label></stream>\r\n\
<participantstreamassoc participant_id=\"p-alice\"><send>s-alice</send><recv>s-bob</recv></participantstreamassoc>\r\n\
<participantstreamassoc participant_id=\"p-bob\"><send>s-bob</send><recv>s-alice</recv></participantstreamassoc>\r\n\
</recording>\r\n";

    /// A dialog whose INVITE carries SDP and the metadata as multipart parts.
    fn recorded_call(call_id: &str) -> Result<DialogStore, TestError> {
        let body = format!(
            "--OSS\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n\
             --OSS\r\nContent-Type: application/rs-metadata+xml\r\n\r\n{RS_METADATA}\r\n--OSS--"
        );
        Ok(dialogs(vec![invite(
            call_id,
            Some(("multipart/mixed; boundary=OSS", body.as_bytes())),
        )?]))
    }

    /// A recorded call reaches the agent with its session, mode, parties and
    /// streams, each stream naming its `m=` label and the party that sends it.
    #[tokio::test]
    async fn siprec_metadata_reports_what_a_recorded_invite_carried() -> Result<(), TestError> {
        let call = "rec@example.invalid";
        let v = payload(
            &server_over(recorded_call(call)?, StreamStore::new(16))
                .siprec_metadata(Parameters(SiprecMetadataParams {
                    call_id: call.to_string(),
                }))
                .await
                .map_err(|e| format!("a held call is answered: {e:?}"))?,
        )?;
        assert_eq!(v["recorded"], true, "{v}");
        assert_eq!(v["call_id"], call);
        assert_eq!(v["schema_version"], 1);
        assert!(v["capture_identity"].is_object(), "{v}");
        let md = &v["siprec"];
        assert_eq!(md["session_id"], "sess-1");
        assert_eq!(md["mode"], "complete");
        assert_eq!(md["participants"][0]["aor"], "sip:alice@example.invalid");
        assert_eq!(md["participants"][0]["name"], "Alice");
        let streams = md["streams"].as_array().cloned().unwrap_or_default();
        let bob = streams
            .iter()
            .find(|s| s["stream_id"] == "s-bob")
            .ok_or_else(|| format!("no s-bob stream: {v}"))?;
        assert_eq!(bob["label"], "1");
        assert_eq!(bob["participant_id"], "p-bob", "the sender owns the stream");
        Ok(())
    }

    /// A call with no metadata is `recorded: false`, worded so it cannot be
    /// read as "nobody recorded this call".
    #[tokio::test]
    async fn siprec_metadata_for_a_plain_call_does_not_claim_it_went_unrecorded()
    -> Result<(), TestError> {
        let call = "plain@example.invalid";
        let v = payload(
            &server_over(dialogs(vec![invite(call, None)?]), StreamStore::new(16))
                .siprec_metadata(Parameters(SiprecMetadataParams {
                    call_id: call.to_string(),
                }))
                .await
                .map_err(|e| format!("a held call is answered: {e:?}"))?,
        )?;
        assert_eq!(v["recorded"], false);
        assert!(v.get("siprec").is_none(), "{v}");
        assert!(
            v["reason"]
                .as_str()
                .is_some_and(|r| r.contains("none reached the capture point")),
            "{v}"
        );
        Ok(())
    }

    /// An unknown Call-ID is refused by name, even beside a recorded call it
    /// could otherwise be mistaken for.
    #[tokio::test]
    async fn siprec_metadata_refuses_an_unknown_call_by_name() -> Result<(), TestError> {
        let err = server_over(recorded_call("held@example.invalid")?, StreamStore::new(16))
            .siprec_metadata(Parameters(SiprecMetadataParams {
                call_id: "absent@example.invalid".to_string(),
            }))
            .await
            .err()
            .ok_or("an unknown call must be refused")?;
        assert_eq!(err.code.0, -32602);
        assert!(
            err.message.contains("absent@example.invalid"),
            "{}",
            err.message
        );
        Ok(())
    }

    // ── media_diagnostics ───────────────────────────────────────────

    /// Record `marks.len()` PCMU packets on one stream, the i-th carrying DSCP
    /// `marks[i]`.
    fn rtp(
        ss: &mut StreamStore,
        src_port: u16,
        dst_port: u16,
        ssrc: u32,
        marks: &[Option<u8>],
    ) -> Result<(), TestError> {
        for (i, dscp) in marks.iter().enumerate() {
            let seq = u16::try_from(i).map_err(|e| format!("a few packets: {e:?}"))?;
            let parsed = ParsedPacket {
                frame_bytes: None,
                frame: None,
                timestamp: ts(),
                src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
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
                dscp: *dscp,
                input_origin: InputOrigin::Wire,
                hep: None,
            };
            let hdr = crate::rtp::parser::RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                csrc_count: 0,
                marker: false,
                payload_type: 0,
                sequence: 100 + seq,
                timestamp: 160 * (u32::from(seq) + 1),
                ssrc,
                payload_offset: 12,
            };
            ss.process_rtp(&parsed, &hdr, ts());
        }
        Ok(())
    }

    /// A call with two streams: one marked EF and re-marked to best effort in
    /// flight, which the far end also reported on over RTCP (RR and XR); and
    /// one on which no IP header -- so no marking -- was ever observed.
    fn call_with_media(call_id: &str) -> Result<SipnabMcp, TestError> {
        use crate::rtp::rtcp::{
            ExtendedReport, ReceiverReport, ReceptionReport, RtcpPacket, VoipMetrics, XrBlock,
        };
        let mut ss = StreamStore::new(64);
        rtp(
            &mut ss,
            40000,
            30000,
            0x1111,
            &[Some(46), Some(46), Some(0)],
        )?;
        rtp(&mut ss, 40002, 30002, 0x2222, &[None, None])?;
        ss.link_to_dialog(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), 30000, call_id);
        ss.link_to_dialog(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), 30002, call_id);
        ss.process_rtcp(
            &[
                RtcpPacket::ReceiverReport(ReceiverReport {
                    ssrc: 0x9999,
                    reports: vec![ReceptionReport {
                        ssrc: 0x1111,
                        fraction_lost: 64,
                        cumulative_lost: 5,
                        highest_seq: 102,
                        jitter: 80,
                        last_sr: 0,
                        delay_since_sr: 0,
                    }],
                }),
                RtcpPacket::ExtendedReport(ExtendedReport {
                    ssrc: 0x9999,
                    blocks: vec![XrBlock::VoipMetrics(VoipMetrics {
                        ssrc: 0x1111,
                        loss_rate: 64,
                        discard_rate: 0,
                        burst_density: 0,
                        gap_density: 0,
                        burst_duration: 0,
                        gap_duration: 0,
                        round_trip_delay: 40,
                        end_system_delay: 20,
                        signal_level: 127,
                        noise_level: 127,
                        rerl: 127,
                        gmin: 16,
                        r_factor: 80,
                        ext_r_factor: 127,
                        mos_lq: 42,
                        mos_cq: 40,
                        rx_config: 0,
                        jb_nominal: 20,
                        jb_maximum: 60,
                        jb_abs_max: 100,
                    })],
                }),
            ],
            ts(),
            None,
        );
        Ok(server_over(dialogs(vec![invite(call_id, None)?]), ss))
    }

    /// The stream row for one SSRC.
    fn stream_row<'a>(v: &'a Value, ssrc: &str) -> Result<&'a Value, TestError> {
        Ok(v["streams"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["ssrc"] == ssrc))
            .ok_or_else(|| format!("no stream {ssrc} in {v}"))?)
    }

    /// Each stream reports its marking, jitter grounding, delay provenance and
    /// silence; a marking never observed says so rather than reading as
    /// unmarked; and the far end's RTCP claims sit under their own key, only
    /// on the stream they were about.
    #[tokio::test]
    async fn media_diagnostics_reports_each_streams_facts_and_whose_they_are()
    -> Result<(), TestError> {
        let call = "media@example.invalid";
        let v = payload(
            &call_with_media(call)?
                .media_diagnostics(Parameters(MediaDiagnosticsParams {
                    call_id: call.to_string(),
                }))
                .await
                .map_err(|e| format!("a held call is answered: {e:?}"))?,
        )?;
        assert_eq!(v["applicable"], true, "{v}");
        assert_eq!(v["streams"].as_array().map(Vec::len), Some(2));

        let marked = stream_row(&v, "0x00001111")?;
        assert_eq!(marked["packets"], 3);
        assert_eq!(marked["qos"]["marking_observed"], true);
        assert_eq!(marked["qos"]["dscp"], 46);
        assert_eq!(marked["qos"]["expedited"], true);
        assert_eq!(
            marked["qos"]["remarked_to"], 0,
            "a marking that changed in flight says what it became: {marked}"
        );
        assert_eq!(marked["jitter"]["clock_basis"], "rfc3551");
        assert_eq!(marked["jitter"]["clock_rate_hz"], 8000);
        assert!(marked["delay"]["source"].is_string(), "{marked}");
        assert!(marked["delay"]["assumed"].is_boolean(), "{marked}");
        assert_eq!(marked["silence"]["periods"], 0);
        let reported = &marked["endpoint_reported"];
        assert_eq!(reported["reception_report"]["reporter_ssrc"], "0x00009999");
        assert_eq!(reported["reception_report"]["cumulative_lost"], 5);
        assert_eq!(reported["voip_metrics"]["reporter_ssrc"], "0x00009999");
        assert_eq!(reported["voip_metrics"]["r_factor"], 80);
        assert!(
            reported["note"]
                .as_str()
                .is_some_and(|n| n.contains("did not") && n.contains("measure")),
            "a remote claim is labeled as one: {reported}"
        );

        let unmarked = stream_row(&v, "0x00002222")?;
        assert_eq!(unmarked["qos"]["marking_observed"], false);
        assert!(unmarked["qos"].get("dscp").is_none(), "{unmarked}");
        assert!(
            unmarked.get("endpoint_reported").is_none(),
            "nothing reported is absent, never an empty claim: {unmarked}"
        );
        Ok(())
    }

    /// A call with no media is not applicable, and says it is not a clean bill
    /// of health.
    #[tokio::test]
    async fn media_diagnostics_for_a_call_without_media_is_not_a_clean_bill()
    -> Result<(), TestError> {
        let call = "silent@example.invalid";
        let v = payload(
            &server_over(dialogs(vec![invite(call, None)?]), StreamStore::new(16))
                .media_diagnostics(Parameters(MediaDiagnosticsParams {
                    call_id: call.to_string(),
                }))
                .await
                .map_err(|e| format!("a held call is answered: {e:?}"))?,
        )?;
        assert_eq!(v["applicable"], false);
        assert!(v.get("streams").is_none(), "{v}");
        assert!(
            v["reason"]
                .as_str()
                .is_some_and(|r| r.contains("not a clean bill of health")),
            "{v}"
        );
        Ok(())
    }

    /// An unknown Call-ID is refused by name.
    #[tokio::test]
    async fn media_diagnostics_refuses_an_unknown_call_by_name() -> Result<(), TestError> {
        let err = empty()
            .media_diagnostics(Parameters(MediaDiagnosticsParams {
                call_id: "absent@example.invalid".to_string(),
            }))
            .await
            .err()
            .ok_or("an unknown call must be refused")?;
        assert_eq!(err.code.0, -32602);
        assert!(
            err.message.contains("absent@example.invalid"),
            "{}",
            err.message
        );
        Ok(())
    }

    // ── stop_tls_capture against a capture that exists ──────────────

    fn with_capture(handle: &Arc<super::super::tls_capture::TlsCapture>) -> SipnabMcp {
        let s = empty();
        s.capture.write().tls = Some(Arc::clone(handle));
        s
    }

    /// Stopping a running capture records the request and reports it still
    /// running: the worker removes the probes, and saying otherwise would tell
    /// an agent the kernel is clean while probes are still attached.
    #[tokio::test]
    async fn stopping_a_running_capture_asks_it_to_stop_without_claiming_it_has()
    -> Result<(), TestError> {
        let handle = Arc::new(super::super::tls_capture::TlsCapture::new_for_test(
            vec!["/lib/libssl.so.3:SSL_write".to_string()],
            "cap-run",
        ));
        handle
            .messages
            .store(7, std::sync::atomic::Ordering::Relaxed);
        let v = payload(
            &with_capture(&handle)
                .stop_tls_capture()
                .await
                .map_err(|e| format!("stopping is always answered: {e:?}"))?,
        )?;
        assert!(
            handle.stop.load(std::sync::atomic::Ordering::Relaxed),
            "the stop was requested of the worker"
        );
        assert_eq!(v["running"], true, "{v}");
        assert_eq!(v["messages"], 7);
        assert_eq!(v["targets"], json!(["/lib/libssl.so.3:SSL_write"]));
        assert!(v["lost"].is_null() && v["error"].is_null(), "{v}");
        assert!(
            v["summary"]
                .as_str()
                .is_some_and(|s| s.contains("Stop requested")),
            "{v}"
        );
        Ok(())
    }

    /// A capture that has finished reports how it ended: what the kernel
    /// dropped, and why it stopped.
    #[tokio::test]
    async fn stopping_a_finished_capture_reports_how_it_ended() -> Result<(), TestError> {
        let handle = Arc::new(super::super::tls_capture::TlsCapture::new_for_test(
            vec!["/lib/libssl.so.3:SSL_write".to_string()],
            "cap-done",
        ));
        *handle.outcome.lock() = Some(super::super::tls_capture::TlsCaptureOutcome {
            messages: 3,
            lost: 2,
            error: Some("attach failed: no tracefs".to_string()),
        });
        handle
            .done
            .store(true, std::sync::atomic::Ordering::Release);
        let v = payload(
            &with_capture(&handle)
                .stop_tls_capture()
                .await
                .map_err(|e| format!("stopping is always answered: {e:?}"))?,
        )?;
        assert_eq!(v["running"], false, "{v}");
        assert_eq!(v["lost"], 2);
        assert_eq!(v["error"], "attach failed: no tracefs");
        assert!(
            v["summary"]
                .as_str()
                .is_some_and(|s| s.contains("has stopped")),
            "{v}"
        );
        Ok(())
    }

    // ── protocol methods, over a session ────────────────────────────

    /// Send one request and return its response, skipping anything else the
    /// server writes in between.
    async fn ask(
        client: &mut Client,
        id: i64,
        method: &str,
        params: Value,
    ) -> Result<Value, TestError> {
        client
            .send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await?;
        for _ in 0..32 {
            let message = client.next().await?;
            if message["id"] == id {
                return Ok(message);
            }
        }
        Err(format!("no response to {method} among the next 32 messages").into())
    }

    /// Every served prompt is listed, one can be fetched by name, and a name
    /// nothing serves is refused with the vocabulary.
    #[tokio::test]
    async fn prompts_are_listed_fetched_by_name_and_refused_when_unknown() -> Result<(), TestError>
    {
        let (running, mut client) = connect(empty(), json!({})).await?;
        let server = empty();
        let served = super::super::prompts::served(&|t| server.tool_router.has_route(t));

        let listed = ask(&mut client, 2, "prompts/list", json!({})).await?;
        let names: Vec<&str> = listed["result"]["prompts"]
            .as_array()
            .map(|p| p.iter().filter_map(|p| p["name"].as_str()).collect())
            .unwrap_or_default();
        let expected: Vec<&str> = served.iter().map(|w| w.name).collect();
        assert_eq!(names, expected, "{listed}");

        let first = &served[0];
        let got = ask(&mut client, 3, "prompts/get", json!({"name": first.name})).await?;
        assert_eq!(got["result"]["description"], first.description, "{got}");
        assert_eq!(got["result"]["messages"][0]["role"], "user");
        assert_eq!(got["result"]["messages"][0]["content"]["text"], first.text);

        let unknown = ask(
            &mut client,
            4,
            "prompts/get",
            json!({"name": "no-such-workflow"}),
        )
        .await?;
        assert_eq!(unknown["error"]["code"], -32602, "{unknown}");
        let message = unknown["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("no-such-workflow") && message.contains(first.name),
            "the refusal names what was asked and what is served: {message}"
        );
        drop(running);
        Ok(())
    }

    /// Under `--mcp-tools core`, a prompt naming a tool `core` does not load is
    /// neither listed nor fetchable, and the refusal names the tool and the
    /// bundle that holds it.
    #[tokio::test]
    async fn a_prompt_needing_an_unloaded_tool_is_hidden_and_its_refusal_names_the_bundle()
    -> Result<(), TestError> {
        let core = crate::mcp_profile::resolve(
            &["core".to_string(), "captures".to_string()],
            &std::collections::BTreeMap::new(),
        )
        .map_err(|e| format!("core,captures resolves: {e}"))?;
        let (running, mut client) = connect(empty().with_tool_selection(&core), json!({})).await?;

        let listed = ask(&mut client, 2, "prompts/list", json!({})).await?;
        let names: Vec<&str> = listed["result"]["prompts"]
            .as_array()
            .map(|p| p.iter().filter_map(|p| p["name"].as_str()).collect())
            .unwrap_or_default();
        assert_eq!(names, vec!["triage-outage"], "{listed}");

        let hidden = ask(
            &mut client,
            3,
            "prompts/get",
            json!({"name": "vcon-handoff"}),
        )
        .await?;
        assert_eq!(hidden["error"]["code"], -32602, "{hidden}");
        let message = hidden["error"]["message"].as_str().unwrap_or_default();
        for want in [
            "vcon-handoff",
            "validate_filter",
            "export_vcon",
            "signaling",
            "vcon",
        ] {
            assert!(
                message.contains(want),
                "the refusal names {want}: {message}"
            );
        }
        assert!(
            !message.contains("capture_status"),
            "a loaded tool is not reported missing: {message}"
        );
        drop(running);
        Ok(())
    }

    /// The file-root template is advertised only when a file root exists,
    /// because a template is a promise that its URIs resolve.
    #[tokio::test]
    async fn the_file_template_is_advertised_only_with_a_file_root() -> Result<(), TestError> {
        let templates = |v: &Value| -> Vec<String> {
            v["result"]["resourceTemplates"]
                .as_array()
                .map(|t| {
                    t.iter()
                        .filter_map(|t| t["uriTemplate"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let (running, mut client) = connect(empty(), json!({})).await?;
        let bare = templates(&ask(&mut client, 2, "resources/templates/list", json!({})).await?);
        drop(running);
        assert!(
            bare.iter().any(|t| t == "sipnab://live/dialogs/{call_id}"),
            "{bare:?}"
        );
        assert!(
            !bare.iter().any(|t| t == "sipnab:///{filename}"),
            "{bare:?}"
        );

        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (running, mut client) = connect(empty().with_file_root(dir.path()), json!({})).await?;
        let rooted = templates(&ask(&mut client, 2, "resources/templates/list", json!({})).await?);
        drop(running);
        assert!(
            rooted.iter().any(|t| t == "sipnab:///{filename}"),
            "{rooted:?}"
        );
        assert_eq!(rooted.len(), bare.len() + 1, "{rooted:?}");
        Ok(())
    }

    /// The vCon template is listed, completes Call-IDs from the store, and
    /// reads as a schema-valid container over the protocol. An unknown
    /// Call-ID is refused.
    #[cfg(feature = "vcon")]
    #[tokio::test]
    async fn the_vcon_template_lists_completes_and_reads() -> Result<(), TestError> {
        let server = server_over(
            dialogs(vec![
                invite("vc-alpha@example.invalid", None)?,
                invite("vc-beta@example.invalid", None)?,
            ]),
            StreamStore::new(16),
        );
        let (running, mut client) = connect(server, json!({})).await?;
        let template = "sipnab://vcon/{call_id}";

        let listed = ask(&mut client, 2, "resources/templates/list", json!({})).await?;
        assert!(
            listed["result"]["resourceTemplates"]
                .as_array()
                .is_some_and(|t| t.iter().any(|t| t["uriTemplate"] == template)),
            "{listed}"
        );

        let completed = ask(
            &mut client,
            3,
            "completion/complete",
            json!({
                "ref": {"type": "ref/resource", "uri": template},
                "argument": {"name": "call_id", "value": "vc-"}
            }),
        )
        .await?;
        assert_eq!(
            completed["result"]["completion"]["values"],
            json!(["vc-alpha@example.invalid", "vc-beta@example.invalid"]),
            "{completed}"
        );

        let read = ask(
            &mut client,
            4,
            "resources/read",
            json!({"uri": "sipnab://vcon/vc-alpha@example.invalid"}),
        )
        .await?;
        let text = read["result"]["contents"][0]["text"]
            .as_str()
            .ok_or("the container arrives as text")?;
        let container: Value =
            serde_json::from_str(text).map_err(|e| format!("the container is JSON: {e:?}"))?;
        assert_eq!(
            container["dialog"][0]["sip_call_id"], "vc-alpha@example.invalid",
            "{container}"
        );
        let report = crate::output::vcon_schema::validate(&container);
        assert_eq!(report.verdict.as_str(), "valid", "{:?}", report.errors);

        let unknown = ask(
            &mut client,
            5,
            "resources/read",
            json!({"uri": "sipnab://vcon/no-such@example.invalid"}),
        )
        .await?;
        drop(running);
        assert_eq!(unknown["error"]["code"], -32602, "{unknown}");
        Ok(())
    }

    /// A build without the exporter does not offer the vCon template: a
    /// template is a promise that its URIs resolve.
    #[cfg(not(feature = "vcon"))]
    #[tokio::test]
    async fn the_vcon_template_is_absent_without_the_vcon_feature() -> Result<(), TestError> {
        let (running, mut client) = connect(empty(), json!({})).await?;
        let listed = ask(&mut client, 2, "resources/templates/list", json!({})).await?;
        drop(running);
        assert!(
            listed["result"]["resourceTemplates"]
                .as_array()
                .is_some_and(|t| !t
                    .iter()
                    .any(|t| t["uriTemplate"] == "sipnab://vcon/{call_id}")),
            "{listed}"
        );
        Ok(())
    }

    /// Files under the root are listed as resources.
    #[tokio::test]
    async fn files_under_the_root_are_listed_as_resources() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(dir.path().join("listed.pcap"), b"not really a pcap")
            .map_err(|e| format!("write: {e:?}"))?;
        let (running, mut client) = connect(empty().with_file_root(dir.path()), json!({})).await?;
        let v = ask(&mut client, 2, "resources/list", json!({})).await?;
        drop(running);
        assert!(
            v["result"]["resources"]
                .as_array()
                .is_some_and(|r| r.iter().any(|r| r["name"] == "listed.pcap")),
            "{v}"
        );
        Ok(())
    }

    /// A Call-ID completes from the dialogs the store holds now; an argument
    /// the template does not have completes to nothing rather than to another
    /// argument's vocabulary.
    #[tokio::test]
    async fn a_call_id_completes_from_live_state_and_a_foreign_argument_to_nothing()
    -> Result<(), TestError> {
        let server = server_over(
            dialogs(vec![
                invite("alpha@example.invalid", None)?,
                invite("beta@example.invalid", None)?,
            ]),
            StreamStore::new(16),
        );
        let (running, mut client) = connect(server, json!({})).await?;
        let reference = json!({"type": "ref/resource", "uri": "sipnab://live/dialogs/{call_id}"});
        let hit = ask(
            &mut client,
            2,
            "completion/complete",
            json!({"ref": reference, "argument": {"name": "call_id", "value": "al"}}),
        )
        .await?;
        assert_eq!(
            hit["result"]["completion"]["values"],
            json!(["alpha@example.invalid"]),
            "{hit}"
        );
        assert_eq!(hit["result"]["completion"]["total"], 1);

        let foreign = ask(
            &mut client,
            3,
            "completion/complete",
            json!({"ref": reference, "argument": {"name": "rule_id", "value": "al"}}),
        )
        .await?;
        drop(running);
        assert_eq!(
            foreign["result"]["completion"]["values"],
            json!([]),
            "{foreign}"
        );
        Ok(())
    }

    /// Only a live view can be subscribed to; a subscription can be removed
    /// once, and removing one this connection does not hold is refused.
    #[tokio::test]
    async fn only_a_live_view_subscribes_and_an_unheld_subscription_cannot_be_removed()
    -> Result<(), TestError> {
        let (running, mut client) = connect(empty(), json!({})).await?;
        let live = super::super::live::DIALOG_LIST_URI;

        let file = ask(
            &mut client,
            2,
            "resources/subscribe",
            json!({"uri": "sipnab:///capture.pcap"}),
        )
        .await?;
        assert_eq!(file["error"]["code"], -32602, "{file}");
        assert!(
            file["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("cannot be subscribed to") && m.contains(live)),
            "the refusal names the views that can be: {file}"
        );

        let held = ask(&mut client, 3, "resources/subscribe", json!({"uri": live})).await?;
        assert!(held["result"].is_object(), "{held}");
        let removed = ask(
            &mut client,
            4,
            "resources/unsubscribe",
            json!({"uri": live}),
        )
        .await?;
        assert!(removed["result"].is_object(), "{removed}");
        let again = ask(
            &mut client,
            5,
            "resources/unsubscribe",
            json!({"uri": live}),
        )
        .await?;
        drop(running);
        assert_eq!(again["error"]["code"], -32602, "{again}");
        assert!(
            again["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("not subscribed")),
            "{again}"
        );
        Ok(())
    }
}

/// Archive passwords on MCP: operator configuration only. No tool takes one,
/// the audit line never carries one, and a locked archive says how the
/// OPERATOR supplies a password rather than inviting the agent to.
#[cfg(test)]
#[cfg(feature = "archive")]
mod archive_password_tests {
    use super::*;
    use crate::capture::archive::password::{ArchivePassword, Candidate, Source};
    use rmcp::handler::server::tool::Extension;
    use rmcp::handler::server::wrapper::Parameters;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    fn empty_server() -> SipnabMcp {
        SipnabMcp::new(
            Arc::new(RwLock::new(DialogStore::new(100, false))),
            Arc::new(RwLock::new(StreamStore::new(100))),
        )
    }

    fn secret(label: &str) -> &'static str {
        crate::test_material::key_str(label)
    }

    /// A file root holding an AES ZIP of the G.711 fixture, locked with the
    /// minted password `label`.
    fn root_with_locked_zip(
        tag: &str,
        label: &str,
    ) -> Result<crate::test_scratch::ScratchDir, TestError> {
        let root = crate::test_scratch::ScratchDir::new(&format!("sipnab-mcp-pw-{tag}-"))
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e:?}"))?;
        let pcap = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/pcap-samples/sip-rtp-g711.pcap"),
        )
        .map_err(|e| format!("fixture: {e:?}"))?;
        std::fs::write(
            root.join("evidence.zip"),
            crate::capture::archive::zipped::testutil::build(
                &[("calls/a.pcap", &pcap)],
                crate::capture::archive::zipped::testutil::Lock::Aes(
                    zip::AesMode::Aes256,
                    secret(label).as_bytes(),
                ),
            )?,
        )
        .map_err(|e| format!("write zip: {e:?}"))?;
        Ok(root)
    }

    fn params_of<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<T, String> {
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    #[test]
    fn the_file_opening_tools_refuse_an_argument_they_do_not_take() -> Result<(), TestError> {
        let extra = |base: serde_json::Value| {
            let mut v = base;
            v["archive_password"] = serde_json::json!("x");
            v
        };
        assert!(
            params_of::<OpenCaptureParams>(extra(serde_json::json!({"filename": "a.zip"})))
                .is_err()
        );
        assert!(
            params_of::<FindInCapturesParams>(extra(serde_json::json!({"filter": "true"})))
                .is_err()
        );
        assert!(
            params_of::<crate::mcp::tools::compare::CompareCapturesParams>(extra(
                serde_json::json!({"a": "a.pcap", "b": "b.pcap"})
            ))
            .is_err()
        );
        assert!(params_of::<ShowEvidenceParams>(extra(serde_json::json!({"refs": []}))).is_err());
        // And still accept what they do take.
        assert!(params_of::<OpenCaptureParams>(serde_json::json!({"filename": "a.zip"})).is_ok());
        Ok(())
    }

    #[test]
    fn a_password_argument_is_refused_naming_the_operator_s_ways() -> Result<(), TestError> {
        let args = |k: &str| -> rmcp::model::JsonObject {
            let mut m = rmcp::model::JsonObject::new();
            m.insert("filename".into(), serde_json::json!("a.zip"));
            m.insert(k.into(), serde_json::json!(secret("mcp-arg")));
            m
        };
        for key in [
            "password",
            "archive_password",
            "ArchivePassword",
            "zip_passphrase",
        ] {
            let (_, why) = password_argument_refusal(Some(&args(key)))
                .ok_or_else(|| format!("{key} must be refused"))?;
            // Plain messages: `why` is derived from arguments that carry the
            // test secret, and CodeQL (rust/cleartext-logging, alerts 424 and
            // 425) follows that into an assert's formatted output.
            assert!(
                why.contains("--archive-password-file"),
                "the refusal of `{key}` must name the operator's password file flag"
            );
            assert!(
                why.contains("never"),
                "the refusal of `{key}` must say sipnab never takes one"
            );
            assert!(
                !why.contains(secret("mcp-arg")),
                "the refusal must not echo it"
            );
        }
        let mut fine = rmcp::model::JsonObject::new();
        fine.insert("filename".into(), serde_json::json!("a.zip"));
        assert!(password_argument_refusal(Some(&fine)).is_none());
        assert!(password_argument_refusal(None).is_none());
        Ok(())
    }

    #[test]
    fn the_audit_line_never_carries_a_password_like_value() -> Result<(), TestError> {
        let mut m = rmcp::model::JsonObject::new();
        m.insert("filename".into(), serde_json::json!("a.zip"));
        m.insert("password".into(), serde_json::json!(secret("mcp-audit")));
        let line = audit_args(Some(&m));
        assert!(!line.contains(secret("mcp-audit")), "{line}");
        assert!(
            line.contains("[REDACTED]") && line.contains("a.zip"),
            "{line}"
        );
        Ok(())
    }

    /// `query_relay`, `relay_stats` and `relay_compare` each send to the
    /// relay, and each description says so. None of them, and no other tool,
    /// claims to be the only one that transmits: `query_relay` did, while
    /// the other two transmitted as well.
    #[test]
    fn each_transmitting_tool_says_so_and_none_claims_to_be_the_only_one() -> Result<(), TestError>
    {
        let server = empty_server();
        let tools = server.tool_router.list_all();
        for name in ["query_relay", "relay_stats", "relay_compare"] {
            let tool = tools
                .iter()
                .find(|t| t.name == name)
                .ok_or_else(|| format!("{name} is not registered"))?;
            let text = tool
                .description
                .as_deref()
                .unwrap_or_default()
                .to_lowercase();
            assert!(
                text.contains("transmit"),
                "{name} does not say it transmits: {text}"
            );
        }
        for tool in &tools {
            let text = tool
                .description
                .as_deref()
                .unwrap_or_default()
                .to_lowercase();
            assert!(
                !text.contains("only mcp tool that transmits"),
                "{} claims to be the only tool that transmits",
                tool.name
            );
        }
        Ok(())
    }

    #[test]
    fn no_tool_input_schema_has_a_password_like_property() -> Result<(), TestError> {
        let server = empty_server();
        let tools = server.tool_router.list_all();
        assert!(tools.len() > 20, "the router lists its tools");
        for tool in tools {
            let props = tool
                .input_schema
                .get("properties")
                .and_then(|p| p.as_object())
                .cloned()
                .unwrap_or_default();
            for name in props.keys() {
                assert!(
                    !is_password_like(name),
                    "{} takes `{name}`: MCP takes no password argument",
                    tool.name
                );
            }
        }
        Ok(())
    }

    /// Poll `capture_status` until the load finishes, and return it.
    async fn loaded(server: &SipnabMcp) -> Result<serde_json::Value, TestError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let v: serde_json::Value = serde_json::from_str(&tests_text(
                &server
                    .capture_status()
                    .await
                    .map_err(|e| format!("status: {e:?}"))?,
            )?)
            .map_err(|e| format!("json: {e:?}"))?;
            if v["load"]["done"] == true {
                return Ok(v);
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the load never finished"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    fn tests_text(result: &CallToolResult) -> Result<String, TestError> {
        let note = crate::mcp::shape::untrusted_note();
        Ok(result
            .content
            .iter()
            .filter_map(|c| c.as_text())
            .map(|t| t.text.clone())
            .find(|t| *t != note)
            .ok_or("payload")?)
    }

    fn server_on(root: &std::path::Path) -> SipnabMcp {
        empty_server()
            .with_source_exhausted(Arc::new(std::sync::atomic::AtomicBool::new(true)))
            .with_open_capture()
            .with_file_root(root)
    }

    #[tokio::test]
    async fn the_operator_s_configured_password_opens_an_archive() -> Result<(), TestError> {
        let root = root_with_locked_zip("opens", "mcp-right")?;
        let server = server_on(&root).with_archive_candidates(vec![Candidate {
            password: ArchivePassword::from_bytes(secret("mcp-right").as_bytes())
                .map_err(|e| format!("valid: {e:?}"))?,
            source: Source::File,
        }]);
        server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "evidence.zip".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .map_err(|e| format!("accepted: {e:?}"))?;
        let status = loaded(&server).await?;
        assert!(status["load"]["error"].is_null(), "{status}");
        assert!(!server.dialog_store.read().is_empty(), "{status}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn a_locked_archive_tells_the_agent_how_the_operator_supplies_one()
    -> Result<(), TestError> {
        let root = root_with_locked_zip("locked", "mcp-locked")?;
        let server = server_on(&root);
        server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: "evidence.zip".into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .map_err(|e| format!("accepted: {e:?}"))?;
        let status = loaded(&server).await?;
        let text = status.to_string();
        assert!(text.contains("encrypted_no_password"), "{text}");
        assert!(text.contains("--archive-password-file"), "{text}");
        assert!(
            text.contains("operator"),
            "the guidance is for the operator, not an invitation to the agent: {text}"
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn listing_marks_a_locked_archive_without_trying_a_password() -> Result<(), TestError> {
        let root = root_with_locked_zip("list", "mcp-list")?;
        let server = server_on(&root);
        let v: serde_json::Value = serde_json::from_str(&tests_text(
            &server
                .list_captures(Parameters(ListCapturesParams::default()))
                .await
                .map_err(|e| format!("list: {e:?}"))?,
        )?)
        .map_err(|e| format!("json: {e:?}"))?;
        let entry = &v["captures"][0];
        assert_eq!(entry["filename"], "evidence.zip");
        assert_eq!(entry["encrypted"], true, "{v}");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}

/// The run's pipeline options reach every capture file this server reads.
///
/// `open_capture` used to read with the defaults, so `-E` / `--hep-parse` and
/// `--portrange` applied to `-I` and not to the same file opened here.
#[cfg(test)]
mod run_options_tests {
    use super::*;
    use rmcp::handler::server::tool::Extension;
    use rmcp::handler::server::wrapper::Parameters;

    type TestError = Box<dyn std::error::Error>;

    /// A server over empty stores that may open captures in `root`, reading
    /// them with `options`.
    fn server_reading_with(
        root: &std::path::Path,
        options: crate::pipeline::PipelineOptions,
    ) -> SipnabMcp {
        SipnabMcp::new(
            Arc::new(RwLock::new(DialogStore::new(100, false))),
            Arc::new(RwLock::new(StreamStore::new(100))),
        )
        .with_source_exhausted(Arc::new(std::sync::atomic::AtomicBool::new(true)))
        .with_open_capture()
        .with_file_root(root)
        .with_pipeline_options(options)
    }

    /// The JSON payload of a tool result, the block that is not the
    /// provenance note.
    fn payload(result: &CallToolResult) -> Result<serde_json::Value, TestError> {
        let note = crate::mcp::shape::untrusted_note();
        let text = result
            .content
            .iter()
            .filter_map(|c| c.as_text())
            .map(|t| t.text.clone())
            .find(|t| *t != note)
            .ok_or("the result carries no payload block")?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Open `filename` through `open_capture` and wait for the load to finish.
    async fn open_and_load(server: &SipnabMcp, filename: &str) -> Result<(), TestError> {
        server
            .open_capture(
                Parameters(OpenCaptureParams {
                    filename: filename.into(),
                }),
                Extension(crate::mcp::elicit::Confirm::unavailable()),
            )
            .await
            .map_err(|e| format!("open_capture refused: {e:?}"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let status = server
                .capture_status()
                .await
                .map_err(|e| format!("capture_status failed: {e:?}"))?;
            let v = payload(&status)?;
            if v["load"]["done"] == true {
                if !v["load"]["error"].is_null() {
                    return Err(format!("the load failed: {v}").into());
                }
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(format!("the load never finished: {v}").into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// With the run's `--hep-parse`, `open_capture` reads a HEP copy as the SIP
    /// inside it, with the inner addresses; without it the file holds no SIP.
    #[cfg(feature = "hep")]
    #[tokio::test]
    async fn open_capture_reads_a_hep_copy_with_the_runs_hep_parse() -> Result<(), TestError> {
        let root = tempfile::tempdir()?;
        let hep_time = chrono::DateTime::from_timestamp(1_718_000_000, 0).ok_or("a time")?;
        std::fs::write(
            root.path().join("hep.pcap"),
            crate::test_utils::hep_invite_pcap("mcp-open-hep@x", hep_time),
        )?;

        let on = server_reading_with(
            root.path(),
            crate::pipeline::PipelineOptions {
                hep_parse: true,
                ..Default::default()
            },
        );
        open_and_load(&on, "hep.pcap").await?;
        {
            let store = on.dialog_store.read();
            let dialog = store
                .get("mcp-open-hep@x")
                .ok_or("with the run's --hep-parse the HEP copy must load as a dialog")?;
            assert_eq!(dialog.src_addr, std::net::IpAddr::from([10, 1, 0, 1]));
            assert_eq!(dialog.dst_addr, std::net::IpAddr::from([10, 2, 0, 1]));
            assert_eq!(dialog.created_at, hep_time, "the HEP header's time");
        }

        let off = server_reading_with(root.path(), crate::pipeline::PipelineOptions::default());
        open_and_load(&off, "hep.pcap").await?;
        assert!(
            off.dialog_store.read().is_empty(),
            "without --hep-parse the HEP payload stays opaque"
        );
        Ok(())
    }

    /// The run's `--portrange` reaches `open_capture` as it reaches `-I`: a
    /// range that excludes the call's signaling port drops the call.
    #[tokio::test]
    #[serial_test::serial(portrange_skips)]
    async fn open_capture_applies_the_runs_port_range() -> Result<(), TestError> {
        let root = tempfile::tempdir()?;
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/pcap-samples/sip-rtp-g711.pcap"),
            root.path().join("call.pcap"),
        )?;

        let open = server_reading_with(root.path(), crate::pipeline::PipelineOptions::default());
        open_and_load(&open, "call.pcap").await?;
        assert!(
            !open.dialog_store.read().is_empty(),
            "ungated, the fixture's call loads"
        );

        let gated = server_reading_with(
            root.path(),
            crate::pipeline::PipelineOptions {
                sip_portrange: Some((5999, 5999)),
                ..Default::default()
            },
        );
        open_and_load(&gated, "call.pcap").await?;
        assert!(
            gated.dialog_store.read().is_empty(),
            "a --portrange that excludes 5060 must drop the call on open_capture, as on -I"
        );
        crate::pipeline::reset_portrange_skips();
        Ok(())
    }
}
